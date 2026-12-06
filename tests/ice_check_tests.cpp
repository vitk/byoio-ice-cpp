#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <array>
#include <cstdint>

#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/candidate_pair.hpp"
#include "byoio/ice/check.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/codec.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::crypto;
using namespace byoio::stun;
using namespace byoio::ice;

namespace {

// The checked encoders return result<Bytes, Error>; every test-built message
// is known-small, so unwrap once here.
template <class T>
T unwrap(byoio::core::result<T, byoio::core::Error> r) {
    REQUIRE(r.has_value());
    return std::move(r.value());
}
}  // namespace

namespace {
TxnId make_txn(std::uint8_t seed) {
    TxnId t{};
    for (auto& b : t) b = std::byte{seed};
    return t;
}
}  // namespace

TEST_SUITE("ICE STUN attributes (RFC 8445 §7.1) encode/decode round-trip") {
    TEST_CASE("PRIORITY, USE-CANDIDATE, ICE-CONTROLLED, ICE-CONTROLLING round-trip") {
        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Request;
        m.txn_id = make_txn(0x11);
        m.attrs.push_back(Attr{kAttrPriority, Priority{2130706431u}});
        m.attrs.push_back(Attr{kAttrUseCandidate, UseCandidate{}});
        m.attrs.push_back(Attr{kAttrIceControlling, IceControlling{0x0123456789ABCDEFull}});

        Bytes encoded = unwrap(encode(m));
        auto decoded = decode(to_span(encoded));
        REQUIRE(decoded);
        const auto& attrs = decoded.value().attrs;
        REQUIRE(attrs.size() == 3);
        CHECK(std::get<Priority>(attrs[0].value).value == 2130706431u);
        CHECK(attrs[1].type == kAttrUseCandidate);
        CHECK(std::get<IceControlling>(attrs[2].value).tiebreaker == 0x0123456789ABCDEFull);
    }

    TEST_CASE("ICE-CONTROLLED round-trips an 8-byte tiebreaker") {
        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Request;
        m.txn_id = make_txn(0x22);
        m.attrs.push_back(Attr{kAttrIceControlled, IceControlled{0xFFFFFFFFFFFFFFFFull}});
        auto decoded = decode(to_span(unwrap(encode(m))));
        REQUIRE(decoded);
        CHECK(std::get<IceControlled>(decoded.value().attrs[0].value).tiebreaker ==
              0xFFFFFFFFFFFFFFFFull);
    }

    TEST_CASE("USE-CANDIDATE with a non-empty value fails to decode") {
        // Hand-craft: header + one attr with 4 bytes of (bogus) payload.
        // decode_attr_value() rejects this (USE-CANDIDATE must be empty),
        // which fails the whole message decode -- fail-closed, matching the
        // length-guard pattern already used for MESSAGE-INTEGRITY/FINGERPRINT.
        Bytes msg(28, std::byte{0});
        auto* p = as_u8(msg.data());
        store_be16(p, 0x0001);
        store_be16(p + 2, 8);  // body length: 4(hdr)+4(val)
        store_be32(p + 4, kMagicCookie);
        store_be16(p + 20, kAttrUseCandidate);
        store_be16(p + 22, 4);
        auto r = decode(to_span(msg));
        CHECK(!r.has_value());
    }
}

TEST_SUITE("ICE connectivity check messages (RFC 8445 §7.2/§7.3)") {
    TEST_CASE("request built by the requester is accepted by the responder") {
        OpenSSLCrypto crypto;
        // Alice (requester) <-> Bob (responder).
        const IceCredentials bob_as_seen_by_alice{"bbbb", "bobpwd"};
        auto req = build_check_request(make_txn(0x33), /*local_ufrag=*/"aaaa",
                                       /*peer=*/bob_as_seen_by_alice,
                                       /*priority=*/2113932031u, IceRole::Controlling,
                                       /*tiebreaker=*/0x1122334455667788ull,
                                       /*use_candidate=*/false, crypto);
        REQUIRE(req);

        const IceCredentials bob_local{"bbbb", "bobpwd"};
        auto parsed =
            parse_inbound_check(to_span(req.value()), bob_local, /*peer_ufrag=*/"aaaa", crypto);
        REQUIRE(parsed);
        CHECK(parsed.value().priority == 2113932031u);
        CHECK(!parsed.value().use_candidate);
        REQUIRE(parsed.value().peer_controlling_tiebreaker.has_value());
        CHECK(*parsed.value().peer_controlling_tiebreaker == 0x1122334455667788ull);
        CHECK(!parsed.value().peer_controlled_tiebreaker.has_value());
    }

    // RFC 8445 §7.3.1.3 takes a learned candidate's priority from the
    // request's PRIORITY attribute. Whether there was one is reported
    // separately from the value, so that a missing one is not read as 0.
    TEST_CASE("an inbound check reports whether it carried PRIORITY") {
        OpenSSLCrypto crypto;
        const IceCredentials bob_local{"bbbb", "bobpwd"};
        auto with = build_check_request(make_txn(0x35), /*local_ufrag=*/"aaaa", bob_local,
                                        /*priority=*/99, IceRole::Controlling, /*tiebreaker=*/1,
                                        /*use_candidate=*/false, crypto);
        REQUIRE(with);
        auto parsed =
            parse_inbound_check(to_span(with.value()), bob_local, /*peer_ufrag=*/"aaaa", crypto);
        REQUIRE(parsed);
        CHECK(parsed.value().has_priority);
        CHECK(parsed.value().priority == 99);

        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Request;
        m.attrs.push_back(Attr{kAttrUsername, TextAttr{"bbbb:aaaa"}});
        m.attrs.push_back(Attr{kAttrIceControlling, IceControlling{1}});
        Bytes bytes = unwrap(encode(m));
        REQUIRE(add_message_integrity(bytes, to_span(short_term_key(bob_local.pwd)), crypto));
        REQUIRE(add_fingerprint(bytes, crypto));
        parsed = parse_inbound_check(to_span(bytes), bob_local, "aaaa", crypto);
        REQUIRE(parsed);
        CHECK_FALSE(parsed.value().has_priority);
        CHECK(parsed.value().priority == 0);
    }

    TEST_CASE("request carries a valid FINGERPRINT (RFC 8445 §7.2.4 MUST)") {
        // libnice and other interoperating implementations validate FINGERPRINT
        // on connectivity checks; omitting it causes real peers to silently
        // discard the request instead of replying.
        OpenSSLCrypto crypto;
        const IceCredentials peer{"bbbb", "bobpwd"};
        auto req = build_check_request(make_txn(0x3a), "aaaa", peer, 1, IceRole::Controlling, 1,
                                       false, crypto);
        REQUIRE(req);
        CHECK(*verify_fingerprint(to_span(req.value()), crypto));
    }

    // RFC 8445 §7.3: the responder side MUST utilize the FINGERPRINT
    // mechanism. Regression: parse_inbound_check used to accept checks with a
    // corrupt or missing FINGERPRINT as long as MESSAGE-INTEGRITY verified.
    TEST_CASE("responder drops a check whose FINGERPRINT CRC is corrupt") {
        OpenSSLCrypto crypto;
        const IceCredentials peer{"bob", "bobpwd"};
        const IceCredentials local{"bob", "bobpwd"};
        auto req = build_check_request(make_txn(0x3b), "alice", peer, 1, IceRole::Controlling, 1,
                                       false, crypto);
        REQUIRE(req);
        // FINGERPRINT is the last attribute: 4-byte header + 4-byte CRC.
        REQUIRE(req.value().size() >= 28);
        Bytes corrupted = req.value();
        corrupted[corrupted.size() - 1] ^= std::byte{0xFF};
        auto parsed = parse_inbound_check(to_span(corrupted), local, "alice", crypto);
        CHECK(!parsed.has_value());
    }

    TEST_CASE("responder drops a check without a FINGERPRINT attribute") {
        OpenSSLCrypto crypto;
        const IceCredentials peer{"bob", "bobpwd"};
        const IceCredentials local{"bob", "bobpwd"};
        auto req = build_check_request(make_txn(0x3c), "alice", peer, 1, IceRole::Controlling, 1,
                                       false, crypto);
        REQUIRE(req);
        // Strip the trailing FINGERPRINT attribute (8 bytes) and shrink the
        // message length field to match, leaving an otherwise valid check.
        REQUIRE(req.value().size() >= 28);
        Bytes stripped(req.value().begin(), req.value().end() - 8);
        const auto old_len = byoio::core::load_be16(byoio::core::as_u8(stripped.data()) + 2);
        byoio::core::store_be16(byoio::core::as_u8(stripped.data()) + 2,
                                static_cast<std::uint16_t>(old_len - 8));
        auto parsed = parse_inbound_check(to_span(stripped), local, "alice", crypto);
        CHECK(!parsed.has_value());
    }

    TEST_CASE("USE-CANDIDATE nomination flag survives the round-trip") {
        OpenSSLCrypto crypto;
        const IceCredentials peer{"remote", "remotepwd"};
        auto req = build_check_request(make_txn(0x44), "local", peer, 100, IceRole::Controlled, 42,
                                       /*use_candidate=*/true, crypto);
        REQUIRE(req);
        const IceCredentials local{"remote", "remotepwd"};
        auto parsed = parse_inbound_check(to_span(req.value()), local, "local", crypto);
        REQUIRE(parsed);
        CHECK(parsed.value().use_candidate);
        REQUIRE(parsed.value().peer_controlled_tiebreaker.has_value());
        CHECK(*parsed.value().peer_controlled_tiebreaker == 42u);
    }

    TEST_CASE("wrong local password fails MESSAGE-INTEGRITY") {
        OpenSSLCrypto crypto;
        const IceCredentials peer{"bob", "correct-pwd"};
        auto req = build_check_request(make_txn(0x55), "alice", peer, 1, IceRole::Controlling, 1,
                                       false, crypto);
        REQUIRE(req);
        const IceCredentials wrong_local{"bob", "wrong-pwd"};
        auto parsed = parse_inbound_check(to_span(req.value()), wrong_local, "alice", crypto);
        CHECK(!parsed.has_value());
    }

    TEST_CASE("rejects an undecodable buffer") {
        OpenSSLCrypto crypto;
        const IceCredentials local{"bob", "bobpwd"};
        Bytes garbage{std::byte{0xFF}, std::byte{0x00}, std::byte{0x01}};
        auto parsed = parse_inbound_check(to_span(garbage), local, "alice", crypto);
        CHECK(!parsed.has_value());
    }

    TEST_CASE("rejects a well-formed STUN message that isn't a Binding request") {
        OpenSSLCrypto crypto;
        const IceCredentials local{"bob", "bobpwd"};
        // A Binding *success response* (not a request) sharing the same
        // general STUN shape as a real check.
        auto resp = build_check_success_response(
            make_txn(0x99), TransportAddress::ipv4({1, 2, 3, 4}, 1), "bobpwd", crypto);
        REQUIRE(resp);
        auto parsed = parse_inbound_check(to_span(resp.value()), local, "alice", crypto);
        CHECK(!parsed.has_value());
    }

    TEST_CASE("mismatched ufrag fails USERNAME check") {
        OpenSSLCrypto crypto;
        const IceCredentials peer{"bob", "pwd"};
        auto req = build_check_request(make_txn(0x66), "alice", peer, 1, IceRole::Controlling, 1,
                                       false, crypto);
        REQUIRE(req);
        const IceCredentials local{"bob", "pwd"};
        auto parsed =
            parse_inbound_check(to_span(req.value()), local, /*peer_ufrag=*/"mallory", crypto);
        CHECK(!parsed.has_value());
    }

    TEST_CASE("success response carries the requester's XOR-MAPPED-ADDRESS and verifies") {
        OpenSSLCrypto crypto;
        const auto txn = make_txn(0x77);
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 54321);
        auto resp = build_check_success_response(txn, mapped, "sharedpwd", crypto);
        REQUIRE(resp);
        auto decoded = decode(to_span(resp.value()));
        REQUIRE(decoded);
        CHECK(decoded.value().cls == MsgClass::Success);
        CHECK(decoded.value().txn_id == txn);
        // XOR-MAPPED-ADDRESS + MESSAGE-INTEGRITY + FINGERPRINT (RFC 8445 §7.3 MUST).
        REQUIRE(decoded.value().attrs.size() == 3);
        CHECK(std::get<XorMappedAddr>(decoded.value().attrs[0].value).addr == mapped);
        const auto key = short_term_key("sharedpwd");
        CHECK(*verify_message_integrity(to_span(resp.value()), to_span(key), crypto));
        CHECK(*verify_fingerprint(to_span(resp.value()), crypto));
    }

    TEST_CASE("role conflict response carries error code 487") {
        OpenSSLCrypto crypto;
        const auto txn = make_txn(0x88);
        auto resp = build_role_conflict_response(txn, "sharedpwd", crypto);
        REQUIRE(resp);
        auto decoded = decode(to_span(resp.value()));
        REQUIRE(decoded);
        CHECK(decoded.value().cls == MsgClass::Error);
        // ERROR-CODE + MESSAGE-INTEGRITY + FINGERPRINT (RFC 8445 §7.3 MUST).
        REQUIRE(decoded.value().attrs.size() == 3);
        CHECK(std::get<ErrorCode>(decoded.value().attrs[0].value).code == kErrRoleConflict);
        CHECK(kErrRoleConflict == 487);
        CHECK(*verify_fingerprint(to_span(resp.value()), crypto));
    }
}

TEST_SUITE("ICE role conflict resolution (RFC 8445 §7.3.1.1)") {
    TEST_CASE("both controlling: larger tiebreaker keeps controlling, smaller switches") {
        InboundCheck check;
        check.peer_controlling_tiebreaker = 100;
        CHECK(resolve_role_conflict(IceRole::Controlling, 200, check) ==
              RoleConflictOutcome::Reply487);
        CHECK(resolve_role_conflict(IceRole::Controlling, 50, check) ==
              RoleConflictOutcome::SwitchToControlled);
    }

    TEST_CASE("equal tiebreakers: ties go to the incumbent (>=)") {
        InboundCheck check;
        check.peer_controlling_tiebreaker = 100;
        CHECK(resolve_role_conflict(IceRole::Controlling, 100, check) ==
              RoleConflictOutcome::Reply487);
    }

    TEST_CASE("both controlled: larger tiebreaker takes controlling, smaller replies 487") {
        InboundCheck check;
        check.peer_controlled_tiebreaker = 100;
        CHECK(resolve_role_conflict(IceRole::Controlled, 200, check) ==
              RoleConflictOutcome::SwitchToControlling);
        CHECK(resolve_role_conflict(IceRole::Controlled, 50, check) ==
              RoleConflictOutcome::Reply487);
    }

    TEST_CASE("agreeing roles: no conflict") {
        InboundCheck check;
        check.peer_controlled_tiebreaker = 100;  // peer thinks *it* is controlled
        // We are controlling and the peer thinks it's controlled: consistent.
        CHECK(resolve_role_conflict(IceRole::Controlling, 999, check) ==
              RoleConflictOutcome::NoConflict);
    }

    TEST_CASE("no role attribute at all: no conflict") {
        InboundCheck check;
        CHECK(resolve_role_conflict(IceRole::Controlling, 1, check) ==
              RoleConflictOutcome::NoConflict);
        CHECK(resolve_role_conflict(IceRole::Controlled, 1, check) ==
              RoleConflictOutcome::NoConflict);
    }
}
