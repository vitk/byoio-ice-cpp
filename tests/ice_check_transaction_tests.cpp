#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/candidate_pair.hpp"
#include "byoio/ice/check.hpp"
#include "byoio/ice/check_transaction.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/codec.hpp"
#include "common_support.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::crypto;
using namespace byoio::stun;
using namespace byoio::ice;
using namespace byoio::test;

namespace {

TransportAddress remote = TransportAddress::ipv4({198, 51, 100, 7}, 12345);
TransportAddress other = TransportAddress::ipv4({198, 51, 100, 8}, 12345);

using Txn = CheckClientTransaction<OpenSSLCrypto>;

// Test access to the injectable clock, mirroring TurnClientTestAccess.
namespace {
TimePoint test_now{};
}

struct CheckTxnTestAccess {
    static void set_now(TimePoint t) { test_now = t; }
    static TimePoint get_now() { return test_now; }
};

// Drive the sans-IO machine: push a command, drain outbound, optionally
// deliver a canned peer response, advance the fake clock, drain results.
struct Harness {
    Txn tx;

    Harness() { tx.set_now(test_now); }
    explicit Harness(Txn t) : tx{std::move(t)} { tx.set_now(test_now); }

    void send(CheckCmd cmd) { (void)tx.handle_write(std::move(cmd)); }

    CheckOutbound drain_one() {
        auto o = tx.poll_write();
        REQUIRE(o.has_value());
        return *o;
    }

    void drain_outbound() {
        while (tx.poll_write().has_value()) {
        }
    }

    std::optional<CheckEvent> poll_event() { return tx.poll_event(); }

    void advance(Duration d) {
        test_now += d;
        (void)tx.handle_timeout(test_now);
    }

    void deliver(TransportAddress from, Bytes bytes) {
        RawDatagram dg{from, std::move(bytes)};
        (void)tx.handle_read(std::move(dg));
    }
};

CheckCmd make_cmd(TransportAddress target = remote, bool use_candidate = false) {
    CheckCmd cmd;
    cmd.target = target;
    cmd.local_ufrag = "alice";
    cmd.peer = IceCredentials{"bob", "bobpwd"};
    cmd.priority = 2113932031u;
    cmd.role = IceRole::Controlling;
    cmd.tiebreaker = 0x1122334455667788ull;
    cmd.use_candidate = use_candidate;
    return cmd;
}

}  // namespace

TEST_SUITE("CheckClientTransaction (RFC 8445 §7.2)") {
    // RFC 8445 §7.2.5.3.1: the mapped address comes from XOR-MAPPED-ADDRESS.
    // Whether the response carried one is reported separately from the
    // address, so that a missing one is not mistaken for a mapping.
    TEST_CASE("a success response says whether it carried XOR-MAPPED-ADDRESS") {
        CheckTxnTestAccess::set_now(TimePoint{});
        OpenSSLCrypto crypto;
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 54321);
        for (const bool with_mapped : {true, false}) {
            CAPTURE(with_mapped);
            Harness h;
            h.send(make_cmd());
            const auto out = h.drain_one();
            const auto txn = stun_txn_of(to_span(out.bytes));
            StunMessage response;
            response.method = kMethodBinding;
            response.cls = MsgClass::Success;
            response.txn_id = txn;
            if (with_mapped)
                response.attrs.push_back(Attr{kAttrXorMappedAddress, XorMappedAddr{mapped}});
            Bytes bytes = unwrap(byoio::stun::encode(response));
            REQUIRE(byoio::stun::add_message_integrity(bytes, to_span(short_term_key("bobpwd")),
                                                       crypto));
            REQUIRE(byoio::stun::add_fingerprint(bytes, crypto));
            h.deliver(remote, std::move(bytes));

            const auto ev = h.poll_event();
            REQUIRE(ev.has_value());
            CHECK(ev->kind == CheckEvent::Kind::Success);
            CHECK(ev->has_mapped == with_mapped);
            if (with_mapped) CHECK(ev->mapped == mapped);
        }
    }

    TEST_CASE("success round-trip: request sent, response correlated, mapped address emitted") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());

        auto out = h.drain_one();
        CHECK(out.to == remote);

        OpenSSLCrypto crypto;
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 54321);
        auto resp =
            build_check_success_response(stun_txn_of(to_span(out.bytes)), mapped, "bobpwd", crypto);
        REQUIRE(resp);
        h.deliver(remote, resp.value());

        auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Success);
        CHECK(ev->mapped == mapped);
        CHECK_FALSE(h.poll_event().has_value());
    }

    // Pins a deliberate deviation from RFC 8445 §7.2.5.2.1 (README, "Conformance
    // notes"): the RFC would set the pair to Failed; here the response is dropped
    // and the transaction stays open.
    TEST_CASE("response from a non-symmetric address is discarded") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();

        OpenSSLCrypto crypto;
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 1);
        auto resp =
            build_check_success_response(stun_txn_of(to_span(out.bytes)), mapped, "bobpwd", crypto);
        REQUIRE(resp);
        h.deliver(other, resp.value());  // wrong source address

        CHECK_FALSE(h.poll_event().has_value());
        CHECK_FALSE(h.tx.done());
    }

    TEST_CASE("response with a mismatched transaction id is ignored") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        (void)h.drain_one();

        OpenSSLCrypto crypto;
        TxnId other_txn{};
        for (auto& b : other_txn) b = std::byte{0xAA};
        auto resp = build_check_success_response(
            other_txn, TransportAddress::ipv4({203, 0, 113, 9}, 1), "bobpwd", crypto);
        REQUIRE(resp);
        h.deliver(remote, resp.value());

        CHECK_FALSE(h.poll_event().has_value());
        CHECK_FALSE(h.tx.done());
    }

    TEST_CASE("role conflict (487) response is surfaced distinctly from a generic error") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();

        OpenSSLCrypto crypto;
        auto resp = build_role_conflict_response(stun_txn_of(to_span(out.bytes)), "bobpwd", crypto);
        REQUIRE(resp);
        h.deliver(remote, resp.value());

        auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::RoleConflict);
        CHECK(ev->error_code == kErrRoleConflict);
    }

    TEST_CASE("a non-487 error response is a generic Error event") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();

        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Error;
        m.txn_id = stun_txn_of(to_span(out.bytes));
        m.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{400, "Bad Request"}});
        Bytes encoded = unwrap(encode(m));
        OpenSSLCrypto crypto;
        REQUIRE(add_message_integrity(encoded, to_span(short_term_key("bobpwd")), crypto));
        REQUIRE(add_fingerprint(encoded, crypto));
        h.deliver(remote, encoded);

        auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Error);
        CHECK(ev->error_code == 400);
    }

    TEST_CASE("no response before the RTO elapses: retransmits the identical request") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        auto first = h.drain_one();

        h.advance(std::chrono::milliseconds(500));
        auto second = h.drain_one();
        CHECK(second.bytes == first.bytes);
        CHECK(second.to == remote);
    }

    TEST_CASE("giving up after all retransmissions emits a Timeout event") {
        RetxPolicy fast{.rto = std::chrono::milliseconds(1),
                        .max_retrans = 1,
                        .backoff_factor = 1.0,
                        .final_wait_multiplier = 1.0};
        Harness h{Txn(fast)};
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        h.drain_outbound();

        h.advance(std::chrono::milliseconds(1));  // 1st retransmit
        h.drain_outbound();
        h.advance(std::chrono::milliseconds(1));  // gives up (max_retrans == 1)

        auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Timeout);
        CHECK(h.tx.done());
    }

    TEST_CASE("a datagram delivered after the transaction is already done is ignored") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();

        OpenSSLCrypto crypto;
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 54321);
        auto resp =
            build_check_success_response(stun_txn_of(to_span(out.bytes)), mapped, "bobpwd", crypto);
        REQUIRE(resp);
        h.deliver(remote, resp.value());
        REQUIRE(h.poll_event().has_value());  // consume the Success event
        REQUIRE(h.tx.done());

        // A duplicate/late copy of the same response must not produce a
        // second event.
        h.deliver(remote, resp.value());
        CHECK_FALSE(h.poll_event().has_value());
    }

    TEST_CASE("non-STUN garbage and undecodable STUN-shaped bytes are ignored") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        (void)h.drain_one();

        h.deliver(remote, Bytes{std::byte{0xFF}, std::byte{0x00}, std::byte{0x01}});
        CHECK_FALSE(h.poll_event().has_value());
        CHECK_FALSE(h.tx.done());

        // STUN-shaped (right magic cookie) but truncated body: is_stun()
        // passes but decode() fails.
        Bytes truncated(20, std::byte{0});
        auto* p = as_u8(truncated.data());
        store_be16(p, 0x0001);
        store_be16(p + 2, 4);  // claims a 4-byte body that isn't present
        store_be32(p + 4, kMagicCookie);
        h.deliver(remote, truncated);
        CHECK_FALSE(h.poll_event().has_value());
        CHECK_FALSE(h.tx.done());
    }

    TEST_CASE("a matching-txn-id message that is neither Success nor Error is ignored") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();

        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Indication;
        m.txn_id = stun_txn_of(to_span(out.bytes));
        Bytes encoded = unwrap(encode(m));
        h.deliver(remote, encoded);

        // RFC 8489 §6.3: only Success/Error responses can conclude a
        // transaction -- an Indication (or Request) echoing our txn id, e.g.
        // forged, must never cancel retransmission or finalize us.
        CHECK_FALSE(h.tx.done());
        CHECK_FALSE(h.poll_event().has_value());

        // A real, correctly signed response afterward still completes it.
        OpenSSLCrypto crypto;
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 54321);
        auto resp = build_check_success_response(m.txn_id, mapped, "bobpwd", crypto);
        REQUIRE(resp);
        h.deliver(remote, resp.value());
        auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Success);
        CHECK(h.tx.done());
    }

    TEST_CASE("a response with missing or wrong MESSAGE-INTEGRITY is discarded") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        // Unsigned success response: a real peer always signs with FINGERPRINT
        // + MESSAGE-INTEGRITY (RFC 8445 §7.3), so this must be rejected.
        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Success;
        m.txn_id = txn;
        m.attrs.push_back(Attr{kAttrXorMappedAddress,
                               XorMappedAddr{TransportAddress::ipv4({203, 0, 113, 9}, 54321)}});
        h.deliver(remote, unwrap(encode(m)));
        CHECK_FALSE(h.poll_event().has_value());
        CHECK_FALSE(h.tx.done());

        // Signed with the wrong password: still rejected.
        OpenSSLCrypto crypto;
        Bytes wrongly_signed = unwrap(encode(m));
        REQUIRE(
            add_message_integrity(wrongly_signed, to_span(short_term_key("not-bobpwd")), crypto));
        REQUIRE(add_fingerprint(wrongly_signed, crypto));
        h.deliver(remote, wrongly_signed);
        CHECK_FALSE(h.poll_event().has_value());
        CHECK_FALSE(h.tx.done());

        // The correctly signed response still completes the transaction.
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 54321);
        auto resp = build_check_success_response(txn, mapped, "bobpwd", crypto);
        REQUIRE(resp);
        h.deliver(remote, resp.value());
        auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Success);
        CHECK(h.tx.done());
    }

    // RFC 8489 §9.2.5 (via the shared validator): when every response fails
    // integrity verification, the terminal Timeout reports the violation
    // instead of a plain timeout.
    TEST_CASE("a transaction whose every response fails integrity reports the violation") {
        const RetxPolicy fast{.rto = std::chrono::milliseconds(10),
                              .max_retrans = 1,
                              .backoff_factor = 1.0,
                              .final_wait_multiplier = 1.0};
        Harness h{Txn(fast)};
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));
        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Success;
        m.txn_id = txn;
        m.attrs.push_back(Attr{kAttrXorMappedAddress,
                               XorMappedAddr{TransportAddress::ipv4({203, 0, 113, 9}, 54321)}});
        auto forged = unwrap(encode(m));
        OpenSSLCrypto crypto;
        REQUIRE(add_message_integrity(forged, to_span(short_term_key("not-the-peer-pwd")), crypto));
        REQUIRE(add_fingerprint(forged, crypto));
        h.deliver(remote, std::move(forged));
        CHECK_FALSE(h.poll_event().has_value());
        // Drive through the fast policy's retransmit + give-up ticks.
        h.advance(std::chrono::milliseconds(10));
        h.drain_outbound();
        h.advance(std::chrono::milliseconds(10));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Timeout);
        CHECK(ev->error.category == byoio::core::ErrorCategory::Auth);
        CHECK(ev->error.message.value_or("").find("integrity") != std::string::npos);
    }

    // RFC 8489 §9.1.4, the short-term rule a check's response goes by, has no
    // clause for an unsigned 400: a response with neither integrity attribute
    // is discarded, and a transaction whose every response is reports the
    // violation. The discard of an unsigned 400 that §9.2.5 has for long-term
    // credentials does not reach here. This one carries a correct FINGERPRINT,
    // so it comes to the integrity check, which is what it fails.
    TEST_CASE(
        "an unsigned 400 is no exception under short-term credentials: the violation is reported") {
        const RetxPolicy fast{.rto = std::chrono::milliseconds(10),
                              .max_retrans = 1,
                              .backoff_factor = 1.0,
                              .final_wait_multiplier = 1.0};
        Harness h{Txn(fast)};
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));
        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Error;
        m.txn_id = txn;
        m.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{400, "Bad Request"}});
        auto unsigned_400 = unwrap(encode(m));
        OpenSSLCrypto crypto;
        REQUIRE(add_fingerprint(unsigned_400, crypto));
        h.deliver(remote, std::move(unsigned_400));
        CHECK_FALSE(h.poll_event().has_value());
        h.advance(std::chrono::milliseconds(10));
        h.drain_outbound();
        h.advance(std::chrono::milliseconds(10));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Timeout);
        CHECK(ev->error.category == byoio::core::ErrorCategory::Auth);
        CHECK(ev->error.message == std::optional<std::string>{"response integrity violated"});
    }

    TEST_CASE("close() cancels retransmission and marks the transaction done") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd());
        (void)h.drain_one();
        CHECK_FALSE(h.tx.done());

        (void)h.tx.close();
        CHECK(h.tx.done());
        CHECK_FALSE(h.tx.poll_timeout().has_value());
    }

    TEST_CASE("USE-CANDIDATE is set on a nominating check") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.tx.set_now(TimePoint{});
        h.send(make_cmd(remote, /*use_candidate=*/true));
        auto out = h.drain_one();

        auto decoded = byoio::stun::decode(to_span(out.bytes));
        REQUIRE(decoded);
        bool found = false;
        for (const auto& a : decoded.value().attrs) {
            if (a.type == kAttrUseCandidate) found = true;
        }
        CHECK(found);
    }
}

// The v0.6 value-clock model: each transaction owns its time. A
// transaction seeded an hour ahead must not disturb a standalone
// transaction's schedule (the pre-v0.4 single static made agents on two
// threads race and re-arm each other's schedules).
TEST_CASE("per-instance clocks isolate transactions from each other's time") {
    const RetxPolicy fast{.rto = std::chrono::milliseconds(10),
                          .max_retrans = 1,
                          .backoff_factor = 1.0,
                          .final_wait_multiplier = 1.0};

    // Owner "a" runs an hour ahead on its own clock value.
    const TimePoint skewed = TimePoint{} + std::chrono::hours(1);
    Txn a{fast, skewed};
    CheckCmd ca = make_cmd();
    ca.peer = IceCredentials{"carol", "carolpwd"};
    (void)a.handle_write(ca);
    REQUIRE(a.poll_write().has_value());

    // Standalone "b" starts at the epoch.
    Txn b{fast, TimePoint{}};
    CheckCmd cb = make_cmd();
    cb.peer = IceCredentials{"dave", "davepwd"};
    (void)b.handle_write(cb);
    REQUIRE(b.poll_write().has_value());

    // b's retransmission fires at t0 + rto on the epoch timeline, no matter
    // that a's clock sits an hour ahead (a was also driven).
    (void)a.handle_timeout(skewed + std::chrono::milliseconds(10));
    (void)b.handle_timeout(TimePoint{} + std::chrono::milliseconds(10));
    CHECK(b.poll_write().has_value());  // b retransmitted on schedule
    CHECK(a.poll_write().has_value());  // a retransmitted on its own skew

    // And b's give-up still lands at t0 + 2*rto, not anywhere near a's hour.
    (void)b.handle_timeout(TimePoint{} + std::chrono::milliseconds(20));
    const auto done = b.poll_event();
    REQUIRE(done.has_value());
    CHECK(done->kind == CheckEvent::Kind::Timeout);
}

namespace {

// An unknown comprehension-required attribute: 0x7FFE is in the range every
// reader has to understand, and nothing defines it.
constexpr std::uint16_t kUnknownRequired = 0x7FFE;

// A check response of the class given, signed with the peer's password and
// with a FINGERPRINT, carrying `type` as a raw attribute where none is
// expected: after XOR-MAPPED-ADDRESS and before MESSAGE-INTEGRITY.
Bytes check_response(TxnId txn, MsgClass cls, std::optional<std::uint16_t> type) {
    OpenSSLCrypto crypto;
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = cls;
    m.txn_id = txn;
    m.attrs.push_back(Attr{kAttrXorMappedAddress, XorMappedAddr{remote}});
    if (cls == MsgClass::Error)
        m.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{487, "Role Conflict"}});
    if (type) m.attrs.push_back(Attr{*type, RawAttr{Bytes{std::byte{0x01}}}});
    Bytes bytes = unwrap(byoio::stun::encode(m));
    REQUIRE(byoio::stun::add_message_integrity(bytes, to_span(short_term_key("bobpwd")), crypto));
    REQUIRE(byoio::stun::add_fingerprint(bytes, crypto));
    return bytes;
}

}  // namespace

// RFC 8489 §6.3.3 and §6.3.4, for the response to a connectivity check: one
// carrying an unknown comprehension-required attribute is discarded, and the
// transaction is considered to have failed. Both used to be taken as what
// they said -- the error as a role conflict, whatever its ERROR-CODE said.
TEST_SUITE("CheckClientTransaction: a response with an unknown comprehension-required attribute") {
    TEST_CASE(
        "A success carrying one is discarded, and the transaction goes on to a good response") {
        CheckTxnTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd());
        const auto txn = stun_txn_of(to_span(h.drain_one().bytes));

        h.deliver(remote, check_response(txn, MsgClass::Success, kUnknownRequired));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tx.done());

        h.advance(std::chrono::milliseconds(500));
        CHECK(h.tx.poll_write().has_value());

        h.deliver(remote, check_response(txn, MsgClass::Success, std::nullopt));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Success);
        CHECK(ev->has_mapped);
        CHECK(ev->mapped == remote);
        CHECK(h.tx.done());
    }

    TEST_CASE("An error response carrying one is discarded, not taken as its error code") {
        CheckTxnTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd());
        const auto txn = stun_txn_of(to_span(h.drain_one().bytes));

        h.deliver(remote, check_response(txn, MsgClass::Error, kUnknownRequired));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tx.done());

        h.deliver(remote, check_response(txn, MsgClass::Success, std::nullopt));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Success);
        CHECK(h.tx.done());

        // The same error without the attribute is the role conflict it says.
        Harness plain;
        plain.send(make_cmd());
        const auto other = stun_txn_of(to_span(plain.drain_one().bytes));
        plain.deliver(remote, check_response(other, MsgClass::Error, std::nullopt));
        const auto conflict = plain.poll_event();
        REQUIRE(conflict.has_value());
        CHECK(conflict->kind == CheckEvent::Kind::RoleConflict);
        CHECK(conflict->error_code == 487);
    }
}

// RFC 8489 §6.3.3 has a client ignore a mapped address of a family it does
// not support; the decoder leaves it out of the response. So it is a success
// without one (RFC 8445 §7.2.5.3.1: no mapping is learned), and the check
// succeeds as one, at once. Until it was so, the response did not decode, and
// the check went on retransmitting to a timeout.
TEST_SUITE("CheckClientTransaction: a mapped address of an unsupported family") {
    TEST_CASE("a success carrying one succeeds with no mapped address, at once") {
        CheckTxnTestAccess::set_now(TimePoint{});
        OpenSSLCrypto crypto;
        Harness h;
        h.send(make_cmd());
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));
        StunMessage response;
        response.method = kMethodBinding;
        response.cls = MsgClass::Success;
        response.txn_id = txn;
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 54321);
        response.attrs.push_back(Attr{kAttrXorMappedAddress, AttrValue{XorMappedAddr{mapped}}});
        // 0x04 is defined by no RFC.
        Bytes bytes =
            with_address_family(unwrap(byoio::stun::encode(response)), kAttrXorMappedAddress, 0x04);
        REQUIRE(
            byoio::stun::add_message_integrity(bytes, to_span(short_term_key("bobpwd")), crypto));
        REQUIRE(byoio::stun::add_fingerprint(bytes, crypto));

        // What the message is: a success with no mapped address, its integrity
        // and fingerprint attributes as they were. The control: with the family
        // byte as it was written, the same response carries its mapped address.
        const auto decoded = byoio::stun::decode(to_span(bytes));
        REQUIRE(decoded);
        CHECK(count_attr(decoded.value(), kAttrXorMappedAddress) == 0);
        CHECK(count_attr(decoded.value(), kAttrMessageIntegrity) == 1);
        CHECK(count_attr(decoded.value(), kAttrFingerprint) == 1);
        Harness plain;
        plain.send(make_cmd());
        const auto other = stun_txn_of(to_span(plain.drain_one().bytes));
        response.txn_id = other;
        Bytes good = unwrap(byoio::stun::encode(response));
        REQUIRE(
            byoio::stun::add_message_integrity(good, to_span(short_term_key("bobpwd")), crypto));
        REQUIRE(byoio::stun::add_fingerprint(good, crypto));
        plain.deliver(remote, std::move(good));
        const auto with = plain.poll_event();
        REQUIRE(with.has_value());
        CHECK(with->kind == CheckEvent::Kind::Success);
        CHECK(with->has_mapped);
        CHECK(with->mapped == mapped);

        h.deliver(remote, std::move(bytes));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Success);
        CHECK_FALSE(ev->has_mapped);
        // At once, and nothing waited for since.
        CHECK(h.tx.done());
        CHECK(!h.tx.poll_timeout().has_value());
        h.advance(std::chrono::milliseconds(500));
        h.advance(std::chrono::seconds(40));
        CHECK(!h.tx.poll_write().has_value());
        CHECK(!h.tx.poll_timeout().has_value());
        CHECK(!h.poll_event().has_value());
    }
}
