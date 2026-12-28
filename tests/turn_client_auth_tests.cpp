#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/null_crypto.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/turn/attr.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/codec.hpp"
#include "doctest.h"
#include "turn_client_support.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;

using namespace byoio::test;

TEST_SUITE("TurnClient sans-IO: 438 Stale Nonce and lifecycle edges") {
    TEST_CASE("Allocate 401 then 438 Stale Nonce then re-issue succeeds") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));

        // 401 challenge: learn realm + nonce, re-issue.
        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        CHECK(!h.poll_event().has_value());
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));

        // 438 Stale Nonce: refresh nonce only, re-issue again.
        h.deliver(make_error(txn2, kMethodAllocate, 438, "Stale Nonce", "example.org", "nonce456"));
        CHECK(!h.poll_event().has_value());
        const auto out3 = h.drain_one();
        const auto txn3 = turn_txn_of(to_span(out3.bytes));
        CHECK(txn3 != txn2);

        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(sign(make_alloc_success(txn3, relayed, srflx, 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.allocated());
    }

    TEST_CASE("Channel refresh timer fires at 540s") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // Grant a long allocation lifetime (3600s) so the allocation-refresh
        // timer (3540s) does not collide with the channel-refresh timer (540s).
        allocate_ok(h, 3600);

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 50}, 5000);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_channelbind_success(txn2)));
        (void)h.poll_event();

        // Advance 540s (channel lifetime 600 - 60): channel refresh should fire.
        // ChannelBind also installs a permission (RFC 8656 §12.2), whose 240s refresh
        // is due at the same clock advance, so drain all outbound and confirm a
        // ChannelBind refresh is among them.
        h.advance(std::chrono::seconds(540));
        bool found_channel_bind = false;
        while (auto o = h.tc.poll_write()) {
            auto r = byoio::turn::decode(to_span(o->bytes));
            if (r && r.value().method == kMethodChannelBind) found_channel_bind = true;
        }
        CHECK(found_channel_bind);
    }

    TEST_CASE("Cancel signal closes the client and drops pending outbound") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        (void)h.drain_one();  // Allocate request enqueued and drained

        TurnClientSignal sig{};
        sig.kind = TurnClientSignal::Kind::Cancel;
        (void)h.tc.handle_event(sig);

        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_write().has_value());  // pending outbound was cleared
        CHECK(!h.poll_event().has_value());
    }

    TEST_CASE("Commands before Allocate are rejected with no outbound") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);

        CHECK(
            !h.tc.handle_write(make_cmd(TurnClientCmd::Kind::CreatePermission, peer)).has_value());
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Refresh)).has_value());
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100))
                   .has_value());
        CHECK(
            !h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendTo, peer, 0, from_hex("deadbeef")))
                 .has_value());
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100,
                                          from_hex("cafebabe")))
                   .has_value());
        CHECK(!h.tc.poll_write().has_value());  // nothing was sent
    }

    TEST_CASE("A second Allocate while not idle is rejected") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        (void)h.drain_one();
        // state_ is Allocating now; a second Allocate must be rejected.
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)).has_value());
    }

    TEST_CASE("Allocate with optional attrs emits family/lifetime/reservation-token") {
        // A requested address family and a reservation token are never in one
        // request: RFC 8656 §7.1 has the client leave REQUESTED-ADDRESS-FAMILY
        // out of an Allocate that carries a RESERVATION-TOKEN, and the client
        // refuses the two together (turn_client_even_port_tests.cpp). So the
        // family is asked for with a lifetime here, and the token with one.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        bool with_family = false;
        SUBCASE("a requested address family, with a lifetime") {
            with_family = true;
        }
        SUBCASE("a reservation token, with a lifetime") {}
        h.send(with_family ? make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, 300, kFamilyIpv4)
                           : make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, 300, {},
                                      0x0123456789ABCDEFULL));
        const auto out = h.drain_one();
        auto r = byoio::turn::decode(to_span(out.bytes));
        REQUIRE(r);
        bool has_family = false, has_lifetime = false, has_token = false;
        for (const auto& a : r.value().attrs) {
            if (a.type == kAttrRequestedAddressFamily) has_family = true;
            if (a.type == kAttrLifetime) has_lifetime = true;
            if (a.type == kAttrReservationToken) has_token = true;
        }
        CHECK(has_family == with_family);
        CHECK(has_lifetime);
        CHECK(has_token == !with_family);
    }

    TEST_CASE("Short lifetime (<=60s) arms the refresh at half the lifetime") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        h.deliver(make_error(turn_txn_of(to_span(out.bytes)), kMethodAllocate, 401,
                             "Unauthenticated", "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        // Grant 30s: refresh = 30 - min(60, 15) = 15s. The old fixed -60s
        // clamped to a zero delay, firing a Refresh transaction on every
        // timer tick (a refresh storm against short-lifetime servers).
        h.deliver(sign(make_alloc_success(turn_txn_of(to_span(out2.bytes)),
                                          TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                          TransportAddress::ipv4({192, 0, 2, 1}, 32853), 30)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev->lifetime == 30);
        CHECK(h.tc.allocated());

        h.advance(std::chrono::seconds(14));
        CHECK(!h.tc.poll_write().has_value());  // not yet
        h.advance(std::chrono::seconds(1));
        const auto refresh = h.tc.poll_write();
        REQUIRE(refresh.has_value());
        const auto msg = byoio::turn::decode(to_span(refresh->bytes));
        REQUIRE(msg.has_value());
        CHECK(msg.value().method == kMethodRefresh);
    }
}

TEST_SUITE("TurnClient sans-IO: response validation") {
    TEST_CASE("an unsigned success response is discarded once the request was signed") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));

        // Force a challenge round so the pending Allocate becomes "signed".
        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        (void)h.poll_event();
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));

        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        // Deliberately unsigned, unlike the real server's response would be.
        h.deliver(make_alloc_success(txn2, relayed, srflx, 600));

        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        // The transaction is still alive: a correctly signed response later
        // still completes it normally.
        h.deliver(sign(make_alloc_success(txn2, relayed, srflx, 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.allocated());
    }

    // RFC 8489 §9.2.5: "If the response is an error response with an error
    // code of 400 (Bad Request) and does not contain either the
    // MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 attribute, then the
    // response MUST be discarded, as if it were never received." The
    // section's note: the 400 "will never reach the application, resulting
    // in a timeout". The clause is not about whether the request was signed,
    // so it holds for the first Allocate too. Taken as a response that
    // failed its integrity check, it was reported as that failure at
    // give-up; answering the first request, it was reported as an error.
    TEST_CASE("an unsigned 400 is discarded, and the transaction ends in a timeout") {
        bool challenged = true;
        SUBCASE("answering the signed Allocate") {}
        SUBCASE("answering the first request, before any challenge") {
            challenged = false;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        auto request = h.drain_one();
        auto txn = turn_txn_of(to_span(request.bytes));
        if (challenged) {
            h.deliver(make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org",
                                 "nonce123"));
            (void)h.poll_event();
            request = h.drain_one();
            txn = turn_txn_of(to_span(request.bytes));
        }

        h.deliver(make_error(txn, kMethodAllocate, 400, "Bad Request"));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());
        // As if never received: the request is retransmitted at its RTO, and
        // the transaction goes on to give up.
        h.advance(std::chrono::milliseconds(500));
        const auto again = h.drain_one();
        CHECK(again.bytes == request.bytes);
        h.advance(std::chrono::seconds(10));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.category == ErrorCategory::Transaction);
        CHECK(ev->error.code == 0);
        CHECK(ev->error.message == std::optional<std::string>{"request timeout"});
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());
    }

    // A 400 that carries MESSAGE-INTEGRITY is judged by that: signed with the
    // request's key, it is the server's own answer, and is reported.
    TEST_CASE("a 400 signed with the request's key is reported as the server's answer") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));
        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        (void)h.poll_event();
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));

        h.deliver(sign(make_error(txn2, kMethodAllocate, 400, "Bad Request")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.category == ErrorCategory::Transaction);
        CHECK(ev->error.code == 400);
        CHECK(ev->error.message == std::optional<std::string>{"Bad Request"});
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());
    }

    TEST_CASE("a Request-class datagram echoing our transaction id does not cancel it") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));

        TurnMessage forged;
        forged.method = kMethodAllocate;
        forged.cls = MsgClass::Request;
        forged.txn_id = txn;
        h.deliver(unwrap(byoio::turn::encode(forged)));

        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_alloc_success(txn2, TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                          TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.allocated());
    }

    TEST_CASE("a response signed with MESSAGE-INTEGRITY-SHA256 is accepted") {
        // RFC 8489 §9.2.5 (TURN always uses long-term creds, RFC 8656 §5):
        // the response may carry either MESSAGE-INTEGRITY or
        // MESSAGE-INTEGRITY-SHA256 regardless of which the request used.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));

        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        (void)h.poll_event();
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));

        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(sign_sha256(make_alloc_success(txn2, relayed, srflx, 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.allocated());
    }

    TEST_CASE("a response for the wrong method is ignored") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));

        // A CreatePermission-success shape claiming our Allocate's txn id.
        h.deliver(sign(make_createperm_success(txn)));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_alloc_success(txn2, TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                          TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.allocated());
    }
}

TEST_SUITE("TurnClient sans-IO: SHA256 HMAC uses the MD5-derived key (no negotiation)") {
    // byoio::crypto::NullCrypto's HMAC ignores its key entirely, so the suite above can't
    // distinguish a correctly- from an incorrectly-keyed SHA256 response.
    // These tests use real OpenSSL HMACs to actually exercise key reuse.
    using RealClient = TurnClient<byoio::crypto::OpenSSLCrypto>;
    TEST_CASE("a response signed with HMAC-SHA256 over the MD5 ha1 is accepted") {
        RealClient::Credentials realCreds{"alice", "example.org", "secret", ""};
        RealClient tc{server, realCreds};
        tc.set_now(TimePoint{});
        (void)tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate));
        auto out = tc.poll_write();
        REQUIRE(out.has_value());
        const auto txn = turn_txn_of(to_span(out->bytes));

        tc.handle_read({server, make_error(txn, kMethodAllocate, 401, "Unauthenticated",
                                           "example.org", "nonce123")});
        auto out2 = tc.poll_write();
        REQUIRE(out2.has_value());
        const auto txn2 = turn_txn_of(to_span(out2->bytes));

        // RFC 8489 §9.2.2 (inherited via RFC 8656 §5): this challenge lists
        // no password algorithm, so none is named and the key is the
        // MD5-derived ha1, whichever integrity attribute carries the MAC.
        byoio::crypto::OpenSSLCrypto crypto;
        auto key = byoio::stun::long_term_key_md5("alice", "example.org", "secret", crypto);
        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        auto resp = make_alloc_success(txn2, relayed, srflx, 600);
        REQUIRE(byoio::stun::add_message_integrity_sha256(resp, to_span(key), crypto));
        tc.handle_read({server, resp});

        auto ev = tc.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(tc.allocated());
    }

    TEST_CASE("a response signed with HMAC-SHA256 over the wrong key is rejected") {
        RealClient::Credentials realCreds{"alice", "example.org", "secret", ""};
        RealClient tc{server, realCreds};
        tc.set_now(TimePoint{});
        (void)tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate));
        auto out = tc.poll_write();
        REQUIRE(out.has_value());
        const auto txn = turn_txn_of(to_span(out->bytes));

        tc.handle_read({server, make_error(txn, kMethodAllocate, 401, "Unauthenticated",
                                           "example.org", "nonce123")});
        auto out2 = tc.poll_write();
        REQUIRE(out2.has_value());
        const auto txn2 = turn_txn_of(to_span(out2->bytes));

        byoio::crypto::OpenSSLCrypto crypto;
        const Bytes wrong_key(16, std::byte{0xAA});
        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        auto resp = make_alloc_success(txn2, relayed, srflx, 600);
        REQUIRE(byoio::stun::add_message_integrity_sha256(resp, to_span(wrong_key), crypto));
        tc.handle_read({server, resp});

        CHECK(!tc.poll_event().has_value());
        CHECK(!tc.allocated());
    }

    // RFC 8489 §9.2.5: "If the response is an error response with an error
    // code of 438 (Stale Nonce), the client MUST retry the request, using the
    // new NONCE attribute supplied in the 438 (Stale Nonce) response."
    // Section 9.2.4 has the 438 carry REALM, and nothing has it be the realm
    // the request had. Retried only with the same realm, a server whose realm
    // had changed was refused as a repeated challenge, and the Allocate
    // failed. It is retried now under the realm the 438 carries, and signed
    // under a key derived from that realm -- with the real client, since
    // NullCrypto's HMAC cannot tell one key from another.
    TEST_CASE("a 438 carrying another realm is retried under it, key included") {
        RealClient::Credentials realCreds{"alice", "example.org", "secret", ""};
        RealClient tc{server, realCreds};
        tc.set_now(TimePoint{});
        (void)tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate));
        auto out = tc.poll_write();
        REQUIRE(out.has_value());
        tc.handle_read({server, make_error(turn_txn_of(to_span(out->bytes)), kMethodAllocate, 401,
                                           "Unauthenticated", "example.org", "nonce123")});
        auto out2 = tc.poll_write();
        REQUIRE(out2.has_value());

        tc.handle_read({server, make_error(turn_txn_of(to_span(out2->bytes)), kMethodAllocate, 438,
                                           "Stale Nonce", "other.example", "nonce456")});
        auto out3 = tc.poll_write();
        REQUIRE(out3.has_value());
        CHECK(!tc.poll_event().has_value());

        // The retry carries the 438's realm and nonce, the username, and an
        // integrity attribute that is the key derived under that realm, and
        // not the one derived under the first realm.
        auto decoded = byoio::turn::decode(to_span(out3->bytes));
        REQUIRE(decoded);
        const auto& m = decoded.value();
        CHECK(m.method == kMethodAllocate);
        CHECK(text_attr_of(m, kAttrRealm) == std::optional<std::string>{"other.example"});
        CHECK(text_attr_of(m, kAttrNonce) == std::optional<std::string>{"nonce456"});
        CHECK(text_attr_of(m, kAttrUsername) == std::optional<std::string>{"alice"});
        CHECK(has_attr(m, kAttrMessageIntegrity));
        byoio::crypto::OpenSSLCrypto crypto;
        auto key_new = long_term_key_md5("alice", "other.example", "secret", crypto);
        auto key_old = long_term_key_md5("alice", "example.org", "secret", crypto);
        auto under_new = verify_message_integrity(to_span(out3->bytes), to_span(key_new), crypto);
        REQUIRE(under_new);
        CHECK(under_new.value());
        auto under_old = verify_message_integrity(to_span(out3->bytes), to_span(key_old), crypto);
        REQUIRE(under_old);
        CHECK(!under_old.value());

        // And the transaction goes on under that key: a success signed with
        // the first realm's is not accepted, and one signed with the new
        // realm's allocates.
        const auto txn3 = m.txn_id;
        const auto relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        const auto srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        auto stale = make_alloc_success(txn3, relayed, srflx, 600);
        REQUIRE(add_message_integrity(stale, to_span(key_old), crypto));
        tc.handle_read({server, stale});
        CHECK(!tc.poll_event().has_value());
        CHECK(!tc.allocated());
        auto resp = make_alloc_success(txn3, relayed, srflx, 600);
        REQUIRE(add_message_integrity(resp, to_span(key_new), crypto));
        tc.handle_read({server, resp});
        auto ev = tc.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(tc.allocated());
    }
}

// ---- Requests that cannot be built ------------------------------------------
//
// A signed request carries the realm the server last challenged with. A large
// enough realm leaves no room for MESSAGE-INTEGRITY on some requests while
// others still fit. The client used to handle that failure only by returning
// it: a challenge too large to re-issue under left it in Allocating with no
// transaction and no event, a request the application made left an unarmed
// transaction behind, and one a timer fired was dropped without a word, so
// the binding quietly stopped being refreshed.
TEST_SUITE("TurnClient sans-IO: a request that cannot be built") {
    const TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
    constexpr std::uint16_t channel = 0x4000;
    constexpr std::size_t large_realm_size = 65470;
    const auto signed_message_limit =
        std::optional<std::string>{"security attribute would exceed message length"};

    // A Refresh success granting `lifetime` seconds, signed as the client
    // requires for a response to a signed request.
    Bytes make_refresh_success(TxnId txn, std::uint32_t lifetime) {
        TurnMessage m;
        m.method = kMethodRefresh;
        m.cls = MsgClass::Success;
        m.txn_id = txn;
        m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{lifetime}}});
        return sign(unwrap(byoio::turn::encode(m)));
    }

    // Leaves the client allocated with `channel` bound and signing with a
    // 65,470-byte realm, with the clock at 60 s. The allocation's refresh is
    // answered with a 401 carrying that realm. It fits the re-issued Refresh
    // (48 bytes besides the realm, before MESSAGE-INTEGRITY is appended) but
    // not a CreatePermission (60) nor a ChannelBind (68): the message may be
    // at most 65531 bytes when the attribute is appended to it. The binding's
    // own refresh falls due at 540 s and the allocation's next one at 600 s;
    // the permission the binding installed is refreshed at 240 s and expires
    // at 300 s.
    void adopt_large_realm(Harness & h) {
        const std::string large(large_realm_size, 'r');
        allocate_ok(h, 120);
        bind_for_expiry(h, peer, channel);

        h.advance(std::chrono::seconds(60));
        const auto refresh = h.drain_one();
        h.deliver(make_error(turn_txn_of(to_span(refresh.bytes)), kMethodRefresh, 401,
                             "Unauthenticated", large, "nonce-9"));
        const auto reissued = h.drain_one();
        const auto decoded = byoio::turn::decode(to_span(reissued.bytes));
        REQUIRE(decoded.has_value());
        CHECK(text_attr_of(decoded.value(), kAttrRealm) == std::optional<std::string>{large});
        h.deliver(make_refresh_success(turn_txn_of(to_span(reissued.bytes)), 600));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::AllocationRefreshed);
    }

    TEST_CASE(
        "A first challenge too large to re-issue under ends the Allocate and leaves the client "
        "idle") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto txn = turn_txn_of(to_span(h.drain_one().bytes));
        // 65,490 bytes: the 401 itself still encodes, the signed re-issue has
        // no room left.
        h.deliver(make_error(txn, kMethodAllocate, 401, "Unauthenticated", std::string(65490, 'r'),
                             "nonce-1"));

        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.message == signed_message_limit);
        CHECK(h.poll_event() == std::nullopt);

        // Idle again, and the challenge's credentials were not adopted: the
        // next Allocate goes out unsigned and completes the usual dance.
        REQUIRE(h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)).has_value());
        const auto again = h.drain_one();
        const auto again_decoded = byoio::turn::decode(to_span(again.bytes));
        REQUIRE(again_decoded.has_value());
        CHECK_FALSE(has_attr(again_decoded.value(), kAttrMessageIntegrity));
        h.deliver(make_error(turn_txn_of(to_span(again.bytes)), kMethodAllocate, 401,
                             "Unauthenticated", "example.org", "nonce123"));
        const auto reissued = byoio::turn::decode(to_span(h.drain_one().bytes));
        REQUIRE(reissued.has_value());
        CHECK(text_attr_of(reissued.value(), kAttrRealm) ==
              std::optional<std::string>{"example.org"});
    }

    TEST_CASE(
        "A request the application makes that cannot be signed leaves no transaction behind") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        adopt_large_realm(h);
        auto r = h.tc.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4001));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message == signed_message_limit);
        CHECK(h.tc.poll_write() == std::nullopt);

        // ConnectionFailed reports one event per pending transaction, carrying
        // its peer and channel; with none it reports a single unattributed one.
        REQUIRE(h.tc.handle_event(TurnClientSignal{TurnClientSignal::Kind::ConnectionFailed})
                    .has_value());
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->channel == 0);
        CHECK(ev->peer == TransportAddress{});
        CHECK(h.poll_event() == std::nullopt);
    }

    TEST_CASE("A refresh a timer fires that cannot be signed is reported and retried") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        adopt_large_realm(h);

        // Events of one tick, 60 s -> 540 s, when the binding's refresh falls
        // due. The permission the binding installed (300 s) expires on the
        // way; that is unrelated to what is being checked.
        const auto tick = [&](Duration d) {
            std::vector<TurnClientEvent> events;
            h.advance(d);
            while (auto ev = h.poll_event()) events.push_back(std::move(*ev));
            return events;
        };
        // The report about the binding's own refresh, if there is one.
        const auto report_about = [](const std::vector<TurnClientEvent>& events) {
            const TurnClientEvent* found = nullptr;
            for (const auto& ev : events) {
                // The binding lives to 600 s: nothing may have expired it yet.
                CHECK(ev.kind != TurnClientEvent::Kind::ChannelExpired);
                if (ev.kind == TurnClientEvent::Kind::Error && ev.channel == channel) {
                    found = &ev;
                }
            }
            return found;
        };

        const auto first = tick(std::chrono::seconds(480));
        const auto* report = report_about(first);
        REQUIRE(report != nullptr);
        CHECK(report->error.message == signed_message_limit);
        CHECK(h.tc.poll_write() == std::nullopt);

        // The one-shot timer was consumed to start the request, so a retry is
        // armed (bounded by the binding's lifetime, as for a timed-out one).
        // It fails the same way, and the application is told again.
        const auto retry = h.tc.poll_timeout();
        REQUIRE(retry.has_value());
        CHECK(*retry < TimePoint{} + std::chrono::seconds(600));
        const auto second = tick(*retry - test_now);
        const auto* again = report_about(second);
        REQUIRE(again != nullptr);
        CHECK(again->error.message == signed_message_limit);
        CHECK(h.tc.poll_write() == std::nullopt);
    }

    TEST_CASE(
        "A permission's refresh a timer fires that cannot be signed is a PermissionError, and is "
        "retried") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        adopt_large_realm(h);

        // The binding installed a permission for its peer too (RFC 8656
        // §12.1): 300 s long, its refresh due at 240 s, the earliest timer
        // there is. A signed CreatePermission is 12 bytes longer than the
        // Refresh that did fit under the adopted realm, so the timer that
        // fires the request consumes itself and the request is reported as
        // not started: by the failure of its own kind. The peer it names is
        // the permission's, an IP-wide address with no port
        // (permission_key()), as a `PermissionExpired` names it.
        CHECK(h.tc.poll_timeout() == TimePoint{} + std::chrono::seconds(240));
        h.advance(std::chrono::seconds(180));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::PermissionError);
        CHECK(ev->peer == permission_key(peer));
        CHECK(ev->channel == 0);
        CHECK(ev->error.message == signed_message_limit);
        CHECK(h.poll_event() == std::nullopt);
        CHECK(h.tc.poll_write() == std::nullopt);

        // As for a binding's refresh that could not be signed: a retry is
        // armed inside the permission's remaining lifetime, and the retry
        // comes to the same report.
        const auto retry = h.tc.poll_timeout();
        REQUIRE(retry.has_value());
        CHECK(*retry > test_now);
        CHECK(*retry < TimePoint{} + std::chrono::seconds(300));
        h.advance(*retry - test_now);
        const auto again = h.poll_event();
        REQUIRE(again.has_value());
        CHECK(again->kind == TurnClientEvent::Kind::PermissionError);
        CHECK(again->peer == permission_key(peer));
        CHECK(again->channel == 0);
        CHECK(again->error.message == signed_message_limit);
        CHECK(h.poll_event() == std::nullopt);
        CHECK(h.tc.poll_write() == std::nullopt);
    }
}

TEST_SUITE("TurnClient: password algorithms (RFC 8489 §9.2.5)") {
    // Real HMACs throughout: NullCrypto's cannot tell one key from another.
    // The rules are the STUN client's, pinned in stun_auth_tests.cpp -- both
    // clients refuse, echo and choose through byoio::stun::read_challenge_
    // algorithms(). What is this client's own is that its credentials outlive
    // a transaction, and that a re-issue takes the old signature off.
    using RealClient = TurnClient<byoio::crypto::OpenSSLCrypto>;
    using byoio::crypto::OpenSSLCrypto;

    struct RealHarness {
        RealClient tc;
        RealHarness() : tc(server, RealClient::Credentials{"alice", "example.org", "secret", ""}) {
            tc.set_now(test_now);
            // The first request of every test here: an Allocate, which the
            // server challenges.
            TurnClientCmd allocate{};
            allocate.kind = TurnClientCmd::Kind::Allocate;
            REQUIRE(tc.handle_write(allocate));
        }
        Bytes take() {
            auto out = tc.poll_write();
            REQUIRE(out);
            return out->bytes;
        }
        void deliver(Bytes bytes) { REQUIRE(tc.handle_read({server, std::move(bytes)})); }
    };

    Bytes key_of(std::uint16_t algorithm) {
        return *byoio::stun::long_term_key_for("alice", "example.org", "secret", algorithm,
                                               OpenSSLCrypto{});
    }

    bool verifies(ByteSpan raw, const Bytes& key, bool sha256) {
        OpenSSLCrypto crypto;
        const auto verdict =
            sha256 ? byoio::stun::verify_message_integrity_sha256(raw, to_span(key), crypto)
                   : byoio::stun::verify_message_integrity(raw, to_span(key), crypto);
        return verdict && verdict.value();
    }

    // SHA-256 behind an unassigned algorithm that has parameters of its own:
    // the first supported one is SHA-256, and the list has to go back as it came.
    PwdAlgorithms listed_sha256() {
        PwdAlgorithms list;
        list.algs.push_back({0x7fff, Bytes{std::byte{1}, std::byte{2}}});
        list.algs.push_back({kPwdAlgSha256, {}});
        list.algs.push_back({kPwdAlgMd5, {}});
        return list;
    }

    // Nonces as canned challenges carry them. A client reads only the cookie.
    const std::string kAnnouncing = "obMatJos2gAAA" + std::string(40, 'q');
    const std::string kPlain = "nonce123";
    const std::string kSilent = "obMatJos2AAAA" + std::string(40, 'q');

    // A 401 or a 438 to an Allocate, from a server that supports RFC 8489.
    Bytes make_challenge(TxnId txn, std::uint16_t code, std::string nonce,
                         const std::optional<PwdAlgorithms>& list) {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Error;
        m.txn_id = txn;
        m.attrs.push_back(shared_attr(
            kAttrErrorCode,
            AttrValue{ErrorCode{code, code == 401 ? "Unauthenticated" : "Stale Nonce"}}));
        m.attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
        m.attrs.push_back(shared_attr(kAttrNonce, AttrValue{TextAttr{std::move(nonce)}}));
        if (list) m.attrs.push_back(shared_attr(kAttrPasswordAlgorithms, AttrValue{*list}));
        return unwrap(byoio::turn::encode(m));
    }

    // An Allocate success signed with `sha256`'s attribute under `key`, and
    // carrying `nonce` when it has one.
    Bytes make_success(TxnId txn, const Bytes& key, bool sha256,
                       std::optional<std::string> nonce = std::nullopt) {
        auto message = byoio::turn::decode(
            to_span(make_alloc_success(txn, TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                       TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600)));
        REQUIRE(message);
        if (nonce) {
            message.value().attrs.push_back(
                shared_attr(kAttrNonce, AttrValue{TextAttr{std::move(*nonce)}}));
        }
        Bytes enc = unwrap(byoio::turn::encode(message.value()));
        OpenSSLCrypto crypto;
        const auto ok = sha256
                            ? byoio::stun::add_message_integrity_sha256(enc, to_span(key), crypto)
                            : byoio::stun::add_message_integrity(enc, to_span(key), crypto);
        REQUIRE(ok);
        return enc;
    }

    struct Sent {
        std::optional<PwdAlgorithms> list;
        std::optional<std::uint16_t> algorithm;
        std::size_t sha1 = 0;
        std::size_t sha256 = 0;
        std::string nonce;
    };

    Sent read(const Bytes& raw) {
        auto message = byoio::turn::decode(to_span(raw));
        REQUIRE(message);
        Sent out;
        if (auto list = password_algorithms_of(message.value())) out.list = std::move(list);
        out.algorithm = password_algorithm_of(message.value());
        out.sha1 = count_attr(message.value(), kAttrMessageIntegrity);
        out.sha256 = count_attr(message.value(), kAttrMessageIntegritySha256);
        out.nonce = text_of_attr(message.value(), kAttrNonce).value_or("");
        return out;
    }

    // A request that negotiated `algorithm` out of `list`: it carries the
    // list as it came, names the algorithm, and is signed with
    // MESSAGE-INTEGRITY-SHA256 under that algorithm's key -- with no
    // MESSAGE-INTEGRITY beside it.
    void check_negotiated(const Bytes& raw, const PwdAlgorithms& list, std::uint16_t algorithm) {
        const auto sent = read(raw);
        REQUIRE(sent.list);
        CHECK(*sent.list == list);
        CHECK(sent.algorithm == algorithm);
        CHECK(sent.sha256 == 1);
        CHECK(sent.sha1 == 0);
        CHECK(verifies(to_span(raw), key_of(algorithm), true));
    }

    // The client's refusal of a challenge: an authentication error saying
    // `why`, nothing allocated, nothing more to send.
    void check_refused(RealHarness & h, std::uint16_t code, std::string_view why) {
        CHECK_FALSE(h.tc.poll_write().has_value());
        CHECK_FALSE(h.tc.allocated());
        const auto event = h.tc.poll_read();
        REQUIRE(event);
        CHECK(event->kind == TurnClientEvent::Kind::Error);
        CHECK(event->error.category == ErrorCategory::Auth);
        CHECK(event->error.code == code);
        CHECK(event->error.message == std::optional<std::string>{std::string{why}});
    }

    // The first exchange: the unsigned Allocate, and the listed challenge
    // answered for it. Returns the bytes of the re-issued request.
    Bytes negotiate(RealHarness & h) {
        const auto probe = h.take();
        const auto probe_shape = read(probe);
        // §9.2.3.1: "the first request is sent as if there were no
        // authentication or message integrity applied".
        CHECK_FALSE(probe_shape.list.has_value());
        CHECK_FALSE(probe_shape.algorithm.has_value());
        CHECK(probe_shape.sha1 == 0);
        CHECK(probe_shape.sha256 == 0);
        h.deliver(make_challenge(turn_txn_of(to_span(probe)), 401, kAnnouncing, listed_sha256()));
        const auto retry = h.take();
        check_negotiated(retry, listed_sha256(), kPwdAlgSha256);
        CHECK(read(retry).nonce == kAnnouncing);
        CHECK_FALSE(h.tc.poll_read().has_value());
        return retry;
    }

    TEST_CASE(
        "a challenge that lists algorithms is answered with the list, the first supported "
        "one, and MESSAGE-INTEGRITY-SHA256") {
        RealHarness h;
        const auto retry = negotiate(h);
        h.deliver(make_success(turn_txn_of(to_span(retry)), key_of(kPwdAlgSha256), true));
        const auto event = h.tc.poll_read();
        REQUIRE(event);
        CHECK(event->kind == TurnClientEvent::Kind::Allocated);
    }

    TEST_CASE("a challenge whose nonce announces algorithms it does not list is not retried") {
        // §9.2.5: the client "MUST NOT retry the request with a new transaction".
        RealHarness h;
        const auto probe = h.take();
        std::uint16_t code = 401;
        SUBCASE("a 401") {}
        SUBCASE("a 438") {
            code = 438;
        }
        h.deliver(make_challenge(turn_txn_of(to_span(probe)), code, kAnnouncing, std::nullopt));
        check_refused(h, code, kRefusalDroppedAlgorithms);
    }

    TEST_CASE("a challenge listing nothing a key can be derived for is not retried") {
        RealHarness h;
        const auto probe = h.take();
        h.deliver(
            make_challenge(turn_txn_of(to_span(probe)), 401, kAnnouncing, pwd_list({0x7fff})));
        check_refused(h, 401, kRefusalUnsupportedAlgorithms);
    }

    TEST_CASE(
        "a challenge that lists nothing is answered as before, and a list under a nonce "
        "that announces nothing is followed") {
        RealHarness h;
        const auto probe = h.take();
        std::optional<PwdAlgorithms> listed;
        std::string nonce = kPlain;
        SUBCASE("no cookie and no list") {}
        SUBCASE("a list under a cookie that announces nothing") {
            nonce = kSilent;
            listed = listed_sha256();
        }
        h.deliver(make_challenge(turn_txn_of(to_span(probe)), 401, nonce, listed));
        const auto retry = h.take();
        const auto sent = read(retry);
        CHECK(sent.nonce == nonce);
        CHECK(sent.list == listed);
        if (listed) {
            check_negotiated(retry, *listed, kPwdAlgSha256);
        } else {
            // Neither attribute, and MESSAGE-INTEGRITY under the MD5 key: the
            // request a challenge without a list always got.
            CHECK_FALSE(sent.algorithm.has_value());
            CHECK(sent.sha1 == 1);
            CHECK(sent.sha256 == 0);
            CHECK(verifies(to_span(retry), key_of(kPwdAlgMd5), false));
        }
    }

    TEST_CASE("after a listed challenge a response signed with MESSAGE-INTEGRITY is discarded") {
        RealHarness h;
        const auto retry = negotiate(h);
        const auto txn = turn_txn_of(to_span(retry));
        const std::uint16_t named = kPwdAlgSha256;
        SUBCASE("MESSAGE-INTEGRITY over the negotiated key") {
            h.deliver(make_success(txn, key_of(named), false));
            CHECK_FALSE(h.tc.poll_read().has_value());
            CHECK_FALSE(h.tc.allocated());
        }
        SUBCASE("MESSAGE-INTEGRITY-SHA256 over the MD5 key") {
            h.deliver(make_success(txn, key_of(kPwdAlgMd5), true));
            CHECK_FALSE(h.tc.poll_read().has_value());
            CHECK_FALSE(h.tc.allocated());
        }
        SUBCASE("MESSAGE-INTEGRITY-SHA256 over the negotiated key") {
            h.deliver(make_success(txn, key_of(named), true));
            const auto event = h.tc.poll_read();
            REQUIRE(event);
            CHECK(event->kind == TurnClientEvent::Kind::Allocated);
        }
    }

    TEST_CASE("a response whose nonce announces algorithms it does not list is ignored") {
        RealHarness h;
        const auto retry = negotiate(h);
        const auto txn = turn_txn_of(to_span(retry));
        // §9.2.5, of every response but a challenge: a NONCE that starts with
        // the nonce cookie announcing password algorithms, "but
        // PASSWORD-ALGORITHMS is not present, the response MUST be ignored".
        SUBCASE("announcing a list it does not carry") {
            h.deliver(make_success(txn, key_of(kPwdAlgSha256), true, kAnnouncing));
            CHECK_FALSE(h.tc.poll_read().has_value());
            CHECK_FALSE(h.tc.allocated());
            // Still alive: the same response without the nonce allocates.
            h.deliver(make_success(txn, key_of(kPwdAlgSha256), true));
            REQUIRE(h.tc.poll_read());
            CHECK(h.tc.allocated());
        }
        SUBCASE("announcing nothing") {
            h.deliver(make_success(txn, key_of(kPwdAlgSha256), true, kSilent));
            CHECK(h.tc.poll_read().has_value());
        }
    }

    TEST_CASE("a 438 on a negotiated request re-issues it with one pair and one signature") {
        RealHarness h;
        const auto retry = negotiate(h);
        const std::string renewed = "obMatJos2gAAA" + std::string(40, 'r');
        h.deliver(make_challenge(turn_txn_of(to_span(retry)), 438, renewed, listed_sha256()));
        const auto again = h.take();
        check_negotiated(again, listed_sha256(), kPwdAlgSha256);
        CHECK(read(again).nonce == renewed);
        CHECK(turn_txn_of(to_span(again)) != turn_txn_of(to_span(retry)));
        CHECK_FALSE(h.tc.poll_read().has_value());
        // And its response still has to be signed as it is.
        const auto txn = turn_txn_of(to_span(again));
        h.deliver(make_success(txn, key_of(kPwdAlgSha256), false));
        CHECK_FALSE(h.tc.poll_read().has_value());
        h.deliver(make_success(txn, key_of(kPwdAlgSha256), true));
        REQUIRE(h.tc.poll_read());
    }

    TEST_CASE("a 438 that lists nothing keeps what was negotiated") {
        RealHarness h;
        const auto retry = negotiate(h);
        h.deliver(make_challenge(turn_txn_of(to_span(retry)), 438, kSilent, std::nullopt));
        const auto again = h.take();
        // §9.2.5: "all the subsequent requests MUST be authenticated using
        // MESSAGE-INTEGRITY-SHA256 only". A challenge that lists nothing does
        // not take back what an earlier one negotiated.
        check_negotiated(again, listed_sha256(), kPwdAlgSha256);
        CHECK(read(again).nonce == kSilent);
    }

    TEST_CASE(
        "every request after a negotiated Allocate names the algorithm, and accepts only a "
        "response signed as it was") {
        RealHarness h;
        const auto retry = negotiate(h);
        h.deliver(make_success(turn_txn_of(to_span(retry)), key_of(kPwdAlgSha256), true));
        REQUIRE(h.tc.poll_read());

        const auto peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        TurnClientCmd permission{};
        permission.kind = TurnClientCmd::Kind::CreatePermission;
        permission.peer = peer;
        REQUIRE(h.tc.handle_write(permission));
        const auto request = h.take();
        check_negotiated(request, listed_sha256(), kPwdAlgSha256);
        const auto message = byoio::turn::decode(to_span(request));
        REQUIRE(message);
        CHECK(message.value().method == kMethodCreatePermission);

        // A response signed with MESSAGE-INTEGRITY does not conclude it; one
        // signed as the request was does.
        const auto txn = turn_txn_of(to_span(request));
        OpenSSLCrypto crypto;
        Bytes legacy = make_createperm_success(txn);
        REQUIRE(byoio::stun::add_message_integrity(legacy, to_span(key_of(kPwdAlgSha256)), crypto));
        h.deliver(std::move(legacy));
        CHECK_FALSE(h.tc.poll_read().has_value());
        Bytes as_sent = make_createperm_success(txn);
        REQUIRE(byoio::stun::add_message_integrity_sha256(as_sent, to_span(key_of(kPwdAlgSha256)),
                                                          crypto));
        h.deliver(std::move(as_sent));
        const auto event = h.tc.poll_read();
        REQUIRE(event);
        CHECK(event->kind == TurnClientEvent::Kind::PermissionOk);
    }
}
