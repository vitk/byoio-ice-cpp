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
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, 300, kFamilyIpv4,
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
        CHECK(has_family);
        CHECK(has_lifetime);
        CHECK(has_token);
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

        // RFC 8489 §9.2.2 (inherited via RFC 8656 §5): absent PASSWORD-ALGORITHM
        // negotiation, the key is always the MD5-derived ha1, regardless of
        // which integrity attribute carries the MAC.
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
    // (48 bytes besides the realm) but not a ChannelBind (68 bytes): a signed
    // message must stay within 65531 bytes. The binding's own refresh falls
    // due at 540 s and the allocation's next one at 600 s.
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
}
