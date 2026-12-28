#include <chrono>
#include <cstddef>
#include <cstdint>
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

TEST_CASE("reliable transport immediately rejects unauthenticated responses except unsigned 400") {
    for (bool unsigned_400 : {false, true}) {
        Client client(server, creds, ReliableTransport{std::chrono::seconds(1)});
        client.set_now(TimePoint{});
        REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
        auto initial = client.poll_write();
        REQUIRE(initial);
        REQUIRE(client.handle_read(
            {server, make_error(turn_txn_of(to_span(initial->bytes)), kMethodAllocate, 401,
                                "Unauthenticated", "example.org", "nonce123")}));
        while (client.poll_read()) {
        }
        auto signed_request = client.poll_write();
        REQUIRE(signed_request);
        const auto id = turn_txn_of(to_span(signed_request->bytes));
        auto response = unsigned_400 ? make_error(id, kMethodAllocate, 400, "Bad Request")
                                     : make_alloc_success(id, server, server, 600);
        REQUIRE(client.handle_read({server, std::move(response)}));
        auto ev = client.poll_read();
        if (unsigned_400) {
            CHECK_FALSE(ev);
            CHECK(client.poll_timeout());
        } else {
            REQUIRE(ev);
            CHECK(ev->error.category == ErrorCategory::Auth);
            CHECK_FALSE(client.poll_timeout());
        }
        CHECK_FALSE(client.allocated());
        CHECK_FALSE(client.poll_write());
    }
}

// RFC 8489 §9.2.5: an unsigned 400 "MUST be discarded, as if it were never
// received", and so "will never reach the application, resulting in a
// timeout". Driven to that timeout, then: nothing at once, as the case
// above checks, and no violated integrity when the request gives up -- which
// is what the latch set for it reported.
TEST_CASE("reliable transport: an unsigned 400 is discarded and the request ends in a timeout") {
    Client client(server, creds, ReliableTransport{std::chrono::seconds(1)});
    client.set_now(TimePoint{});
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
    auto initial = client.poll_write();
    REQUIRE(initial);
    REQUIRE(client.handle_read(
        {server, make_error(turn_txn_of(to_span(initial->bytes)), kMethodAllocate, 401,
                            "Unauthenticated", "example.org", "nonce123")}));
    while (client.poll_read()) {
    }
    auto signed_request = client.poll_write();
    REQUIRE(signed_request);
    REQUIRE(client.handle_read({server, make_error(turn_txn_of(to_span(signed_request->bytes)),
                                                   kMethodAllocate, 400, "Bad Request")}));
    CHECK_FALSE(client.poll_read());
    // Still pending, for exactly its timeout.
    CHECK(client.poll_timeout() == std::optional<TimePoint>{TimePoint{} + std::chrono::seconds(1)});

    REQUIRE(client.handle_timeout(TimePoint{} + std::chrono::seconds(1)));
    auto ev = client.poll_read();
    REQUIRE(ev);
    CHECK(ev->kind == TurnClientEvent::Kind::Error);
    CHECK(ev->error.category == ErrorCategory::Transaction);
    CHECK(ev->error.code == 0);
    CHECK(ev->error.message == std::optional<std::string>{"request timeout"});
    CHECK_FALSE(client.poll_read());
    CHECK_FALSE(client.poll_timeout());
    CHECK_FALSE(client.allocated());
}

TEST_CASE("reliable connection failure fails all requests and invalidates allocation") {
    Client client(server, {"alice", "example.org", "secret", "nonce123"}, ReliableTransport{});
    client.set_now(TimePoint{});
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
    auto request = client.poll_write();
    REQUIRE(request);
    REQUIRE(client.handle_read(
        {server,
         sign(make_alloc_success(turn_txn_of(to_span(request->bytes)), server, server, 600))}));
    REQUIRE(client.poll_read());
    REQUIRE(client.allocated());
    const auto peer = TransportAddress::ipv4({203, 0, 113, 10}, 9000);
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::CreatePermission, peer)));
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100)));
    REQUIRE(client.handle_event({TurnClientSignal::Kind::ConnectionFailed}));
    // Each pending request's own failure, said for it by the kind of its
    // failure: the permission's by a PermissionError, the binding's by an
    // Error with its channel on it. Until this change both came as an Error.
    // The order is the pending map's, by transaction id, so each event is
    // read by its channel.
    int permission_errors = 0;
    int errors = 0;
    for (int i = 0; i < 2; ++i) {
        auto event = client.poll_read();
        REQUIRE(event);
        CHECK(event->peer == peer);
        CHECK(event->error.message == std::optional<std::string>{"connection failed"});
        if (event->channel == 0x4100) {
            CHECK(event->kind == TurnClientEvent::Kind::Error);
            ++errors;
        } else {
            CHECK(event->channel == 0);
            CHECK(event->kind == TurnClientEvent::Kind::PermissionError);
            ++permission_errors;
        }
    }
    CHECK(permission_errors == 1);
    CHECK(errors == 1);
    CHECK_FALSE(client.poll_read());
    CHECK_FALSE(client.poll_write());
    CHECK_FALSE(client.poll_timeout());
    CHECK(client.closed());
    CHECK_FALSE(client.relayed_address());
}

TEST_CASE("TURN challenges cannot indefinitely restart a pending request") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    h.send(make_cmd(TurnClientCmd::Kind::Allocate));
    auto packet = h.drain_one();
    h.deliver(make_error(turn_txn_of(to_span(packet.bytes)), kMethodAllocate, 401,
                         "Unauthenticated", "example.org", "nonce0"));
    packet = h.drain_one();
    SUBCASE("repeated 401 with unchanged credentials") {
        h.deliver(make_error(turn_txn_of(to_span(packet.bytes)), kMethodAllocate, 401,
                             "Unauthenticated", "example.org", "nonce1"));
    }
    SUBCASE("fresh 438 nonces are renewed only within the operation budget") {
        for (int i = 1; i <= 2; ++i) {
            h.deliver(make_error(turn_txn_of(to_span(packet.bytes)), kMethodAllocate, 438,
                                 "Stale Nonce", "example.org", "nonce" + std::to_string(i)));
            packet = h.drain_one();
        }
        h.deliver(make_error(turn_txn_of(to_span(packet.bytes)), kMethodAllocate, 438,
                             "Stale Nonce", "example.org", "nonce3"));
    }
    // RFC 8489 §9.2.5 has a 438 retried whatever realm it carries (see the
    // case of that name in turn_client_auth_tests.cpp), so a changed realm is
    // no refusal: the budget is what ends these, as it ends the ones above.
    SUBCASE("438s that change the realm are renewed only within the operation budget") {
        for (int i = 1; i <= 2; ++i) {
            h.deliver(make_error(turn_txn_of(to_span(packet.bytes)), kMethodAllocate, 438,
                                 "Stale Nonce", "realm" + std::to_string(i),
                                 "nonce" + std::to_string(i)));
            packet = h.drain_one();
        }
        h.deliver(make_error(turn_txn_of(to_span(packet.bytes)), kMethodAllocate, 438,
                             "Stale Nonce", "realm3", "nonce3"));
    }
    CHECK_FALSE(h.tc.poll_write());
    CHECK_FALSE(h.tc.poll_timeout());
    auto error = h.poll_event();
    REQUIRE(error);
    CHECK(error->kind == TurnClientEvent::Kind::Error);
    CHECK(error->error.category == ErrorCategory::Auth);
    // Failed Allocate is reusable instead of getting stuck in Allocating.
    CHECK(h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
    CHECK(h.tc.poll_write().has_value());
}

TEST_CASE("TURN verifies integrity when a 438 challenge supplies it") {
    using RealClient = TurnClient<byoio::crypto::OpenSSLCrypto>;
    RealClient client(server, {"alice", "example.org", "secret", ""});
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
    auto first = client.poll_write();
    REQUIRE(first);
    REQUIRE(
        client.handle_read({server, make_error(turn_txn_of(to_span(first->bytes)), kMethodAllocate,
                                               401, "Unauthenticated", "example.org", "nonce0")}));
    auto signed_request = client.poll_write();
    REQUIRE(signed_request);
    auto response = make_error(turn_txn_of(to_span(signed_request->bytes)), kMethodAllocate, 438,
                               "Stale Nonce", "example.org", "nonce1");
    byoio::crypto::OpenSSLCrypto crypto;
    auto key = long_term_key_md5("alice", "example.org", "secret", crypto);
    bool valid = true;
    SUBCASE("valid signed renewal") {}
    SUBCASE("forged signed renewal") {
        key[0] ^= std::byte{1};
        valid = false;
    }
    REQUIRE(add_message_integrity(response, to_span(key), crypto));
    REQUIRE(client.handle_read({server, response}));
    CHECK(client.poll_write().has_value() == valid);
    CHECK_FALSE(client.poll_read());
    CHECK(client.poll_timeout().has_value());
}

TEST_CASE("one TURN challenge cannot change another transaction's verification key") {
    using RealClient = TurnClient<byoio::crypto::OpenSSLCrypto>;
    RealClient client(server, {"alice", "example.org", "secret", "nonce0"});
    byoio::crypto::OpenSSLCrypto crypto;
    const auto old_key = long_term_key_md5("alice", "example.org", "secret", crypto);
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
    auto allocate = client.poll_write();
    REQUIRE(allocate);
    auto allocated = make_alloc_success(turn_txn_of(to_span(allocate->bytes)),
                                        TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                        TransportAddress::ipv4({203, 0, 113, 50}, 40000), 600);
    REQUIRE(add_message_integrity(allocated, to_span(old_key), crypto));
    REQUIRE(client.handle_read({server, allocated}));
    REQUIRE(client.poll_read());
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::CreatePermission,
                                         TransportAddress::ipv4({203, 0, 113, 5}, 4000))));
    auto permission = client.poll_write();
    REQUIRE(permission);
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Refresh)));
    auto refresh = client.poll_write();
    REQUIRE(refresh);
    REQUIRE(
        client.handle_read({server, make_error(turn_txn_of(to_span(refresh->bytes)), kMethodRefresh,
                                               401, "Unauthenticated", "other-realm", "nonce1")}));
    REQUIRE(client.poll_write());  // Refresh reissued with the new realm/key.
    auto permitted = make_createperm_success(turn_txn_of(to_span(permission->bytes)));
    REQUIRE(add_message_integrity(permitted, to_span(old_key), crypto));
    REQUIRE(client.handle_read({server, permitted}));
    auto event = client.poll_read();
    REQUIRE(event);
    CHECK(event->kind == TurnClientEvent::Kind::PermissionOk);
}

TEST_CASE("TURN permission expires once when automatic renewal fails") {
    Harness h;
    allocate_for_expiry(h);
    const auto peer = TransportAddress::ipv4({203, 0, 113, 1}, 9000);
    h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
    const auto request = h.drain_one();
    h.deliver(sign(make_createperm_success(turn_txn_of(to_span(request.bytes)))));
    (void)h.poll_event();
    h.advance(std::chrono::seconds(240));
    const auto renewal = h.drain_one();
    h.deliver(sign(make_error(turn_txn_of(to_span(renewal.bytes)), kMethodCreatePermission, 403,
                              "Forbidden")));
    (void)h.poll_event();
    REQUIRE(h.tc.poll_timeout().has_value());
    CHECK(*h.tc.poll_timeout() == TimePoint{} + std::chrono::seconds(300));
    h.advance(std::chrono::seconds(60));
    const auto expired = h.poll_event();
    REQUIRE(expired.has_value());
    CHECK(expired->kind == TurnClientEvent::Kind::PermissionExpired);
    CHECK(expired->peer.ip == peer.ip);
    CHECK(expired->peer.port == 0);
    h.advance(std::chrono::seconds(1));
    CHECK(!h.poll_event().has_value());
}

TEST_CASE("TURN channels reject unbound or expired sends and ignore expired inbound data") {
    Harness h;
    allocate_for_expiry(h);
    const auto peer = TransportAddress::ipv4({203, 0, 113, 1}, 9000);
    CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100)));
    bind_for_expiry(h, peer, 0x4100);
    // A late adapter drive must not permit use beyond the channel deadline.
    TurnClientTestAccess::set_now(TimePoint{} + std::chrono::seconds(600));
    h.tc.set_now(TimePoint{} + std::chrono::seconds(600));
    CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100)));
    h.deliver(make_channel_data(0x4100, from_hex("01")));
    CHECK(!h.poll_event().has_value());
    REQUIRE(h.tc.handle_timeout(TurnClientTestAccess::get_now()));
    unsigned channel_events = 0;
    while (auto event = h.poll_event()) {
        if (event->kind == TurnClientEvent::Kind::ChannelExpired) {
            ++channel_events;
            CHECK(event->channel == 0x4100);
            CHECK(event->peer == peer);
        }
    }
    CHECK(channel_events == 1);
    CHECK(!h.tc.poll_write().has_value());  // expired resources aren't refreshed
    REQUIRE(h.tc.handle_timeout(TurnClientTestAccess::get_now()));
    CHECK(!h.poll_event().has_value());
    bind_for_expiry(h, peer, 0x4100);
    CHECK(h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100)));
}

TEST_CASE("TURN permission refresh on another port extends the same IP-wide expiry") {
    Harness h;
    allocate_for_expiry(h);
    const auto peer = TransportAddress::ipv4({203, 0, 113, 1}, 9000);
    bind_for_expiry(h, peer, 0x4100);
    TurnClientTestAccess::set_now(TimePoint{} + std::chrono::seconds(200));
    h.tc.set_now(TimePoint{} + std::chrono::seconds(200));
    auto other_port = peer;
    other_port.port = 9001;
    bind_for_expiry(h, other_port, 0x4101);
    h.advance(std::chrono::seconds(100));
    while (auto event = h.poll_event())
        CHECK(event->kind != TurnClientEvent::Kind::PermissionExpired);
    // The bind on the other port refreshed the IP-wide permission: it now
    // expires at 500s, not 300s, so the first deadline poll_timeout() reports
    // is its next refresh, 60s before that.
    CHECK(*h.tc.poll_timeout() == TimePoint{} + std::chrono::seconds(440));
}

TEST_CASE("ChannelBind rejects channel numbers outside 0x4000-0x4FFF locally") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h);
    const auto r = h.tc.handle_write(make_cmd(
        TurnClientCmd::Kind::ChannelBind, TransportAddress::ipv4({203, 0, 113, 5}, 4000), 0x5000));
    REQUIRE(!r.has_value());
    CHECK(!h.tc.poll_write().has_value());
}

TEST_CASE("a Data indication without XOR-PEER-ADDRESS is discarded, not fabricated") {
    // RFC 8656 §11.4: Data indications always carry XOR-PEER-ADDRESS. The
    // old code delivered them with a made-up 0.0.0.0:0 peer.
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h);
    TurnMessage ind;
    ind.method = kMethodData;
    ind.cls = MsgClass::Indication;
    ind.txn_id = random_txn_id(test_id_crypto);
    ind.attrs.push_back({kAttrData, TurnAttrValue{Data{from_hex("0102")}}});
    h.deliver(unwrap(byoio::turn::encode(ind)));
    CHECK(!h.poll_event().has_value());
}

TEST_CASE("RFC 8656 §12: five-minute quarantine on rebinding an expired channel") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h, 3600);  // long-lived allocation; channel lifetime stays 600s
    const auto peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
    const auto other = TransportAddress::ipv4({203, 0, 113, 6}, 4001);

    auto bind = [&](std::uint16_t ch, TransportAddress p) {
        return h.tc.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, p, ch));
    };
    REQUIRE(bind(0x4100, peer));
    const auto req = h.drain_one();
    h.deliver(sign(make_channelbind_success(turn_txn_of(to_span(req.bytes)))));
    bool bound = false;
    while (auto ev = h.poll_event()) {
        bound |= ev->kind == TurnClientEvent::Kind::ChannelBound;
    }
    REQUIRE(bound);
    h.advance(std::chrono::seconds(601));
    // The sweep emitted ChannelExpired and quarantined the (0x4100, peer)
    // binding for 300s.
    bool saw_expired = false;
    while (auto ev = h.poll_event()) {
        saw_expired |= ev->kind == TurnClientEvent::Kind::ChannelExpired;
    }
    REQUIRE(saw_expired);

    // Same number to a different peer: forbidden for 5 minutes
    // (RFC 8656 §12.2).
    CHECK(!bind(0x4100, other).has_value());
    // Same peer to a different number: also forbidden.
    CHECK(!bind(0x4101, peer).has_value());
    // Unrelated bindings are unaffected.
    REQUIRE(bind(0x4101, other).has_value());
    (void)h.drain_one();
    // Re-binding the exact same (number, peer) pair is a refresh, allowed.
    REQUIRE(bind(0x4100, peer).has_value());
    (void)h.drain_one();

    // After the quarantine lapses, the rebinding is allowed again.
    h.advance(std::chrono::seconds(301));
    REQUIRE(bind(0x4100, other).has_value());
    (void)h.drain_one();
}

TEST_CASE("elapsed TURN quarantine records are reclaimed on timer sweeps while live ones stay") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h, 20000);  // long-lived allocation; channel lifetime stays 600s
    const auto peer_a = TransportAddress::ipv4({203, 0, 113, 10}, 4000);
    const auto peer_b = TransportAddress::ipv4({203, 0, 113, 11}, 4001);
    const auto other = TransportAddress::ipv4({203, 0, 113, 12}, 4002);

    auto bind = [&](std::uint16_t ch, TransportAddress p) {
        return h.tc.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, p, ch));
    };
    auto bind_ok = [&](Harness& target, std::uint16_t ch, TransportAddress p) {
        REQUIRE(target.tc.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, p, ch)));
        const auto req = target.drain_one();
        target.deliver(sign(make_channelbind_success(turn_txn_of(to_span(req.bytes)))));
        bool bound = false;
        while (auto ev = target.poll_event()) {
            bound |= ev->kind == TurnClientEvent::Kind::ChannelBound && ev->channel == ch;
        }
        REQUIRE(bound);
    };
    auto saw_channel_expired = [&](Harness& target, std::uint16_t ch) {
        bool saw = false;
        while (auto ev = target.poll_event()) {
            saw |= ev->kind == TurnClientEvent::Kind::ChannelExpired && ev->channel == ch;
        }
        return saw;
    };

    // Bind A at t=0 (expires at 600s, quarantined until 900s) and B at t=200s
    // (expires at 800s, quarantined until 1100s).
    bind_ok(h, 0x4100, peer_a);
    h.advance(std::chrono::seconds(200));
    bind_ok(h, 0x4101, peer_b);

    h.advance(std::chrono::seconds(400));  // t=600s: A expires
    REQUIRE(saw_channel_expired(h, 0x4100));
    CHECK(h.tc.quarantined_binding_count() == 1);

    h.advance(std::chrono::seconds(200));  // t=800s: B expires
    REQUIRE(saw_channel_expired(h, 0x4101));
    CHECK(h.tc.quarantined_binding_count() == 2);

    // 1s before A's quarantine lapses: both stay retained and enforced.
    h.advance(std::chrono::seconds(99));  // t=899s
    CHECK(h.tc.quarantined_binding_count() == 2);
    CHECK(!bind(0x4100, other).has_value());
    CHECK(!bind(0x4101, other).has_value());

    // Exact boundary for A (t=900s): A is reclaimed and rebinding 0x4100 is
    // allowed, while B stays retained and enforced for its full window.
    h.advance(std::chrono::seconds(1));  // t=900s
    CHECK(h.tc.quarantined_binding_count() == 1);
    CHECK(!bind(0x4101, other).has_value());
    CHECK(!bind(0x4102, peer_b).has_value());
    REQUIRE(bind(0x4100, other).has_value());
    (void)h.drain_one();

    // 1s before B's quarantine lapses (t=1099s): B still enforced.
    h.advance(std::chrono::seconds(199));  // t=1099s
    CHECK(h.tc.quarantined_binding_count() == 1);
    CHECK(!bind(0x4101, other).has_value());

    // Exact boundary for B (t=1100s): B is reclaimed too.
    h.advance(std::chrono::seconds(1));  // t=1100s
    CHECK(h.tc.quarantined_binding_count() == 0);
    REQUIRE(bind(0x4101, other).has_value());
    (void)h.drain_one();

    // Repeated churn over a long-lived allocation does not accumulate history.
    TurnClientTestAccess::set_now(TimePoint{});
    Harness churn;
    allocate_ok(churn, 20000);
    for (std::uint16_t i = 0; i < 15; ++i) {
        const auto ch = static_cast<std::uint16_t>(0x4200 + i);
        const auto p = TransportAddress::ipv4({203, 0, 113, static_cast<std::uint8_t>(20 + i)},
                                              static_cast<std::uint16_t>(5000 + i));
        bind_ok(churn, ch, p);
        churn.advance(std::chrono::seconds(600));
        REQUIRE(saw_channel_expired(churn, ch));
        REQUIRE(churn.tc.quarantined_binding_count() == 1);
        churn.advance(std::chrono::seconds(300));
        REQUIRE(churn.tc.quarantined_binding_count() == 0);
    }
}

TEST_CASE("ChannelBind prunes elapsed quarantine records even without a timer sweep") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h, 3600);
    const auto peer = TransportAddress::ipv4({203, 0, 113, 50}, 4100);
    const auto other = TransportAddress::ipv4({203, 0, 113, 51}, 4101);

    auto bind = [&](std::uint16_t ch, TransportAddress p) {
        return h.tc.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, p, ch));
    };
    REQUIRE(bind(0x4100, peer));
    const auto req = h.drain_one();
    h.deliver(sign(make_channelbind_success(turn_txn_of(to_span(req.bytes)))));
    while (h.poll_event()) {
    }
    h.advance(std::chrono::seconds(600));  // expires at t=600s, quarantined until 900s
    REQUIRE(h.tc.quarantined_binding_count() == 1);

    // Advance the clock via set_now() only -- no handle_timeout() sweep.
    test_now += std::chrono::seconds(299);  // t=899s
    h.tc.set_now(test_now);
    CHECK(!bind(0x4100, other).has_value());
    CHECK(h.tc.quarantined_binding_count() == 1);

    test_now += std::chrono::seconds(1);  // t=900s: exact boundary
    h.tc.set_now(test_now);
    REQUIRE(bind(0x4100, other).has_value());
    (void)h.drain_one();
    CHECK(h.tc.quarantined_binding_count() == 0);
}

TEST_CASE("closing a TURN allocation drops its quarantined bindings") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h, 3600);
    const auto peer = TransportAddress::ipv4({203, 0, 113, 60}, 4200);

    REQUIRE(h.tc.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100)));
    const auto req = h.drain_one();
    h.deliver(sign(make_channelbind_success(turn_txn_of(to_span(req.bytes)))));
    while (h.poll_event()) {
    }
    h.advance(std::chrono::seconds(600));
    REQUIRE(h.tc.quarantined_binding_count() == 1);

    REQUIRE(h.tc.close());
    CHECK(h.tc.quarantined_binding_count() == 0);
}

TEST_CASE("a timed-out Allocate returns the client to Idle for reuse") {
    TurnClientTestAccess::set_now(TimePoint{});
    RetxPolicy fast{.rto = std::chrono::milliseconds(10),
                    .max_retrans = 1,
                    .backoff_factor = 1.0,
                    .final_wait_multiplier = 1.0};
    Harness h{fast};
    h.send(make_cmd(TurnClientCmd::Kind::Allocate));
    (void)h.drain_one();
    // Step past each retransmission deadline (a single jump processes only
    // the first due deadline).
    for (int i = 0; i < 10; ++i) h.advance(std::chrono::milliseconds(20));
    const auto ev = h.poll_event();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == TurnClientEvent::Kind::Error);
    // Regression: the client stayed Allocating forever after the timeout.
    CHECK(!h.tc.allocated());
    h.send(make_cmd(TurnClientCmd::Kind::Allocate));
    (void)h.drain_one();  // a fresh Allocate is accepted (REQUIRE inside)
}

// P2-5: a reliable-transport integrity failure during Allocate is terminal
// like an error response -- the client returns to Idle instead of staying
// Allocating with every later Allocate rejected.
TEST_CASE("reliable integrity failure during Allocate returns the client to Idle") {
    Client client(server, {"alice", "realm", "secret", "nonce0"},
                  ReliableTransport{std::chrono::milliseconds(100)});
    client.set_now(TimePoint{});
    TurnClientCmd cmd{};
    cmd.kind = TurnClientCmd::Kind::Allocate;
    REQUIRE(client.handle_write(cmd));
    auto first = client.poll_write();
    REQUIRE(first);
    // A response with a MAC computed over the wrong key: unverifiable.
    auto bad = make_alloc_success(turn_txn_of(to_span(first->bytes)),
                                  TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                  TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600);
    REQUIRE(add_message_integrity(bad, to_span(short_term_key("wrong")),
                                  byoio::crypto::OpenSSLCrypto{}));
    REQUIRE(client.handle_read({server, std::move(bad)}));
    const auto ev = client.poll_read();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == TurnClientEvent::Kind::Error);
    CHECK(ev->error.category == byoio::core::ErrorCategory::Auth);
    CHECK(!client.allocated());
    // Reusable: a fresh Allocate is accepted.
    REQUIRE(client.handle_write(cmd));
    CHECK(client.poll_write().has_value());
}

// P2-5: a timed-out Delete leaves the still-live allocation usable instead
// of wedging the client in Deleting.
TEST_CASE("a timed-out Delete returns the client to Allocated") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h);
    h.send(make_cmd(TurnClientCmd::Kind::Delete));
    (void)h.drain_one();
    // Default policy needs ~39.5s to give up; drive it.
    for (int i = 0; i < 90; ++i) h.advance(std::chrono::milliseconds(500));
    const auto ev = h.poll_event();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == TurnClientEvent::Kind::Error);
    CHECK(h.tc.allocated());  // not closed, not deleting
    CHECK(!h.tc.closed());
    h.send(make_cmd(TurnClientCmd::Kind::Refresh));  // still usable
    (void)h.drain_one();
}
