#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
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
#include "byoio/turn/codec.hpp"
#include "byoio/turn/server.hpp"
#include "doctest.h"
#include "turn_server_support.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;

using namespace byoio::test;

// RFC 8656 §7.2 step 4: a server that cannot send UDP datagrams with the
// DF bit set "treats the DONT-FRAGMENT attribute in the Allocate request as
// an unknown comprehension-required attribute" -- so it is what the 420
// lists (RFC 8489 §6.3.1). It has to be listed for the client to learn
// anything: §7.4 concludes "the server does not support the DONT-FRAGMENT
// attribute" only when the 420 "listed the DONT-FRAGMENT attribute in the
// UNKNOWN-ATTRIBUTES attribute in the error response". The test below
// checks the 420; this one checks the list.
TEST_CASE("TURN: a 420 for DONT-FRAGMENT lists DONT-FRAGMENT (RFC 8656 §7.2 step 4)") {
    TestAccess::set_now(TimePoint{});
    Harness h;  // DF unsupported by default, no creds
    TxnId txn{};
    txn[0] = std::byte{0xE6};
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
    m.attrs.push_back({kAttrDontFragment, TurnAttrValue{byoio::stun::RawAttr{Bytes{}}}});
    h.deliver(client, unwrap(byoio::turn::encode(m)));
    const auto out = h.drain_one();
    const auto resp = decode_resp(to_span(out.bytes));
    REQUIRE(error_code_of(resp) == 420);
    const auto listed = unknown_attributes_of(resp);
    REQUIRE(listed.has_value());
    CHECK(*listed == std::vector<std::uint16_t>{kAttrDontFragment});
}

TEST_CASE("DONT-FRAGMENT: 420 when DF is unsupported, honored when enabled (RFC 8656 §7.2/§11.2)") {
    auto allocate_df = [](Harness<>& h, TxnId txn) {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Request;
        m.txn_id = txn;
        m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        m.attrs.push_back({kAttrDontFragment, TurnAttrValue{byoio::stun::RawAttr{Bytes{}}}});
        h.deliver(client, unwrap(byoio::turn::encode(m)));
    };
    TxnId txn{};
    txn[0] = std::byte{0xE2};

    // Default: a plain sendto() adapter cannot honor DF -> the attribute is
    // treated as unknown comprehension-required (420).
    {
        TestAccess::set_now(TimePoint{});
        Harness h;
        allocate_df(h, txn);
        const auto out = h.drain_one();
        CHECK(error_code_of(decode_resp(to_span(out.bytes))) == 420);
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) == nullptr);
    }

    // Enabled: the allocation proceeds, and a DF Send indication relays a
    // SendToPeer carrying the flag; a DF Send on a DF-incapable server
    // (default) is silently discarded per RFC 8656 §11.2.
    {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent.set_df_supported(true);
        allocate_df(h, txn);
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
        h.relay_bound(client, relayed);
        (void)h.drain_one();
        h.actions.clear();

        TxnId cp{};
        cp[0] = std::byte{0xE3};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();

        TurnMessage send;
        send.method = kMethodSend;
        send.cls = MsgClass::Indication;
        send.txn_id = random_txn_id(test_id_crypto);
        send.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
        send.attrs.push_back({kAttrData, TurnAttrValue{Data{from_hex("AABB")}}});
        send.attrs.push_back({kAttrDontFragment, TurnAttrValue{byoio::stun::RawAttr{Bytes{}}}});
        h.deliver(client, unwrap(byoio::turn::encode(send)));
        const auto* sent = find_action(h.actions, ServerAction::Kind::SendToPeer);
        REQUIRE(sent != nullptr);
        CHECK(sent->df);
    }
    {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);  // allocation made without DF
        TxnId cp{};
        cp[0] = std::byte{0xE4};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();
        h.actions.clear();

        TurnMessage send;
        send.method = kMethodSend;
        send.cls = MsgClass::Indication;
        send.txn_id = random_txn_id(test_id_crypto);
        send.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
        send.attrs.push_back({kAttrData, TurnAttrValue{Data{from_hex("AABB")}}});
        send.attrs.push_back({kAttrDontFragment, TurnAttrValue{byoio::stun::RawAttr{Bytes{}}}});
        h.deliver(client, unwrap(byoio::turn::encode(send)));
        // RFC 8656 §11.2: discarded
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
    }
}

TEST_CASE(
    "peer->client relaying stops at permission expiry even with a bound channel (RFC 8656 "
    "§11.3)") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);
    TxnId cb{};
    cb[0] = std::byte{0xE5};
    h.deliver(client, make_channel_bind(cb, 0x4000, peer));
    (void)h.drain_one();
    h.actions.clear();

    // True while a datagram from the peer is forwarded (as ChannelData:
    // first byte 0x4x per RFC 7983 demux).
    auto forwarded = [&]() -> bool {
        h.peer_datagram(relayed, peer, from_hex("01020304"));
        auto out = h.try_write();
        while (h.try_write()) {
        }
        return out.has_value() && (std::to_integer<unsigned>(out->bytes[0]) & 0xF0u) == 0x40u;
    };
    CHECK(forwarded());  // live permission + bound channel

    // Permission expires at 300s; the channel lives until 600s. Regression:
    // the channel path kept forwarding peer traffic for another 300s after
    // authorization was gone.
    h.advance(std::chrono::seconds(301));
    CHECK(find_action(h.actions, ServerAction::Kind::RemovePermission) != nullptr);
    CHECK(!forwarded());

    // Re-permitting the peer restores forwarding (the channel is still
    // bound, so it resumes as ChannelData).
    TxnId cp{};
    cp[0] = std::byte{0xE6};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    h.actions.clear();
    CHECK(forwarded());
}

TEST_CASE("anonymous quota: unverified USERNAMEs share one bucket (486)") {
    TestAccess::set_now(TimePoint{});
    Harness h;  // no credential policy: anonymous mode
    h.agent.set_allocation_quota(1);
    // First unsigned Allocate with an arbitrary USERNAME gets its relay.
    TxnId t1{};
    t1[0] = std::byte{0xE7};
    h.deliver(client, make_allocate_with_username(t1, "mallory"));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    h.relay_bound(client, relayed);
    (void)h.drain_one();

    // A second unsigned Allocate varying the USERNAME must NOT mint a new
    // bucket (regression: it did, bypassing the quota).
    TxnId t2{};
    t2[0] = std::byte{0xE8};
    h.deliver(client2, make_allocate_with_username(t2, "someone-else"));
    const auto out = h.drain_one();
    CHECK(error_code_of(decode_resp(to_span(out.bytes))) == 486);
}

TEST_CASE("a late relay callback for an expired allocate cannot touch its successor") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    TxnId a{};
    a[0] = std::byte{0xE9};
    h.deliver(client, make_allocate(a));
    const auto* act1 = find_action(h.actions, ServerAction::Kind::AllocateRelaySocket);
    REQUIRE(act1 != nullptr);
    const auto stale_token = act1->operation;
    REQUIRE(stale_token != 0);

    // Request A expires (508); request B starts on the same tuple.
    h.advance(std::chrono::seconds(40));
    (void)h.drain_one();  // A's 508
    h.actions.clear();
    TxnId b{};
    b[0] = std::byte{0xEA};
    h.deliver(client, make_allocate(b));
    const auto act2_token = [&] {
        const auto* act2 = find_action(h.actions, ServerAction::Kind::AllocateRelaySocket);
        REQUIRE(act2 != nullptr);
        REQUIRE(act2->operation != stale_token);
        return act2->operation;
    }();
    h.actions.clear();

    // Late bound-callback for A's generation: rejected, socket released,
    // B's pending untouched (no response emitted).
    TurnServerEvent late{};
    late.kind = TurnServerEvent::Kind::RelaySocketBound;
    late.client = client;
    late.relayed = relayed;
    late.operation = stale_token;
    REQUIRE(h.agent.handle_event(late));
    h.drain_actions();
    CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) != nullptr);
    CHECK(!h.try_write().has_value());  // B neither completed nor failed

    // The correct generation completes B.
    TurnServerEvent ok_ev{};
    ok_ev.kind = TurnServerEvent::Kind::RelaySocketBound;
    ok_ev.client = client;
    ok_ev.relayed = relayed;
    ok_ev.operation = act2_token;
    REQUIRE(h.agent.handle_event(ok_ev));
    h.drain_actions();
    const auto out = h.drain_one();
    const auto resp = decode_resp(to_span(out.bytes));
    CHECK(resp.cls == MsgClass::Success);
}

TEST_CASE("per-instance server clocks: two agents on separate time sources stay isolated") {
    // The pre-injection statics were one process-wide mutable: one server's
    // timeline moved every other server's nonce validation and expiry
    // deadlines. With per-instance clocks, advancing B's time must not
    // expire A's nonces.
    using RealServer = TurnServerAgent<byoio::crypto::OpenSSLCrypto>;
    class Creds : public CredentialPolicy {
    public:
        std::optional<Bytes> long_term_key(std::string_view user,
                                           std::string_view realm) const override {
            if (user != "alice") return std::nullopt;
            return long_term_key_md5(user, realm, "secret", byoio::crypto::OpenSSLCrypto{});
        }
    } creds;
    byoio::crypto::OpenSSLCrypto crypto;
    RealServer a{&creds, "example.org"};
    RealServer b{&creds, "example.org"};
    a.set_now(TimePoint{});
    b.set_now(TimePoint{});

    const auto nonce = issued_nonce(a, client);  // issued at a_time = 0

    // B's owner runs far past the 1h nonce window -- on the shared static
    // this would have expired A's nonce too.
    b.set_now(b.now() + std::chrono::hours(2));

    auto authed_allocate = [&](const std::string& n) {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Request;
        m.txn_id = random_txn_id(test_id_crypto);
        m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        m.attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{"alice"}}));
        m.attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
        m.attrs.push_back(shared_attr(kAttrNonce, AttrValue{TextAttr{n}}));
        auto bytes = unwrap(byoio::turn::encode(m));
        const auto key = creds.long_term_key("alice", "example.org");
        REQUIRE(key);
        REQUIRE(add_message_integrity(bytes, to_span(*key), crypto));
        return bytes;
    };
    // An authenticated Allocate is deferred (no response until the relay
    // binds), so "auth passed, not 438" is observable as the relay action.
    REQUIRE(a.handle_read({client, authed_allocate(nonce)}));
    auto action = a.poll_read();
    REQUIRE(action);
    CHECK(action->kind == ServerAction::Kind::AllocateRelaySocket);  // fresh on A

    // And A's own clock expiring does not touch B's fresh nonce.
    const auto nonce_b = issued_nonce(b, client2);
    a.set_now(a.now() + std::chrono::hours(2));
    REQUIRE(b.handle_read({client2, authed_allocate(nonce_b)}));
    action = b.poll_read();
    REQUIRE(action);
    CHECK(action->kind == ServerAction::Kind::AllocateRelaySocket);
}

TEST_CASE("an untokenized relay callback is rejected while a pending allocate exists") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    TxnId txn{};
    txn[0] = std::byte{0xEB};
    h.deliver(client, make_allocate(txn));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    h.actions.clear();

    // Legacy/no-token callback: cannot be correlated, must not complete the
    // pending -- socket released, no response (P2-6: opt-in correlation
    // still reproduced the race for every in-repo adapter).
    TurnServerEvent untokenized{};
    untokenized.kind = TurnServerEvent::Kind::RelaySocketBound;
    untokenized.client = client;
    untokenized.relayed = relayed;
    untokenized.operation = 0;
    REQUIRE(h.agent.handle_event(untokenized));
    h.drain_actions();
    CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) != nullptr);
    CHECK(!h.try_write().has_value());
}

TEST_CASE("a deferred Allocate response echoes FINGERPRINT when the request used it") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    TxnId txn{};
    txn[0] = std::byte{0xEC};
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
    m.attrs.push_back({kAttrFingerprint, TurnAttrValue{byoio::stun::Fingerprint{0}}});
    h.deliver(client, unwrap(byoio::turn::encode(m)));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    h.relay_bound(client, relayed);
    const auto out = h.drain_one();
    const auto resp = decode_resp(to_span(out.bytes));
    CHECK(resp.cls == MsgClass::Success);
    bool has_fp = false;
    for (const auto& a : resp.attrs) has_fp |= a.type == kAttrFingerprint;
    CHECK(has_fp);
}

TEST_CASE("two pending allocates expiring together both get their 508 in one drive") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    TxnId a{}, b{};
    a[0] = std::byte{0xED};
    b[0] = std::byte{0xEE};
    h.deliver(client, make_allocate(a));
    h.deliver(client2, make_allocate(b));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    h.actions.clear();
    h.advance(std::chrono::seconds(40));
    int fifties = 0;
    while (auto out = h.try_write()) {
        if (error_code_of(decode_resp(to_span(out->bytes))) == 508) ++fifties;
    }
    CHECK(fifties == 2);
}

// P2-2: use-time expiry without any timer drive -- advance only the
// machine clock via set_now, deliver inputs, assert they are discarded.
TEST_CASE("expired server state is inert without a timer drive") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);
    TxnId cp{};
    cp[0] = std::byte{0xF1};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    TxnId cb{};
    cb[0] = std::byte{0xF2};
    h.deliver(client, make_channel_bind(cb, 0x4100, peer));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    // Everything is now expired (permission 300s, channel 600s, allocation
    // 600s by default): set the clock past all of it, drive NOTHING.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(700));

    // Send indication on the expired permission: dropped.
    h.deliver(client, make_send_indication(random_txn_id(test_id_crypto), peer, from_hex("01")));
    CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);

    // Client ChannelData on the expired binding: dropped.
    h.deliver(client, make_channel_data_msg(0x4100, from_hex("02")));
    CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);

    // Peer reply cannot select the expired channel binding even after the
    // permission is re-created.
    TxnId cp2{};
    cp2[0] = std::byte{0xF3};
    h.deliver(client, make_create_permission(cp2, peer));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }
    h.agent.set_now(TimePoint{} + std::chrono::seconds(701));
    h.peer_datagram(relayed, peer, from_hex("03"));
    CHECK(!h.try_write().has_value());  // no ChannelData / indication out

    // Refresh on the expired allocation: 437 (it was dropped), and the
    // expiry actions were emitted at use time.
    TxnId rf{};
    rf[0] = std::byte{0xF4};
    while (h.try_write()) {
    }
    h.agent.set_now(TimePoint{} + std::chrono::seconds(702));
    h.deliver(client, make_refresh(rf, 600));
    const auto out = h.drain_one();
    CHECK(error_code_of(decode_resp(to_span(out.bytes))) == 437);
}

// P2-3 (v0.7.0 review): peer-originated paths must gate on allocation
// liveness at use time, like the client-originated ones. This scenario
// isolates the expired allocation: permission and channel were created
// late in its life and are still live when it expires.
TEST_CASE("peer traffic on an expired allocation is dropped and retires it") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);  // allocation expires at +600s

    // Late in the allocation's life: permission (300s) and channel (600s)
    // outlive it.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(500));
    TxnId cp{};
    cp[0] = std::byte{0xE1};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    TxnId cb{};
    cb[0] = std::byte{0xE2};
    h.deliver(client, make_channel_bind(cb, 0x4100, peer));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    // Allocation expired, permission and channel still live: peer traffic
    // must NOT be relayed, and the retirement fires without a timer drive.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(650));
    h.peer_datagram(relayed, peer, from_hex("aa"));
    CHECK(!h.try_write().has_value());  // no ChannelData / Data indication
    CHECK(find_action(h.actions, ServerAction::Kind::AllocationExpired) != nullptr);
    CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) != nullptr);

    // The same gate applies to ICMP relaying (on a fresh allocation; the
    // one above was retired).
    h.agent.set_now(TimePoint{} + std::chrono::seconds(0));
    TestAccess::set_now(TimePoint{});
    Harness h2;
    complete_allocate(h2, client, relayed);
    h2.agent.set_now(TimePoint{} + std::chrono::seconds(500));
    TxnId cp2{};
    cp2[0] = std::byte{0xE3};
    h2.deliver(client, make_create_permission(cp2, peer));
    (void)h2.drain_one();
    h2.actions.clear();
    while (h2.try_write()) {
    }
    h2.agent.set_now(TimePoint{} + std::chrono::seconds(650));
    Icmp icmp{};
    icmp.type = 3;
    icmp.code = 1;
    h2.peer_icmp(relayed, peer, icmp);
    CHECK(!h2.try_write().has_value());
    CHECK(find_action(h2.actions, ServerAction::Kind::AllocationExpired) != nullptr);
}

// P3-12 (v0.7.0 review): an expired-but-unswept allocation must not block a
// fresh Allocate with 437 nor count against a quota -- a new Allocate is
// exactly how the client replaces it.
// P3-10 (v0.8.0 review): isolate each subordinate expiry while the
// allocation (and the other subordinate) stays live -- expiring everything
// together let the allocation guard mask the permission/binding checks.
TEST_CASE("an expired permission alone drops Send but keeps channel forwarding") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);  // allocation: 600 s

    h.agent.set_now(TimePoint{} + std::chrono::seconds(200));
    TxnId cp{};
    cp[0] = std::byte{0xC1};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    TxnId cb{};
    cb[0] = std::byte{0xC2};
    h.deliver(client, make_channel_bind(cb, 0x4100, peer));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    // t=550: permission (200+300) expired, channel (200+600) and the
    // allocation (600) still live.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(550));

    // Send indication needs the permission: dropped.
    h.deliver(client, make_send_indication(random_txn_id(test_id_crypto), peer, from_hex("01")));
    CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);

    // Client->peer ChannelData follows RFC 8656 §12's own direction rules (a channel
    // outlives its permission): still forwarded.
    h.deliver(client, make_channel_data_msg(0x4100, from_hex("02")));
    CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) != nullptr);

    // Peer reply is gated by the permission (RFC 8656 §11.3 gates peer->client
    // relaying; a live channel alone does not bypass it): dropped.
    h.peer_datagram(relayed, peer, from_hex("03"));
    CHECK(!h.try_write().has_value());
}

// P3-5 (v0.9.0 review): the channel-isolation test covers the peer-side
// Data-indication fallback; the client-originated direction follows RFC 8656
// §12's
// own rules (a channel binding alone authorizes client->peer ChannelData)
// and is exercised separately here.
TEST_CASE("an expired channel binding drops client-originated ChannelData") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);

    h.agent.set_now(TimePoint{} + std::chrono::seconds(150));
    TxnId cp{};
    cp[0] = std::byte{0xD1};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    TxnId cb{};
    cb[0] = std::byte{0xD2};
    h.deliver(client, make_channel_bind(cb, 0x4102, peer));  // binding: 750
    (void)h.drain_one();
    // Refresh while the allocation (600 s from t=0) is still live, with a
    // longer lifetime so it outlives the binding (150 + 1200 = 1350).
    TxnId rf{};
    rf[0] = std::byte{0xD3};
    h.deliver(client, make_refresh(rf, 1200));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    // At 700: re-permission (live to 1000), so at 800 the channel binding
    // (750) is the ONLY expired resource (allocation 1150, permission
    // 1000).
    h.agent.set_now(TimePoint{} + std::chrono::seconds(700));
    TxnId cp2{};
    cp2[0] = std::byte{0xD4};
    h.deliver(client, make_create_permission(cp2, peer));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    h.agent.set_now(TimePoint{} + std::chrono::seconds(800));
    h.deliver(client, make_channel_data_msg(0x4102, from_hex("05")));
    CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
}

TEST_CASE("an expired channel binding alone falls back to the permission") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);  // allocation: 600 s

    h.agent.set_now(TimePoint{} + std::chrono::seconds(150));
    TxnId cp{};
    cp[0] = std::byte{0xC3};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    // Channel bound late: 150+600 = 750 s expiry.
    TxnId cb{};
    cb[0] = std::byte{0xC4};
    h.deliver(client, make_channel_bind(cb, 0x4101, peer));
    (void)h.drain_one();
    // Permission re-armed even later (the bind also refreshes it, but an
    // explicit late one makes the margins unambiguous): 550+300 = 850 s.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(550));
    TxnId cp2{};
    cp2[0] = std::byte{0xC5};
    h.deliver(client, make_create_permission(cp2, peer));
    (void)h.drain_one();
    TxnId rf{};
    rf[0] = std::byte{0xC6};
    h.deliver(client, make_refresh(rf, 600));  // allocation extended to 1150 s
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    // t=800: channel expired (750); permission (850) and allocation (1150)
    // still live.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(800));

    // Peer reply: no live channel -> forwarded as a Data indication (not
    // ChannelData), since the permission is still live.
    h.peer_datagram(relayed, peer, from_hex("04"));
    const auto out = h.try_write();
    REQUIRE(out.has_value());
    CHECK(out->to == client);
    CHECK(byoio::stun::is_stun(to_span(out->bytes)));  // Data indication framing
}

TEST_CASE("a fresh Allocate after expiry (no timer drive) is admitted") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);

    // Expired, never swept.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(700));

    // Same 5-tuple: the expired entry is retired, and the fresh Allocate
    // is admitted (deferred relay-bind, no 437 response).
    TxnId txn{};
    txn[0] = std::byte{0xD1};
    h.deliver(client, make_allocate(txn));
    CHECK(find_action(h.actions, ServerAction::Kind::AllocationExpired) != nullptr);
    CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    CHECK(!h.try_write().has_value());  // a 437 would be an error response here
}

TEST_CASE("an expired allocation does not count against the quota") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    h.agent.set_allocation_quota(1);
    complete_allocate(h, client, relayed);

    // Expired, never swept: the single quota slot is free for another
    // client (a 486 would be an error response with no action).
    h.agent.set_now(TimePoint{} + std::chrono::seconds(700));
    const auto client2 = TransportAddress::ipv4({192, 0, 2, 9}, 32854);
    TxnId t2{};
    t2[0] = std::byte{0xD2};
    h.deliver(client2, make_allocate(t2));
    CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    CHECK(!h.try_write().has_value());  // not 486
}
