#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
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

TEST_SUITE("TurnServerAgent: Refresh and timers") {
    TEST_CASE("Refresh updates lifetime and emits RefreshAllocation") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0x52};
        h.deliver(client, make_refresh(txn, 1200));
        const auto* a = find_action(h.actions, ServerAction::Kind::RefreshAllocation);
        REQUIRE(a != nullptr);
        CHECK(a->lifetime == 1200);
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Success);
        CHECK(lifetime_of(resp) == 1200);
    }

    TEST_CASE("Refresh with LIFETIME=0 deletes the allocation and frees the relay socket") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0x53};
        h.deliver(client, make_refresh(txn, 0));
        CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) != nullptr);
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Success);
        CHECK(lifetime_of(resp) == 0);

        // The allocation is gone: a new Allocate on the same 5-tuple is allowed again.
        h.actions.clear();
        TxnId txn2{};
        txn2[0] = std::byte{0x54};
        h.deliver(client, make_allocate(txn2));
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    }

    TEST_CASE("Refresh 437 without an allocation") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0x55};
        h.deliver(client, make_refresh(txn, 600));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 437);
    }

    TEST_CASE("Allocation expiry emits AllocationExpired then FreeRelaySocket") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent.set_default_lifetime(10);
        complete_allocate(h, client, relayed);
        h.actions.clear();

        h.advance(std::chrono::seconds(10));
        CHECK(find_action(h.actions, ServerAction::Kind::AllocationExpired) != nullptr);
        CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) != nullptr);
    }

    // Regression: a pending Allocate whose relay-bind result never arrives
    // used to stay forever -- 437-locking the 5-tuple, swallowing
    // retransmissions and counting against the allocation quota.
    TEST_CASE("A pending Allocate whose relay bind never completes is failed with 508") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xD1};
        h.deliver(client, make_allocate(txn));
        // No handle_relay_bound / handle_relay_error: the adapter is stuck.
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);

        h.advance(std::chrono::seconds(40));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 508);

        // The 5-tuple is unlocked again: a fresh Allocate is accepted
        // (deferred with a new AllocateRelaySocket action, not 437'd).
        h.actions.clear();
        TxnId txn2{};
        txn2[0] = std::byte{0xD2};
        h.deliver(client, make_allocate(txn2));
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    }

    TEST_CASE("Permission expiry emits RemovePermission (allocation still alive)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);  // allocation lifetime 600s

        TxnId cp{};
        cp[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();
        h.actions.clear();

        // Permissions live 300s; the allocation lives 600s.
        h.advance(std::chrono::seconds(300));
        const auto* a = find_action(h.actions, ServerAction::Kind::RemovePermission);
        REQUIRE(a != nullptr);
        // Permissions are keyed (and reported) by IP alone (RFC 8656 §9): port is
        // zeroed, since the permission never applied to just one port.
        TransportAddress peer_ip_only = peer;
        peer_ip_only.port = 0;
        CHECK(a->peer == peer_ip_only);
        CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) == nullptr);
    }

    TEST_CASE("A permission installed for one peer port covers other ports on the same IP") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        const TransportAddress peer_other_port = TransportAddress::ipv4({203, 0, 113, 5}, 9999);
        REQUIRE(peer_other_port.family == peer.family);

        TxnId cp{};
        cp[0] = std::byte{0xC5};
        h.deliver(client, make_create_permission(cp, peer));  // installs for peer's IP
        (void)h.drain_one();
        h.actions.clear();

        // A Send indication to a *different port* on the same peer IP is still
        // relayed: the permission is per-IP, not per-5-tuple.
        TxnId send{};
        send[0] = std::byte{0x56};
        h.deliver(client, make_send_indication(send, peer_other_port, from_hex("cafe")));
        const auto* a = find_action(h.actions, ServerAction::Kind::SendToPeer);
        REQUIRE(a != nullptr);
        CHECK(a->peer == peer_other_port);
        h.actions.clear();

        // ChannelBind to that other port refreshes the *same* shared permission
        // rather than creating a second entry: advancing just past the original
        // permission's 300s lifetime must not remove it.
        TxnId cb{};
        cb[0] = std::byte{0xB5};
        h.deliver(client, make_channel_bind(cb, 0x4200, peer_other_port));
        (void)h.drain_one();
        h.actions.clear();

        h.advance(std::chrono::seconds(299));
        CHECK(find_action(h.actions, ServerAction::Kind::RemovePermission) == nullptr);
    }
}

TEST_SUITE("TurnServerAgent: retransmission idempotency") {
    TEST_CASE("A completed Allocate retransmit re-sends the cached response") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA1};
        h.deliver(client, make_allocate(txn));
        h.relay_bound(client, relayed);
        const auto out1 = h.drain_one();
        h.actions.clear();  // drop the original AllocateRelaySocket action

        // Retransmit the exact same request: server re-sends the cached response.
        h.deliver(client, make_allocate(txn));
        const auto out2 = h.drain_one();
        CHECK(out2.to == client);
        CHECK(out2.bytes == out1.bytes);
        // No new relay action for a retransmission.
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) == nullptr);
    }

    TEST_CASE("A deferred Allocate retransmit is suppressed (no second action)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA2};
        h.deliver(client, make_allocate(txn));
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
        CHECK(!h.try_write().has_value());  // no response yet
        h.actions.clear();                  // drop the original AllocateRelaySocket action

        // Retransmit while the relay bind is still pending: suppressed.
        h.deliver(client, make_allocate(txn));
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) == nullptr);
        CHECK(!h.try_write().has_value());

        // The eventual bind completes the original transaction.
        h.relay_bound(client, relayed);
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Success);
        CHECK(resp.txn_id == txn);
    }
}
