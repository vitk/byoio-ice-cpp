// M12c: drives the *real* TurnClient + TurnServerAgent sans-IO machines over
// a SimNetwork/SimSocket instead of real loopback UDP (compare to
// examples/turn_echo.cpp, which this mirrors -- same RelayAdapter shape and
// client-side command sequence, just backed by SimSocket and a virtual clock
// instead of a real relay socket and wall time).
//
// The payoff scenario is the client behind a *Symmetric* NAT: the one
// topology netsim_nat_tests.cpp already proved unassisted ICE cannot solve
// (see "Symmetric NAT on both sides: direct connectivity fails without a
// relay" there). This file proves the other half of that story end to end
// with the real TURN client/server state machines: a relay candidate is not
// subject to the client's own NAT's mapping/filtering at all, so Allocate,
// CreatePermission, ChannelBind, and the full data-relay path all succeed
// regardless of how restrictive the client's NAT is.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <map>
#include <optional>
#include <string>
#include <utility>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/netsim/nat.hpp"
#include "byoio/netsim/network.hpp"
#include "byoio/netsim/socket.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/server.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/server.hpp"
#include "common_support.hpp"
#include "doctest.h"
#include "netsim_support.hpp"

using namespace byoio::core;
using namespace byoio::netsim;
using namespace byoio::stun;
using namespace byoio::turn;
using namespace byoio::test;

namespace {

TurnClientCmd make_cmd(TurnClientCmd::Kind kind, TransportAddress peer = {},
                       std::uint16_t channel = 0, Bytes data = {}) {
    return {.kind = kind,
            .peer = peer,
            .channel = channel,
            .data = std::move(data),
            .lifetime = {},
            .requested_family = {},
            .reservation_token = {}};
}

// Drives the client, the TurnServerAgent, and its relay adapter together
// until `expected` (or a terminal error) is observed on the client, or
// `deadline` elapses. Also reflects anything the echo peer socket receives
// straight back to the relayed address, mirroring turn_echo.cpp's peer loop.
std::optional<TurnClientEvent> pump(SimNetwork& net, TurnClient<>& client, SimSocket& client_sock,
                                    const TransportAddress& server_addr, TurnServerAgent<>& server,
                                    SimSocket& server_sock, SimRelayAdapter& relay,
                                    SimSocket& echo_peer, const TransportAddress& relayed,
                                    TurnClientEvent::Kind expected, TimePoint deadline) {
    auto drain_client = [&]() {
        while (auto o = client.poll_write()) client_sock.sendto(server_addr, to_span(o->bytes));
    };
    auto drain_server = [&]() {
        while (auto a = server.poll_read()) relay.execute(server, *a);
        while (auto o = server.poll_write()) server_sock.sendto(o->to, to_span(o->bytes));
    };
    auto poll_terminal = [&]() -> std::optional<TurnClientEvent> {
        while (auto ev = client.poll_read()) {
            if (ev->kind == expected || ev->kind == TurnClientEvent::Kind::Error ||
                ev->kind == TurnClientEvent::Kind::PermissionError) {
                return ev;
            }
        }
        return std::nullopt;
    };
    auto reflect_echo = [&]() {
        while (auto pkt = echo_peer.recvfrom()) echo_peer.sendto(relayed, to_span(pkt->second));
    };

    drain_client();
    if (auto ev = poll_terminal()) return ev;

    const auto step = std::chrono::milliseconds(20);
    while (net.now() < deadline) {
        net.advance(step);
        (void)client.handle_timeout(net.now());
        drain_client();
        if (auto ev = poll_terminal()) return ev;

        while (auto pkt = server_sock.recvfrom()) {
            server.set_now(net.now());
            (void)server.handle_read({pkt->first, std::move(pkt->second)});
        }
        server.set_now(net.now());  // peer datagrams are relay events: they arm expiry
        relay.drain_peers(server);
        (void)server.handle_timeout(net.now());
        drain_server();
        reflect_echo();

        while (auto pkt = client_sock.recvfrom()) {
            client.set_now(net.now());
            (void)client.handle_read({pkt->first, std::move(pkt->second)});
            drain_client();
            if (auto ev = poll_terminal()) return ev;
        }
    }
    return std::nullopt;
}

}  // namespace

TEST_SUITE("SimNetwork + TURN: relay candidate bypasses the client's NAT (M12c)") {
    TEST_CASE(
        "client behind a Symmetric NAT: full Allocate/Bind/echo/Refresh/Delete lifecycle "
        "succeeds via the relay") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId client_lan = net.add_segment("client-lan", Ipv4{{192, 168, 1, 0}});
        // The one NAT type netsim_nat_tests.cpp already proved defeats
        // unassisted peer-to-peer connectivity.
        net.attach_nat(client_lan, pub, NatPresets::symmetric());

        LoopbackCreds server_creds{"alice", "example.org", "secret"};
        TurnServerAgent<> server{&server_creds};
        SimSocket server_sock{net, pub};
        const auto server_addr = server_sock.bind();
        SimRelayAdapter relay{net, pub};

        SimSocket client_sock{net, client_lan};
        client_sock.bind();
        RetxPolicy rp;
        rp.max_total_time = std::chrono::seconds(10);
        const TurnClient<>::Credentials creds{"alice", "example.org", "secret", ""};
        TurnClient<> client{server_addr, creds, rp};

        SimSocket echo_peer{net, pub};
        const auto peer_addr = echo_peer.bind();

        const auto deadline = [&]() { return net.now() + std::chrono::seconds(10); };

        // 1. Allocate (401 challenge + re-auth handled transparently).
        client.set_now(net.now());  // arm from the virtual clock, not the seed
        (void)client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate));
        auto ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                       {}, TurnClientEvent::Kind::Allocated, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::Allocated);
        REQUIRE(client.allocated());
        const TransportAddress relayed = ev->relayed;

        // The relayed address is a public-segment endpoint: the adapter bound
        // its relay socket on `pub`, so a peer reaches it without any mapping
        // of the client's own (symmetric) NAT. The client itself stays on its
        // LAN segment.
        CHECK(relay.segment_of(relayed) == pub);
        CHECK(net.segment_of(client_sock.id()) == client_lan);

        // 2. CreatePermission for the echo peer.
        (void)client.handle_write(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_addr));
        ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                  relayed, TurnClientEvent::Kind::PermissionOk, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::PermissionOk);

        // 3. ChannelBind to the echo peer.
        (void)client.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, peer_addr, 0x4100));
        ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                  relayed, TurnClientEvent::Kind::ChannelBound, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::ChannelBound);

        // 4. Send ChannelData; the echo peer reflects it back through the
        // relay, and the client should observe DataFromPeer.
        const Bytes payload = from_hex("cafebabe");
        (void)client.handle_write(
            make_cmd(TurnClientCmd::Kind::SendDataChannel, peer_addr, 0x4100, payload));
        ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                  relayed, TurnClientEvent::Kind::DataFromPeer, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::DataFromPeer);
        CHECK(ev->data == payload);

        // 5. Refresh.
        (void)client.handle_write(make_cmd(TurnClientCmd::Kind::Refresh));
        ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                  relayed, TurnClientEvent::Kind::AllocationRefreshed, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::AllocationRefreshed);

        // 6. Delete (Refresh with LIFETIME=0).
        (void)client.handle_write(make_cmd(TurnClientCmd::Kind::Delete));
        ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                  relayed, TurnClientEvent::Kind::AllocationClosed, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(client.closed());
    }
}
