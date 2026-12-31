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
            .reservation_token = {},
            .even_port = false,
            .reserve_pair = false};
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

// This library's client asking its own server for an even relayed port (RFC
// 8656 §7.1, §7.2), end to end. The EVEN-PORT reaches the server's relay
// action, the adapter binds an even port, and the client's Allocated event
// names it. The R bit, and a RESERVATION-TOKEN -- a reserved pair, which this
// server does not provision (turn_server_even_port_tests.cpp) -- are each
// answered 508 and reported, and the client is Idle for an Allocate that asks
// for no port in particular.
namespace {

// The server on the public segment with its relay adapter, and a client of it:
// what the even-port cases below all begin with. A retransmission schedule that
// gives up in the pump's deadline.
RetxPolicy even_port_policy() {
    RetxPolicy rp;
    rp.max_total_time = std::chrono::seconds(10);
    return rp;
}

struct EvenPortRig {
    SimNetwork net;
    SegmentId pub = make_public(net);
    LoopbackCreds server_creds{"alice", "example.org", "secret"};
    TurnServerAgent<> server{&server_creds};
    SimSocket server_sock{net, pub};
    TransportAddress server_addr = server_sock.bind();
    SimRelayAdapter relay{net, pub};
    SimSocket echo_peer{net, pub};
    SimSocket client_sock{net, pub};
    RetxPolicy rp = even_port_policy();
    TurnClient<>::Credentials creds{"alice", "example.org", "secret", ""};
    TurnClient<> client{server_addr, creds, rp};

    EvenPortRig() {
        echo_peer.bind();
        client_sock.bind();
    }

    // The network hands its ports out one after another. Sockets are bound
    // until one has an even port and that one is kept, so that the next port
    // -- the one a relay socket is first bound to -- is odd: without EVEN-PORT,
    // or with an adapter that does not read it, the allocation would land on
    // an odd port, or fail.
    void bind_until_the_next_port_is_odd() {
        for (;;) {
            SimSocket probe{net, pub};
            if (probe.bind().port % 2 == 0) {
                held_.emplace(std::move(probe));
                return;
            }
        }
    }
    std::optional<SimSocket> held_;

    TimePoint deadline() const { return net.now() + std::chrono::seconds(10); }

    // One Allocate through the pump, and the event it ended on.
    std::optional<TurnClientEvent> allocate(TurnClientCmd cmd) {
        client.set_now(net.now());  // arm from the virtual clock, not the seed
        REQUIRE(client.handle_write(std::move(cmd)));
        return pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                    {}, TurnClientEvent::Kind::Allocated, deadline());
    }
};

// An Allocate command for the rig, its even_port and reserve_pair as given.
TurnClientCmd even_allocate(bool even_port, bool reserve_pair = false) {
    auto cmd = make_cmd(TurnClientCmd::Kind::Allocate);
    cmd.even_port = even_port;
    cmd.reserve_pair = reserve_pair;
    return cmd;
}

}  // namespace

TEST_SUITE("SimNetwork + TURN: an even relayed port asked for by this client (RFC 8656 §7.1)") {
    TEST_CASE("even_port: the allocation lands on an even port and reports no token") {
        EvenPortRig rig;
        rig.bind_until_the_next_port_is_odd();
        const auto ev = rig.allocate(even_allocate(true));
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev->relayed.port % 2 == 0);
        CHECK(rig.relay.segment_of(ev->relayed) == rig.pub);
        CHECK(rig.client.relayed_address() == ev->relayed);
        CHECK(!ev->reservation_token.has_value());
    }

    TEST_CASE("the R bit is answered 508 and the client asks again without EVEN-PORT") {
        EvenPortRig rig;
        const auto ev = rig.allocate(even_allocate(true, true));
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.code == 508);
        CHECK(!rig.client.allocated());

        // RFC 8656 §7.4: at once, without the attribute.
        const auto again = rig.allocate(even_allocate(false));
        REQUIRE(again.has_value());
        REQUIRE(again->kind == TurnClientEvent::Kind::Allocated);
        CHECK(rig.client.allocated());
    }

    TEST_CASE("a RESERVATION-TOKEN is answered 508 by a server that reserves nothing") {
        EvenPortRig rig;
        auto cmd = make_cmd(TurnClientCmd::Kind::Allocate);
        cmd.reservation_token = 0x0123456789ABCDEFULL;
        const auto ev = rig.allocate(std::move(cmd));
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.code == 508);
        CHECK(!rig.client.allocated());
    }
}

// An ICMP error that a relay adapter hands the server for a relayed address,
// end to end: the server's Data indication with an ICMP attribute goes over
// the simulated network, and this library's client says it as the peer's
// (RFC 8656 §11.5, §11.6). The server's side of it is
// turn_server_tests.cpp's; this is the two together, each reading what the
// other wrote.
namespace {

// The adapter's report of an ICMP received for `relayed`, about a packet on
// its way to `peer`.
void hand_icmp(EvenPortRig& rig, const TransportAddress& relayed, const TransportAddress& peer,
               Icmp icmp) {
    TurnServerEvent ev{};
    ev.kind = TurnServerEvent::Kind::PeerIcmp;
    ev.relayed = relayed;
    ev.peer = peer;
    ev.icmp = std::move(icmp);
    rig.server.set_now(rig.net.now());
    REQUIRE(rig.server.handle_event(std::move(ev)));
}

}  // namespace

TEST_SUITE(
    "SimNetwork + TURN: an ICMP for a relayed address reaches the client (RFC 8656 §11.5, §11.6)") {
    TEST_CASE(
        "with a permission for the peer, the server's indication is said as an ICMP from it") {
        EvenPortRig rig;
        const auto allocated = rig.allocate(even_allocate(false));
        REQUIRE(allocated.has_value());
        REQUIRE(allocated->kind == TurnClientEvent::Kind::Allocated);
        const auto peer_addr = rig.echo_peer.local_addr();
        // A server names the peer of an ICMP by the address of the packet it
        // is about, and by port 0 where it has no port for it (§11.5).
        auto portless = peer_addr;
        portless.port = 0;
        // Destination unreachable, fragmentation needed and DF set, and the
        // next-hop link's MTU in the attribute's Error Data (§18.13).
        const Icmp icmp{3, 4, from_hex("000005b4")};
        const auto wait = [&](TurnClientEvent::Kind expected) {
            return pump(rig.net, rig.client, rig.client_sock, rig.server_addr, rig.server,
                        rig.server_sock, rig.relay, rig.echo_peer, allocated->relayed, expected,
                        rig.deadline());
        };
        // What the pump did not return, it has not read: nothing may be left.
        const auto nothing_left = [&] {
            while (const auto said = rig.client.poll_read()) {
                CAPTURE(static_cast<int>(said->kind));
                CHECK(false);
            }
        };

        // With no permission for the peer, the server drops the ICMP, and the
        // client says nothing while the pump runs to its deadline.
        hand_icmp(rig, allocated->relayed, portless, icmp);
        CHECK_FALSE(wait(TurnClientEvent::Kind::PeerIcmp).has_value());
        nothing_left();

        // With one, installed for the address under its own port.
        (void)rig.client.handle_write(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_addr));
        const auto permitted = wait(TurnClientEvent::Kind::PermissionOk);
        REQUIRE(permitted.has_value());
        REQUIRE(permitted->kind == TurnClientEvent::Kind::PermissionOk);

        hand_icmp(rig, allocated->relayed, portless, icmp);
        const auto ev = wait(TurnClientEvent::Kind::PeerIcmp);
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::PeerIcmp);
        // Said as the server named the peer, with what the adapter gave.
        CHECK(ev->peer == portless);
        CHECK(ev->icmp.type == 3);
        CHECK(ev->icmp.code == 4);
        CHECK(ev->icmp.data == from_hex("000005b4"));
        CHECK(ev->data.empty());
        CHECK(ev->channel == 0);
        nothing_left();
    }
}
