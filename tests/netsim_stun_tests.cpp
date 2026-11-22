// M12c: drives the *real* StunClientTransaction + StunServerAgent sans-IO
// machines over a SimNetwork/SimSocket instead of real loopback UDP (compare
// to examples/stun_loopback_test.cpp, which this mirrors but with a virtual
// clock via SimNetwork::advance() instead of real sockets/wall time). The
// point is to confirm candidate gathering's building block -- a STUN Binding
// exchange -- produces the *correct* server-reflexive address under each NAT
// behavior, and that a server hidden behind its own NAT (no forwarded
// mapping) is genuinely unreachable, exactly as a real deployment would be.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <optional>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/netsim/nat.hpp"
#include "byoio/netsim/network.hpp"
#include "byoio/netsim/socket.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/server.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::netsim;
using namespace byoio::stun;

namespace {

SegmentId make_public(SimNetwork& net) {
    return net.add_segment("public", Ipv4{{203, 0, 113, 0}});
}

// Drives one Binding transaction to a terminal event, pumping both the
// client and server each virtual tick. With the default zero-latency links
// used throughout this file, this converges within a handful of ticks;
// `deadline` is a generous virtual-time backstop against a genuine hang.
std::optional<StunClientEvent> run_binding(SimNetwork& net, StunClientTransaction<>& client,
                                           SimSocket& client_sock, StunServerAgent<>& server,
                                           SimSocket& server_sock,
                                           const TransportAddress& server_addr,
                                           TimePoint deadline) {
    auto drain_client_write = [&]() {
        while (auto o = client.poll_write()) client_sock.sendto(server_addr, to_span(o->bytes));
    };
    auto drain_server_write = [&]() {
        while (auto o = server.poll_write()) server_sock.sendto(o->to, to_span(o->bytes));
    };

    drain_client_write();
    if (auto ev = client.poll_read()) return ev;

    const auto step = std::chrono::milliseconds(20);
    while (net.now() < deadline) {
        net.advance(step);
        (void)client.handle_timeout(net.now());
        drain_client_write();
        if (auto ev = client.poll_read()) return ev;

        while (auto pkt = server_sock.recvfrom()) {
            server.set_now(net.now());
            (void)server.handle_read({pkt->first, std::move(pkt->second)});
        }
        drain_server_write();

        while (auto pkt = client_sock.recvfrom()) {
            client.set_now(net.now());
            (void)client.handle_read({pkt->first, std::move(pkt->second)});
            drain_client_write();
            if (auto ev = client.poll_read()) return ev;
        }
    }
    return std::nullopt;
}

}  // namespace

TEST_SUITE("SimNetwork + STUN: Binding exchange through real NAT configurations (M12c)") {
    TEST_CASE("no NAT: srflx equals the client's own address (control case)") {
        SimNetwork net;
        const SegmentId pub = make_public(net);

        SimSocket client_sock{net, pub};
        SimSocket server_sock{net, pub};
        const auto client_addr = client_sock.bind();
        const auto server_addr = server_sock.bind();

        StunClientTransaction<> client;
        client.set_now(net.now());  // arm from the virtual clock, not the seed
        StunClientCmd cmd;
        cmd.server = server_addr;
        cmd.fingerprint = true;
        (void)client.handle_write(cmd);
        StunServerAgent<> server;

        auto ev = run_binding(net, client, client_sock, server, server_sock, server_addr,
                              net.now() + std::chrono::seconds(10));
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == StunClientEvent::Kind::Success);
        CHECK(ev->srflx == client_addr);
    }

    TEST_CASE("Full Cone NAT: srflx is the NAT's external mapping, not the client's real address") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(lan, pub, NatPresets::full_cone());

        SimSocket client_sock{net, lan};
        SimSocket server_sock{net, pub};
        const auto client_addr = client_sock.bind();
        const auto server_addr = server_sock.bind();

        StunClientTransaction<> client;
        client.set_now(net.now());  // arm from the virtual clock, not the seed
        StunClientCmd cmd;
        cmd.server = server_addr;
        cmd.fingerprint = true;
        (void)client.handle_write(cmd);
        StunServerAgent<> server;

        auto ev = run_binding(net, client, client_sock, server, server_sock, server_addr,
                              net.now() + std::chrono::seconds(10));
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == StunClientEvent::Kind::Success);
        CHECK(ev->srflx != client_addr);  // a real mapping was applied
        // The reported srflx really is the NAT's live external mapping for
        // the client -- i.e. this is the exact address a peer would need to
        // target to reach the client, confirming the gathered candidate
        // would be usable, not a decoy.
        const NatBox* box = net.nat_box(lan);
        REQUIRE(box != nullptr);
        auto internal = box->peek_internal(ev->srflx, net.now());
        REQUIRE(internal.has_value());
        CHECK(*internal == client_addr);
    }

    TEST_CASE(
        "Symmetric NAT: a single client-initiated Binding still succeeds and reports its "
        "per-destination mapping") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(lan, pub, NatPresets::symmetric());

        SimSocket client_sock{net, lan};
        SimSocket server_sock{net, pub};
        const auto client_addr = client_sock.bind();
        const auto server_addr = server_sock.bind();

        StunClientTransaction<> client;
        client.set_now(net.now());  // arm from the virtual clock, not the seed
        StunClientCmd cmd;
        cmd.server = server_addr;
        cmd.fingerprint = true;
        (void)client.handle_write(cmd);
        StunServerAgent<> server;

        auto ev = run_binding(net, client, client_sock, server, server_sock, server_addr,
                              net.now() + std::chrono::seconds(10));
        // A single request/response exchange with one destination (the STUN
        // server) is exactly the scenario a symmetric NAT's own gathering
        // always succeeds at -- the failure mode only appears later, when a
        // *third party* (an ICE peer) tries to use that gathered address.
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == StunClientEvent::Kind::Success);
        const NatBox* box = net.nat_box(lan);
        REQUIRE(box != nullptr);
        CHECK(*box->peek_internal(ev->srflx, net.now()) == client_addr);
    }

    TEST_CASE("a server hidden behind its own NAT (no forwarded mapping) is unreachable") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId client_lan = net.add_segment("client-lan", Ipv4{{192, 168, 1, 0}});
        const SegmentId server_lan = net.add_segment("server-lan", Ipv4{{192, 168, 2, 0}});
        net.attach_nat(client_lan, pub, NatPresets::full_cone());
        net.attach_nat(server_lan, pub, NatPresets::full_cone());

        SimSocket client_sock{net, client_lan};
        SimSocket server_sock{net, server_lan};
        client_sock.bind();
        // The client only ever learns the server's *real* internal address
        // (e.g. a misconfiguration, or simply never having an external
        // mapping published for it) -- a real client has no way to guess a
        // live external port on a NAT it's never seen traffic from.
        const auto server_internal_addr = server_sock.bind();

        RetxPolicy fast{
            .rto = std::chrono::milliseconds(50), .max_retrans = 2, .final_wait_multiplier = 1.0};
        StunClientCmd cmd;
        cmd.server = server_internal_addr;
        cmd.fingerprint = true;
        StunClientTransaction<> fast_client{StunClientCmd{}, fast};
        fast_client.set_now(net.now());  // drive the virtual clock, not the seed
        (void)fast_client.handle_write(cmd);
        StunServerAgent<> server;

        auto ev = run_binding(net, fast_client, client_sock, server, server_sock,
                              server_internal_addr, net.now() + std::chrono::seconds(5));
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Timeout);
    }
}
