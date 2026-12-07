#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/netsim/network.hpp"
#include "byoio/netsim/socket.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::netsim;

namespace {

Bytes msg(const char* s) {
    Bytes b;
    for (const char* p = s; *p != '\0'; ++p) b.push_back(std::byte{static_cast<unsigned char>(*p)});
    return b;
}

std::string str(const Bytes& b) {
    std::string s;
    for (auto byte : b) s.push_back(static_cast<char>(byte));
    return s;
}

}  // namespace

TEST_SUITE("SimNetwork: same-segment delivery and virtual clock (M12a)") {
    TEST_CASE("two endpoints on one segment exchange bytes with zero impairment") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        SimSocket a{net, lan};
        SimSocket b{net, lan};
        const auto addr_a = a.bind();
        const auto addr_b = b.bind();
        CHECK(addr_a != addr_b);

        a.sendto(addr_b, to_span(msg("hello")));
        // Zero-latency link: deliverable the moment advance() is called, even
        // with a zero-duration advance.
        net.advance(std::chrono::milliseconds(0));

        auto received = b.recvfrom();
        REQUIRE(received.has_value());
        CHECK(received->first == addr_a);
        CHECK(str(received->second) == "hello");
        CHECK(!b.recvfrom().has_value());  // one-shot drain
    }

    TEST_CASE("virtual clock only moves via advance()/advance_to()") {
        SimNetwork net;
        const TimePoint t0 = net.now();
        net.advance(std::chrono::seconds(5));
        CHECK(net.now() == t0 + std::chrono::seconds(5));
        net.advance_to(t0 + std::chrono::seconds(100));
        CHECK(net.now() == t0 + std::chrono::seconds(100));
        // Moving backwards is a no-op, not an error -- never violate monotonicity.
        net.advance_to(t0);
        CHECK(net.now() == t0 + std::chrono::seconds(100));
    }

    TEST_CASE("a packet does not arrive before advance() crosses its scheduled latency") {
        SimNetwork net;
        const SegmentId public_seg = net.add_segment("public", Ipv4{{203, 0, 113, 0}});
        const SegmentId lan = net.add_segment("lan", Ipv4{{10, 0, 0, 0}});
        LinkConfig link;
        link.latency = std::chrono::milliseconds(100);
        net.connect(lan, public_seg, link);

        SimSocket a{net, lan};
        SimSocket srv{net, public_seg};
        const auto addr_a = a.bind();
        const auto addr_srv = srv.bind();

        a.sendto(addr_srv, to_span(msg("ping")));
        net.advance(std::chrono::milliseconds(50));
        CHECK(!srv.recvfrom().has_value());          // still in flight
        net.advance(std::chrono::milliseconds(50));  // now at 100ms total
        auto received = srv.recvfrom();
        REQUIRE(received.has_value());
        CHECK(received->first == addr_a);
        CHECK(str(received->second) == "ping");
    }

    TEST_CASE("sending before any advance() call does not deliver prematurely") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        SimSocket a{net, lan};
        SimSocket b{net, lan};
        a.bind();
        b.bind();
        a.sendto(b.local_addr(), to_span(msg("x")));
        // Even a zero-latency link only delivers once advance() has actually
        // run the delivery sweep -- poll_recv() itself never does I/O.
        CHECK(!b.recvfrom().has_value());
        net.advance(std::chrono::milliseconds(0));
        CHECK(b.recvfrom().has_value());
    }
}

TEST_SUITE("SimNetwork: multi-segment routing (M12a, no NAT translation yet)") {
    TEST_CASE("packet to an address with no bound endpoint anywhere is silently dropped") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        SimSocket a{net, lan};
        a.bind();
        a.sendto(TransportAddress::ipv4({192, 168, 1, 250}, 9999), to_span(msg("nobody-home")));
        net.advance(std::chrono::seconds(1));
        CHECK(!a.recvfrom().has_value());
    }

    TEST_CASE("two segments connected via connect() route through the accumulated link latency") {
        SimNetwork net;
        const SegmentId public_seg = net.add_segment("public", Ipv4{{203, 0, 113, 0}});
        const SegmentId alice_lan = net.add_segment("alice-lan", Ipv4{{10, 0, 1, 0}});
        const SegmentId bob_lan = net.add_segment("bob-lan", Ipv4{{10, 0, 2, 0}});
        LinkConfig link;
        link.latency = std::chrono::milliseconds(20);
        net.connect(alice_lan, public_seg, link);
        net.connect(bob_lan, public_seg, link);

        SimSocket alice{net, alice_lan};
        SimSocket bob{net, bob_lan};
        const auto addr_alice = alice.bind();
        const auto addr_bob = bob.bind();

        alice.sendto(addr_bob, to_span(msg("hi bob")));
        // Path alice-lan -> public -> bob-lan: 20ms + 20ms = 40ms total.
        net.advance(std::chrono::milliseconds(39));
        CHECK(!bob.recvfrom().has_value());
        net.advance(std::chrono::milliseconds(1));
        auto received = bob.recvfrom();
        REQUIRE(received.has_value());
        CHECK(received->first == addr_alice);
        CHECK(str(received->second) == "hi bob");
    }

    TEST_CASE("segments in disjoint trees cannot reach each other") {
        SimNetwork net;
        const SegmentId island_a = net.add_segment("island-a", Ipv4{{10, 0, 1, 0}});
        const SegmentId island_b = net.add_segment("island-b", Ipv4{{10, 0, 2, 0}});
        // Deliberately never connect()-ed to each other.
        SimSocket a{net, island_a};
        SimSocket b{net, island_b};
        a.bind();
        const auto addr_b = b.bind();

        a.sendto(addr_b, to_span(msg("unreachable")));
        net.advance(std::chrono::seconds(1));
        CHECK(!b.recvfrom().has_value());
    }

    TEST_CASE("a double-hop chain (NAT444-shaped topology) still routes with no NAT yet") {
        SimNetwork net;
        const SegmentId public_seg = net.add_segment("public", Ipv4{{203, 0, 113, 0}});
        const SegmentId carrier = net.add_segment("carrier", Ipv4{{100, 64, 0, 0}});
        const SegmentId home_lan = net.add_segment("home-lan", Ipv4{{192, 168, 1, 0}});
        net.connect(carrier, public_seg);
        net.connect(home_lan, carrier);

        SimSocket host{net, home_lan};
        SimSocket srv{net, public_seg};
        host.bind();
        const auto addr_srv = srv.bind();

        host.sendto(addr_srv, to_span(msg("through two hops")));
        net.advance(std::chrono::milliseconds(0));
        auto received = srv.recvfrom();
        REQUIRE(received.has_value());
        CHECK(str(received->second) == "through two hops");
    }
}

TEST_SUITE("SimNetwork: link impairment determinism (M12a)") {
    TEST_CASE("loss_probability = 1.0 always drops") {
        SimNetwork net;
        const SegmentId public_seg = net.add_segment("public", Ipv4{{203, 0, 113, 0}});
        const SegmentId lan = net.add_segment("lan", Ipv4{{10, 0, 0, 0}});
        LinkConfig link;
        link.loss_probability = 1.0;
        net.connect(lan, public_seg, link);

        SimSocket a{net, lan};
        SimSocket srv{net, public_seg};
        a.bind();
        const auto addr_srv = srv.bind();
        for (int i = 0; i < 10; ++i) a.sendto(addr_srv, to_span(msg("drop-me")));
        net.advance(std::chrono::seconds(1));
        CHECK(!srv.recvfrom().has_value());
    }

    TEST_CASE("loss_probability = 0.0 never drops") {
        SimNetwork net;
        const SegmentId public_seg = net.add_segment("public", Ipv4{{203, 0, 113, 0}});
        const SegmentId lan = net.add_segment("lan", Ipv4{{10, 0, 0, 0}});
        net.connect(lan, public_seg, LinkConfig{});

        SimSocket a{net, lan};
        SimSocket srv{net, public_seg};
        a.bind();
        const auto addr_srv = srv.bind();
        constexpr int kSends = 25;
        for (int i = 0; i < kSends; ++i) a.sendto(addr_srv, to_span(msg("keep-me")));
        net.advance(std::chrono::seconds(1));
        int received = 0;
        while (srv.recvfrom().has_value()) ++received;
        CHECK(received == kSends);
    }

    TEST_CASE("duplication_probability = 1.0 always delivers twice, deterministically") {
        SimNetwork net;
        const SegmentId public_seg = net.add_segment("public", Ipv4{{203, 0, 113, 0}});
        const SegmentId lan = net.add_segment("lan", Ipv4{{10, 0, 0, 0}});
        LinkConfig link;
        link.duplication_probability = 1.0;
        net.connect(lan, public_seg, link);

        SimSocket a{net, lan};
        SimSocket srv{net, public_seg};
        a.bind();
        const auto addr_srv = srv.bind();
        a.sendto(addr_srv, to_span(msg("twice")));
        net.advance(std::chrono::seconds(1));
        int received = 0;
        while (auto pkt = srv.recvfrom()) {
            CHECK(str(pkt->second) == "twice");
            ++received;
        }
        CHECK(received == 2);
    }

    TEST_CASE("the same seed reproduces the same sequence of loss decisions") {
        auto run = [](std::uint64_t seed) {
            SimNetwork net{seed};
            const SegmentId public_seg = net.add_segment("public", Ipv4{{203, 0, 113, 0}});
            const SegmentId lan = net.add_segment("lan", Ipv4{{10, 0, 0, 0}});
            LinkConfig link;
            link.loss_probability = 0.5;
            net.connect(lan, public_seg, link);
            SimSocket a{net, lan};
            SimSocket srv{net, public_seg};
            a.bind();
            const auto addr_srv = srv.bind();
            for (int i = 0; i < 40; ++i) a.sendto(addr_srv, to_span(msg("x")));
            net.advance(std::chrono::seconds(1));
            int received = 0;
            while (srv.recvfrom().has_value()) ++received;
            return received;
        };
        const int first = run(42);
        const int second = run(42);
        CHECK(first == second);
        // Not a hard guarantee for every seed/probability, but with 40 sends
        // at p=0.5 it would be a statistical anomaly for *all* or *none* to
        // survive -- guards against an accidentally-always-0-or-1 RNG.
        CHECK(first > 0);
        CHECK(first < 40);
    }

    TEST_CASE("jitter delays delivery by at most latency + jitter") {
        SimNetwork net;
        const SegmentId public_seg = net.add_segment("public", Ipv4{{203, 0, 113, 0}});
        const SegmentId lan = net.add_segment("lan", Ipv4{{10, 0, 0, 0}});
        LinkConfig link;
        link.latency = std::chrono::milliseconds(10);
        link.jitter = std::chrono::milliseconds(20);
        net.connect(lan, public_seg, link);

        SimSocket a{net, lan};
        SimSocket srv{net, public_seg};
        a.bind();
        const auto addr_srv = srv.bind();
        a.sendto(addr_srv, to_span(msg("jittered")));
        // Must not have arrived before the fixed latency floor.
        net.advance(std::chrono::milliseconds(9));
        CHECK(!srv.recvfrom().has_value());
        // Must have arrived well after latency + max jitter.
        net.advance(std::chrono::milliseconds(30));
        CHECK(srv.recvfrom().has_value());
    }
}

TEST_SUITE("SimSocket: move semantics preserve the bound address") {
    TEST_CASE("move-construct after bind() still reports the correct local_addr() and routes") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        SimSocket a{net, lan};
        SimSocket peer{net, lan};
        const auto addr_a = a.bind();
        const auto addr_peer = peer.bind();

        SimSocket moved{std::move(a)};
        CHECK(moved.local_addr() == addr_a);

        // The moved-to object still owns the endpoint and can send/receive.
        moved.sendto(addr_peer, to_span(msg("hi")));
        net.advance(std::chrono::milliseconds(0));
        auto received = peer.recvfrom();
        REQUIRE(received.has_value());
        CHECK(received->first == addr_a);

        peer.sendto(addr_a, to_span(msg("reply")));
        net.advance(std::chrono::milliseconds(0));
        CHECK(moved.recvfrom().has_value());
    }

    TEST_CASE("move-assign over an already-bound destination adopts the source's address") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        SimSocket a{net, lan};
        SimSocket b{net, lan};
        SimSocket peer{net, lan};
        const auto addr_a = a.bind();
        b.bind();  // b's own (different) address, about to be discarded
        const auto addr_peer = peer.bind();

        b = std::move(a);
        CHECK(b.local_addr() == addr_a);

        b.sendto(addr_peer, to_span(msg("from-b")));
        net.advance(std::chrono::milliseconds(0));
        auto received = peer.recvfrom();
        REQUIRE(received.has_value());
        CHECK(received->first == addr_a);
    }
}

TEST_SUITE("SimNetwork: bind/rebind address-table correctness") {
    TEST_CASE("binding an address already owned by a different live endpoint throws") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        SimSocket a{net, lan};
        SimSocket b{net, lan};
        const auto addr_a = a.bind();
        CHECK_THROWS_AS(b.bind(addr_a), std::invalid_argument);
    }

    TEST_CASE("closing a non-colliding second binder does not remove the first's route") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        SimSocket a{net, lan};
        const auto addr_a = a.bind();
        {
            SimSocket b{net, lan};
            b.bind();  // a distinct, auto-allocated address
        }  // b destroyed here

        SimSocket peer{net, lan};
        peer.bind();
        peer.sendto(addr_a, to_span(msg("still-here")));
        net.advance(std::chrono::milliseconds(0));
        CHECK(a.recvfrom().has_value());
    }

    TEST_CASE("rebinding one endpoint to a new address stops the old address from routing to it") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        SimSocket a{net, lan};
        SimSocket peer{net, lan};
        const auto old_addr = a.bind();
        peer.bind();

        const auto new_addr = a.bind(TransportAddress::ipv4({192, 168, 1, 99}, 12345));
        CHECK(new_addr != old_addr);

        peer.sendto(old_addr, to_span(msg("to-old-address")));
        net.advance(std::chrono::milliseconds(0));
        CHECK(!a.recvfrom().has_value());  // the old route is gone

        peer.sendto(new_addr, to_span(msg("to-new-address")));
        net.advance(std::chrono::milliseconds(0));
        CHECK(a.recvfrom().has_value());
    }

    TEST_CASE("send() before bind() throws instead of invoking undefined behavior") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        SimSocket a{net, lan};
        SimSocket peer{net, lan};
        const auto addr_peer = peer.bind();
        CHECK_THROWS_AS(a.sendto(addr_peer, to_span(msg("too-early"))), std::bad_optional_access);
    }
}

TEST_SUITE("SimNetwork topology and allocation hardening") {
    TEST_CASE("an address pool is exhausted, not wrapped") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{10, 0, 0, 0}});
        std::vector<SimSocket> sockets;
        sockets.reserve(255);
        for (unsigned i = 0; i < 254; ++i) {
            sockets.emplace_back(net, lan);
            (void)sockets.back().bind();
        }
        // .1 through .254 are used; one more must throw (the old uint8
        // counter wrapped to the .0 network address and then duplicates).
        SimSocket extra{net, lan};
        bool threw = false;
        try {
            (void)extra.bind();
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CHECK(threw);
    }

    TEST_CASE("the port counter stays inside 49152-65535 and starts over at 49152") {
        AddressPool pool{Ipv4{{192, 0, 2, 0}}};
        // The whole range in order, 49152 through 65535 ...
        bool in_order = true;
        for (std::uint32_t port = 49152u; port <= 65535u; ++port) {
            in_order = in_order && pool.allocate_port() == port;
        }
        CHECK(in_order);
        // ... then the first one again: not 0, and not the well-known ports.
        CHECK(pool.allocate_port() == 49152);
        CHECK(pool.allocate_port() == 49153);
    }

    TEST_CASE(
        "a fixed host asking for an ephemeral port never gets port 0 and finds a freed port or its "
        "own") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 0, 2, 0}});
        const Ipv4 host{203, 0, 113, 7};
        const auto ask = [&] {
            return net.bind(net.create_endpoint(lan), TransportAddress::ipv4(host.octets, 0));
        };
        // Every port of the range, each held by a live endpoint of the one host.
        std::vector<EndpointId> holders;
        bool in_order = true;
        for (std::uint32_t port = 49152u; port <= 65535u; ++port) {
            const EndpointId id = net.create_endpoint(lan);
            in_order =
                in_order && net.bind(id, TransportAddress::ipv4(host.octets, 0)).port == port;
            holders.push_back(id);
        }
        CHECK(in_order);
        // Nothing is free: the next bind fails instead of handing out port 0.
        bool threw = false;
        try {
            (void)ask();
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CHECK(threw);
        // A port released in the middle of the range is the one the next bind
        // takes, although the counter starts over at 49152.
        net.destroy_endpoint(holders[50000u - 49152u]);
        const EndpointId second = net.create_endpoint(lan);
        const auto reused = net.bind(second, TransportAddress::ipv4(host.octets, 0));
        CHECK(reused.port == 50000);
        CHECK(std::get<Ipv4>(reused.ip) == host);
        // Every other port is taken again. The endpoint that holds 50000 may
        // bind again and keeps it: an address is in use only for a different
        // endpoint.
        const auto again = net.bind(second, TransportAddress::ipv4(host.octets, 0));
        CHECK(again.port == 50000);
    }

    TEST_CASE("self-parent and segment cycles are rejected at construction") {
        SimNetwork net;
        const SegmentId a = net.add_segment("a", Ipv4{{10, 1, 0, 0}});
        const SegmentId b = net.add_segment("b", Ipv4{{10, 2, 0, 0}});
        bool threw = false;
        try {
            net.connect(a, a);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CHECK(threw);
        net.connect(a, b);  // a's uplink goes to b: legal
        threw = false;
        try {
            net.connect(b, a);  // would close the loop b -> a -> b
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CHECK(threw);
        threw = false;
        try {
            net.attach_nat(b, a, NatPresets::full_cone());  // same cycle via NAT
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        CHECK(threw);
    }

    TEST_CASE("bind() with a wildcard host keeps the requested port") {
        SimNetwork net;
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 0, 2, 0}});
        SimSocket a{net, lan};
        const auto wildcard = a.bind(TransportAddress::ipv4({0, 0, 0, 0}, 9999));
        // A real bind(INADDR_ANY, 9999) serves port 9999; the old code
        // silently dropped both the host and the port.
        CHECK(wildcard.port == 9999);
        CHECK(std::get<Ipv4>(wildcard.ip) != Ipv4{{0, 0, 0, 0}});  // host auto-allocated
    }
}
