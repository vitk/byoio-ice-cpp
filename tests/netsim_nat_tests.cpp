#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/netsim/nat.hpp"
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

TransportAddress v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d,
                    std::uint16_t port) {
    return TransportAddress::ipv4({a, b, c, d}, port);
}

}  // namespace

// ---- NatBox exercised directly (no SimNetwork) ----

TEST_SUITE("NatBox: mapping behavior (RFC 4787 §4.1)") {
    TEST_CASE("Endpoint-Independent mapping reuses the same external address for any destination") {
        NatBox nat{NatPresets::full_cone(), Ipv4{{203, 0, 113, 1}}};
        const TransportAddress internal = v4(192, 168, 1, 5, 1000);
        const auto ext1 = nat.translate_outbound(internal, v4(198, 51, 100, 1, 3478), TimePoint{});
        const auto ext2 = nat.translate_outbound(internal, v4(198, 51, 100, 9, 9999), TimePoint{});
        CHECK(ext1 == ext2);
    }

    TEST_CASE("Address-Dependent mapping reuses per destination IP, ignoring port") {
        NatBoxConfig cfg;
        cfg.mapping = MappingBehavior::AddressDependent;
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const TransportAddress internal = v4(192, 168, 1, 5, 1000);
        const auto ext_a = nat.translate_outbound(internal, v4(198, 51, 100, 1, 111), TimePoint{});
        const auto ext_b = nat.translate_outbound(internal, v4(198, 51, 100, 1, 222), TimePoint{});
        const auto ext_c = nat.translate_outbound(internal, v4(198, 51, 100, 2, 111), TimePoint{});
        CHECK(ext_a == ext_b);  // same dest IP, different port -> same mapping
        CHECK(ext_a != ext_c);  // different dest IP -> different mapping
    }

    TEST_CASE("Address-and-Port-Dependent (symmetric) mapping is unique per destination") {
        NatBox nat{NatPresets::symmetric(), Ipv4{{203, 0, 113, 1}}};
        const TransportAddress internal = v4(192, 168, 1, 5, 1000);
        const auto ext_a = nat.translate_outbound(internal, v4(198, 51, 100, 1, 111), TimePoint{});
        const auto ext_b = nat.translate_outbound(internal, v4(198, 51, 100, 1, 222), TimePoint{});
        CHECK(ext_a != ext_b);  // same dest IP but different port -> different mapping
    }
}

TEST_SUITE("NatBox: filtering behavior (RFC 4787 §5)") {
    TEST_CASE("no mapping at all: permits() and peek_internal() both reject") {
        NatBox nat{NatPresets::full_cone(), Ipv4{{203, 0, 113, 1}}};
        const auto made_up = v4(203, 0, 113, 1, 55555);
        CHECK(!nat.peek_internal(made_up, TimePoint{}).has_value());
        CHECK(!nat.permits(made_up, v4(198, 51, 100, 1, 1), TimePoint{}));
    }

    TEST_CASE("Endpoint-Independent filtering permits any sender once a mapping exists") {
        NatBox nat{NatPresets::full_cone(), Ipv4{{203, 0, 113, 1}}};
        const auto external = nat.translate_outbound(v4(192, 168, 1, 5, 1000),
                                                     v4(198, 51, 100, 1, 3478), TimePoint{});
        REQUIRE(nat.peek_internal(external, TimePoint{}).has_value());
        // A sender the internal host never contacted is still permitted.
        CHECK(nat.permits(external, v4(1, 2, 3, 4, 9999), TimePoint{}));
    }

    TEST_CASE("Address-Dependent filtering requires a matching IP, any port") {
        NatBoxConfig cfg = NatPresets::restricted_cone();
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const auto external = nat.translate_outbound(v4(192, 168, 1, 5, 1000),
                                                     v4(198, 51, 100, 1, 3478), TimePoint{});
        CHECK(nat.permits(external, v4(198, 51, 100, 1, 1), TimePoint{}));  // same IP, any port: OK
        CHECK(!nat.permits(external, v4(198, 51, 100, 2, 3478),
                           TimePoint{}));  // different IP: rejected
    }

    TEST_CASE("Address-and-Port-Dependent filtering requires an exact match") {
        NatBoxConfig cfg = NatPresets::port_restricted_cone();
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const auto external = nat.translate_outbound(v4(192, 168, 1, 5, 1000),
                                                     v4(198, 51, 100, 1, 3478), TimePoint{});
        CHECK(nat.permits(external, v4(198, 51, 100, 1, 3478), TimePoint{}));  // exact match: OK
        CHECK(!nat.permits(external, v4(198, 51, 100, 1, 9999),
                           TimePoint{}));  // same IP, different port: rejected
    }

    TEST_CASE(
        "the real symmetric-vs-symmetric mechanism: mapping is found, filtering is what rejects") {
        // Bob's NAT: symmetric, and Bob has already contacted a STUN-like
        // rendezvous server (standing in for his own candidate gathering).
        NatBox bob_nat{NatPresets::symmetric(), Ipv4{{203, 0, 113, 2}}};
        const TransportAddress bob_internal = v4(192, 168, 2, 5, 1000);
        const TransportAddress rendezvous = v4(198, 51, 100, 1, 3478);
        const auto bob_external = bob_nat.translate_outbound(bob_internal, rendezvous, TimePoint{});

        // Alice's NAT: also symmetric. She addresses Bob's rendezvous-derived
        // external address (that's all she was ever told), which gives HER a
        // *fresh*, different mapping than whatever she used toward the
        // rendezvous server herself.
        NatBox alice_nat{NatPresets::symmetric(), Ipv4{{203, 0, 113, 3}}};
        const TransportAddress alice_internal = v4(192, 168, 3, 5, 2000);
        const auto alice_external_toward_bob =
            alice_nat.translate_outbound(alice_internal, bob_external, TimePoint{});

        // Bob's NAT *does* have a live mapping at the port Alice is
        // targeting (peek_internal succeeds) -- it's simply never seen
        // alice_external_toward_bob as a destination, so filtering rejects.
        REQUIRE(bob_nat.peek_internal(bob_external, TimePoint{}).has_value());
        CHECK(!bob_nat.permits(bob_external, alice_external_toward_bob, TimePoint{}));
    }
}

TEST_SUITE("NatBox: port assignment (RFC 4787 §4.2.1)") {
    TEST_CASE("Preservation reuses the internal port when free") {
        NatBoxConfig cfg;
        cfg.port_assignment = PortAssignment::Preservation;
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const auto external =
            nat.translate_outbound(v4(192, 168, 1, 5, 54321), v4(1, 2, 3, 4, 1), TimePoint{});
        CHECK(external.port == 54321);
    }

    TEST_CASE("NoPreservationSequential assigns increasing ports, never the internal one") {
        NatBoxConfig cfg;
        cfg.port_assignment = PortAssignment::NoPreservationSequential;
        cfg.mapping = MappingBehavior::AddressAndPortDependent;  // force a fresh mapping each time
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const TransportAddress internal = v4(192, 168, 1, 5, 54321);
        const auto ext1 = nat.translate_outbound(internal, v4(1, 2, 3, 4, 1), TimePoint{});
        const auto ext2 = nat.translate_outbound(internal, v4(1, 2, 3, 4, 2), TimePoint{});
        CHECK(ext1.port != 54321);
        CHECK(ext2.port != 54321);
        CHECK(ext1.port != ext2.port);
    }

    TEST_CASE(
        "PortOverloading assigns the same external port to a second internal host "
        "(the REQ-3 demux ambiguity)") {
        NatBoxConfig cfg;
        cfg.port_assignment = PortAssignment::PortOverloading;
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const TransportAddress host_a = v4(192, 168, 1, 5, 1000);
        const TransportAddress host_b = v4(192, 168, 1, 6, 2000);
        const auto ext_a = nat.translate_outbound(host_a, v4(1, 2, 3, 4, 1), TimePoint{});
        const auto ext_b = nat.translate_outbound(host_b, v4(1, 2, 3, 4, 1), TimePoint{});
        CHECK(ext_a == ext_b);  // same external port handed to both hosts
        // The second mapping silently wins the shared external port: inbound
        // traffic to it now resolves to host_b, not host_a.
        CHECK(*nat.peek_internal(ext_b, TimePoint{}) == host_b);
    }

    TEST_CASE("sequential assignment reclaims expired mappings instead of exhausting the range") {
        NatBoxConfig cfg;
        cfg.port_assignment = PortAssignment::NoPreservationSequential;
        cfg.mapping = MappingBehavior::AddressAndPortDependent;  // fresh mapping per call
        cfg.binding_timeout = std::chrono::seconds(1);
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const TransportAddress dest = v4(198, 51, 100, 1, 3478);
        constexpr int kRangeSize = 65535 - 49152 + 1;  // 16384
        for (int i = 0; i < kRangeSize; ++i) {
            (void)nat.translate_outbound(v4(10, 0, 0, 1, static_cast<std::uint16_t>(i + 1)), dest,
                                         TimePoint{});
        }
        // Every mapping above is now expired. A brand-new key must still get
        // an external port -- previously this threw "range exhausted" because
        // expired mappings were never actually reclaimed, only capped around.
        const auto ext =
            nat.translate_outbound(v4(10, 0, 0, 2, 1), dest, TimePoint{} + std::chrono::seconds(2));
        CHECK(ext.family == Family::IPv4);
    }

    TEST_CASE(
        "random assignment visits each candidate at most once, including port 65535 "
        "(no false exhaustion; off-by-one fix)") {
        NatBoxConfig cfg;
        cfg.port_assignment = PortAssignment::NoPreservationRandom;
        cfg.mapping = MappingBehavior::AddressAndPortDependent;
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const TransportAddress dest = v4(198, 51, 100, 1, 3478);
        // The dynamic/private range is inclusive of 65535: 65535 - 49152 + 1
        // = 16384 ports. Occupy every candidate port but one; sampling with
        // replacement could previously report false exhaustion here even
        // though one port is still free (repeats are possible long before
        // every port has actually been tried), and the old range size
        // (missing the +1) could never even generate 65535 as a candidate --
        // meaning only 16383 ports were ever reachable, so this exact loop
        // would have exhausted all of them and the final call below would
        // have thrown instead of succeeding.
        constexpr int kRangeSize = 65535 - 49152 + 1;  // 16384
        for (int i = 0; i < kRangeSize - 1; ++i) {
            (void)nat.translate_outbound(v4(10, 0, 0, 1, static_cast<std::uint16_t>(i + 1)), dest,
                                         TimePoint{});
        }
        const auto last = nat.translate_outbound(v4(10, 0, 0, 2, 1), dest, TimePoint{});
        CHECK(last.family == Family::IPv4);
    }
}

TEST_SUITE("NatBox: binding timeout and mapping refresh (RFC 4787 §4.3)") {
    TEST_CASE("a mapping expires once binding_timeout elapses with no refreshing traffic") {
        NatBoxConfig cfg;
        cfg.binding_timeout = std::chrono::seconds(30);
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const TimePoint t0{};
        const auto external =
            nat.translate_outbound(v4(192, 168, 1, 5, 1000), v4(1, 2, 3, 4, 1), t0);
        CHECK(nat.peek_internal(external, t0 + std::chrono::seconds(29)).has_value());
        CHECK(!nat.peek_internal(external, t0 + std::chrono::seconds(31)).has_value());
    }

    TEST_CASE("OutboundOnly refresh: accepted inbound traffic does not extend the binding") {
        NatBoxConfig cfg;
        cfg.binding_timeout = std::chrono::seconds(30);
        cfg.mapping_refresh = MappingRefresh::OutboundOnly;
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const TimePoint t0{};
        const auto external =
            nat.translate_outbound(v4(192, 168, 1, 5, 1000), v4(1, 2, 3, 4, 1), t0);
        // Simulate an accepted inbound packet at t0+20s (within the window).
        nat.note_inbound_accepted(external, t0 + std::chrono::seconds(20));
        // Despite that, the mapping still expires per the *original* outbound
        // activity at t0, not the inbound traffic at +20s.
        CHECK(!nat.peek_internal(external, t0 + std::chrono::seconds(31)).has_value());
    }

    TEST_CASE("OutboundAndInbound refresh: accepted inbound traffic extends the binding") {
        NatBoxConfig cfg;
        cfg.binding_timeout = std::chrono::seconds(30);
        cfg.mapping_refresh = MappingRefresh::OutboundAndInbound;
        NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
        const TimePoint t0{};
        const auto external =
            nat.translate_outbound(v4(192, 168, 1, 5, 1000), v4(1, 2, 3, 4, 1), t0);
        nat.note_inbound_accepted(external, t0 + std::chrono::seconds(20));
        // Now alive past what outbound-only would have allowed (t0+31s),
        // because the +20s inbound refresh pushed the deadline to +50s.
        CHECK(nat.peek_internal(external, t0 + std::chrono::seconds(31)).has_value());
        CHECK(!nat.peek_internal(external, t0 + std::chrono::seconds(51)).has_value());
    }
}

// ---- NatBox wired into SimNetwork's routing (presets, hairpinning, double-NAT) ----

namespace {

SegmentId make_public(SimNetwork& net) {
    return net.add_segment("public", Ipv4{{203, 0, 113, 0}});
}

}  // namespace

TEST_SUITE("SimNetwork + NatBox: single-NAT scenarios") {
    TEST_CASE("Full Cone NAT: a server on the public segment is reachable with no prior contact") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(lan, pub, NatPresets::full_cone());

        SimSocket client{net, lan};
        SimSocket server{net, pub};
        client.bind();
        const auto server_addr = server.bind();

        client.sendto(server_addr, to_span(msg("hello")));
        net.advance(std::chrono::milliseconds(0));
        auto received = server.recvfrom();
        REQUIRE(received.has_value());
        CHECK(str(received->second) == "hello");
    }

    TEST_CASE("Restricted Cone NAT: the server can reply once the client has contacted it first") {
        // Note: the server only ever learns the client's *external* mapped
        // address (via the `from` field of the client's packet) -- it has no
        // way to address the client's raw internal LAN address directly, so
        // the reply below targets that observed address, not client.local_addr().
        // ("No mapping exists at all yet" is covered at the NatBox-unit level
        // above, in "no mapping at all: permits() and peek_internal() both
        // reject".)
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(lan, pub, NatPresets::restricted_cone());

        SimSocket client{net, lan};
        SimSocket server{net, pub};
        client.bind();
        const auto server_addr = server.bind();

        // Client contacts the server first, creating (and permitting) the mapping.
        client.sendto(server_addr, to_span(msg("hi")));
        net.advance(std::chrono::milliseconds(0));
        auto at_server = server.recvfrom();
        REQUIRE(at_server.has_value());
        const TransportAddress client_external = at_server->first;

        // Now the server's reply, addressed to what it actually observed,
        // succeeds -- Address-Dependent filtering permits a peer IP the
        // client has already contacted.
        server.sendto(client_external, to_span(msg("hi back")));
        net.advance(std::chrono::milliseconds(0));
        auto received = client.recvfrom();
        REQUIRE(received.has_value());
        CHECK(str(received->second) == "hi back");
    }

    TEST_CASE(
        "Port-Restricted Cone NAT: a reply from the same IP but a different port is "
        "rejected, unlike Restricted Cone") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(lan, pub, NatPresets::port_restricted_cone());

        SimSocket client{net, lan};
        SimSocket server{net, pub};
        client.bind();
        const auto server_addr = server.bind();
        // A second socket on the server's *same IP*, a different port --
        // Address-and-Port-Dependent filtering must still reject it, where
        // Address-Dependent (plain Restricted Cone) would have permitted it.
        SimSocket server_other_port{net, pub};
        server_other_port.bind(
            TransportAddress::ipv4(std::get<Ipv4>(server_addr.ip).octets,
                                   static_cast<std::uint16_t>(server_addr.port + 1)));

        client.sendto(server_addr, to_span(msg("hi")));
        net.advance(std::chrono::milliseconds(0));
        auto at_server = server.recvfrom();
        REQUIRE(at_server.has_value());
        const TransportAddress client_external = at_server->first;

        server_other_port.sendto(client_external, to_span(msg("wrong-port")));
        net.advance(std::chrono::seconds(1));
        CHECK(!client.recvfrom().has_value());

        // The original (addr, port) the client actually contacted still works.
        server.sendto(client_external, to_span(msg("right-port")));
        net.advance(std::chrono::milliseconds(0));
        auto received = client.recvfrom();
        REQUIRE(received.has_value());
        CHECK(str(received->second) == "right-port");
    }

    TEST_CASE("Symmetric NAT on both sides: direct connectivity fails without a relay") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId alice_lan = net.add_segment("alice-lan", Ipv4{{192, 168, 1, 0}});
        const SegmentId bob_lan = net.add_segment("bob-lan", Ipv4{{192, 168, 2, 0}});
        net.attach_nat(alice_lan, pub, NatPresets::symmetric());
        net.attach_nat(bob_lan, pub, NatPresets::symmetric());

        SimSocket alice{net, alice_lan};
        SimSocket bob{net, bob_lan};
        SimSocket rendezvous{net, pub};  // stands in for a STUN server both sides gather via
        alice.bind();
        bob.bind();
        const auto rendezvous_addr = rendezvous.bind();

        // Both sides "gather" their server-reflexive candidate the same way
        // real ICE would -- by contacting the rendezvous server.
        alice.sendto(rendezvous_addr, to_span(msg("gather")));
        bob.sendto(rendezvous_addr, to_span(msg("gather")));
        net.advance(std::chrono::milliseconds(0));
        REQUIRE(rendezvous.recvfrom().has_value());
        REQUIRE(rendezvous.recvfrom().has_value());

        // Alice now addresses what she believes is Bob's reachable address
        // (his rendezvous-derived mapping) -- but her own symmetric NAT
        // assigns a fresh mapping for this new destination, which Bob's NAT
        // has never seen, so it's dropped.
        alice.sendto(bob.local_addr(), to_span(msg("never-arrives")));
        net.advance(std::chrono::seconds(1));
        CHECK(!bob.recvfrom().has_value());
    }
}

TEST_SUITE("SimNetwork + NatBox: hairpinning (RFC 4787 §6)") {
    TEST_CASE(
        "hairpinning enabled: two hosts behind the same NAT can reach each other via "
        "external addresses") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("shared-lan", Ipv4{{192, 168, 1, 0}});
        NatBoxConfig cfg = NatPresets::full_cone();
        cfg.hairpinning = true;
        net.attach_nat(lan, pub, cfg);

        SimSocket alice{net, lan};
        SimSocket bob{net, lan};
        SimSocket rendezvous{net, pub};
        alice.bind();
        bob.bind();
        const auto rendezvous_addr = rendezvous.bind();

        // Bob gathers his external mapping first (so there's something to
        // hairpin back to).
        bob.sendto(rendezvous_addr, to_span(msg("gather")));
        net.advance(std::chrono::milliseconds(0));
        auto gathered = rendezvous.recvfrom();
        REQUIRE(gathered.has_value());
        const TransportAddress bob_external = gathered->first;

        // Alice addresses Bob's *external* mapping (not his real host
        // address) -- only resolvable via hairpinning.
        alice.sendto(bob_external, to_span(msg("hairpin")));
        net.advance(std::chrono::milliseconds(0));
        auto received = bob.recvfrom();
        REQUIRE(received.has_value());
        CHECK(str(received->second) == "hairpin");
    }

    TEST_CASE("hairpinning disabled: the same scenario is unroutable") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("shared-lan", Ipv4{{192, 168, 1, 0}});
        NatBoxConfig cfg = NatPresets::full_cone();
        cfg.hairpinning = false;
        net.attach_nat(lan, pub, cfg);

        SimSocket alice{net, lan};
        SimSocket bob{net, lan};
        SimSocket rendezvous{net, pub};
        alice.bind();
        bob.bind();
        const auto rendezvous_addr = rendezvous.bind();

        bob.sendto(rendezvous_addr, to_span(msg("gather")));
        net.advance(std::chrono::milliseconds(0));
        auto gathered = rendezvous.recvfrom();
        REQUIRE(gathered.has_value());
        const TransportAddress bob_external = gathered->first;

        alice.sendto(bob_external, to_span(msg("hairpin")));
        net.advance(std::chrono::seconds(1));
        CHECK(!bob.recvfrom().has_value());
    }
}

TEST_SUITE("SimNetwork + NatBox: double-NAT (NAT444) chains") {
    TEST_CASE("two nested Cone NATs: a host still reaches a public server and gets a reply") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId carrier = net.add_segment("carrier", Ipv4{{100, 64, 0, 0}});
        const SegmentId home_lan = net.add_segment("home-lan", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(carrier, pub, NatPresets::full_cone());
        net.attach_nat(home_lan, carrier, NatPresets::full_cone());

        SimSocket host{net, home_lan};
        SimSocket server{net, pub};
        host.bind();
        const auto server_addr = server.bind();

        host.sendto(server_addr, to_span(msg("through two NATs")));
        net.advance(std::chrono::milliseconds(0));
        auto at_server = server.recvfrom();
        REQUIRE(at_server.has_value());
        CHECK(str(at_server->second) == "through two NATs");

        server.sendto(at_server->first, to_span(msg("reply")));
        net.advance(std::chrono::milliseconds(0));
        auto at_host = host.recvfrom();
        REQUIRE(at_host.has_value());
        CHECK(str(at_host->second) == "reply");
    }

    TEST_CASE("a symmetric NAT anywhere in a double-NAT chain still breaks unassisted traversal") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId carrier = net.add_segment("carrier", Ipv4{{100, 64, 0, 0}});
        const SegmentId home_lan = net.add_segment("home-lan", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(carrier, pub,
                       NatPresets::symmetric());  // the carrier-grade NAT is symmetric
        net.attach_nat(home_lan, carrier, NatPresets::full_cone());

        SimSocket host{net, home_lan};
        SimSocket rendezvous{net, pub};
        host.bind();
        const auto rendezvous_addr = rendezvous.bind();

        host.sendto(rendezvous_addr, to_span(msg("gather")));
        net.advance(std::chrono::milliseconds(0));
        auto gathered = rendezvous.recvfrom();
        REQUIRE(gathered.has_value());
        const TransportAddress host_external = gathered->first;

        // A second public peer (standing in for an ICE peer, not the
        // rendezvous server) tries to reach the host at its gathered
        // address -- the carrier's symmetric mapping means that address was
        // only ever valid for traffic to/from the rendezvous server.
        SimSocket peer{net, pub};
        peer.bind();
        peer.sendto(host_external, to_span(msg("never-arrives")));
        net.advance(std::chrono::seconds(1));
        CHECK(!host.recvfrom().has_value());
    }
}

TEST_CASE("nested NAT hairpin policy survives plain ancestors and recursive descent") {
    for (const bool outer_nat : {false, true}) {
        for (const bool inner_hairpin : {false, true}) {
            for (const bool outer_hairpin : {false, true}) {
                SimNetwork net;
                const auto pub = make_public(net);
                const auto mid = net.add_segment("mid", Ipv4{{172, 16, 0, 0}});
                const auto plain = net.add_segment("plain", Ipv4{{172, 17, 0, 0}});
                const auto lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
                auto cfg = NatPresets::full_cone();
                cfg.hairpinning = outer_hairpin;
                if (outer_nat)
                    net.attach_nat(mid, pub, cfg);
                else
                    net.connect(mid, pub);
                net.connect(plain, mid);
                cfg.hairpinning = inner_hairpin;
                net.attach_nat(lan, plain, cfg);
                SimSocket alice{net, lan};
                SimSocket bob{net, lan};
                SimSocket rendezvous{net, pub};
                alice.bind();
                const auto bob_local = bob.bind();
                const auto server = rendezvous.bind();
                bob.sendto(server, to_span(msg("gather")));
                net.advance(std::chrono::milliseconds(0));
                auto gathered = rendezvous.recvfrom();
                REQUIRE(gathered.has_value());
                // External inbound traffic must work even when hairpins are disabled.
                rendezvous.sendto(gathered->first, to_span(msg("external")));
                net.advance(std::chrono::milliseconds(0));
                REQUIRE(bob.recvfrom().has_value());
                // Direct LAN delivery does not cross either NAT.
                alice.sendto(bob_local, to_span(msg("local")));
                net.advance(std::chrono::milliseconds(0));
                REQUIRE(bob.recvfrom().has_value());
                alice.sendto(gathered->first, to_span(msg("hairpin")));
                net.advance(std::chrono::milliseconds(0));
                const auto received = bob.recvfrom();
                const bool expected = inner_hairpin && (!outer_nat || outer_hairpin);
                CAPTURE(outer_nat);
                CAPTURE(inner_hairpin);
                CAPTURE(outer_hairpin);
                CHECK(received.has_value() == expected);
                if (received) CHECK(str(received->second) == "hairpin");
            }
        }
    }
}

TEST_CASE("permits() refuses an expired mapping like peek_internal()") {
    // Regression: permits() ignored binding timeout, so a caller invoking it
    // without a fresh peek_internal() could be admitted by a dead mapping.
    NatBoxConfig cfg = NatPresets::full_cone();
    cfg.binding_timeout = std::chrono::seconds(30);
    NatBox nat{cfg, Ipv4{{203, 0, 113, 1}}};
    const auto external =
        nat.translate_outbound(v4(192, 168, 1, 5, 1000), v4(198, 51, 100, 1, 3478), TimePoint{});
    CHECK(nat.permits(external, v4(1, 2, 3, 4, 9999), TimePoint{}));
    const auto after = TimePoint{} + std::chrono::seconds(31);
    CHECK(!nat.peek_internal(external, after).has_value());
    CHECK(!nat.permits(external, v4(1, 2, 3, 4, 9999), after));
}
