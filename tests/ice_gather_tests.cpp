#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <array>
#include <cstdint>
#include <optional>
#include <vector>

#include "byoio/core/transport_address.hpp"
#include "byoio/ice/candidate.hpp"
#include "byoio/ice/gather.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::ice;

namespace {
TransportAddress v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d,
                    std::uint16_t port) {
    return TransportAddress::ipv4({a, b, c, d}, port);
}

TransportAddress v6(std::array<std::uint8_t, 16> octets, std::uint16_t port) {
    return TransportAddress::ipv6(octets, port);
}
}  // namespace

TEST_SUITE("CandidateGatherer host candidates (M11a)") {
    TEST_CASE("Start emits exactly one EnumerateInterfacesRequest") {
        CandidateGatherer g;
        CHECK(!g.poll_event().has_value());
        CHECK(g.handle_write(start_gathering()));
        CHECK(g.poll_event() == EnumerateInterfacesRequest{});
        CHECK(!g.poll_event().has_value());  // one-shot
    }

    TEST_CASE("starting twice is rejected") {
        CandidateGatherer g;
        CHECK(g.handle_write(start_gathering()));
        CHECK(!g.handle_write(start_gathering()));
    }

    TEST_CASE("supplying interfaces before Start is rejected") {
        CandidateGatherer g;
        CHECK(!g.handle_write(supply_interfaces({InterfaceAddress{v4(10, 0, 0, 1, 0)}})));
    }

    TEST_CASE("a single interface yields one host candidate then Complete") {
        CandidateGatherer g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        const auto addr = v4(192, 168, 1, 5, 12345);
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{addr}})));

        auto ev1 = g.poll_read();
        REQUIRE(ev1.has_value());
        CHECK(ev1->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev1->candidate.type == CandidateType::Host);
        CHECK(ev1->candidate.address == addr);
        CHECK(ev1->candidate.base == addr);
        CHECK(ev1->candidate.component == kComponentRtp);
        CHECK(!ev1->candidate.foundation.empty());
        CHECK(ev1->candidate.priority == compute_priority(CandidateType::Host, 65535, 1));

        auto ev2 = g.poll_read();
        REQUIRE(ev2.has_value());
        CHECK(ev2->kind == GatheredCandidate::Kind::Complete);

        CHECK(!g.poll_read().has_value());
        CHECK(g.done());
    }

    TEST_CASE("multiple interfaces get distinct foundations") {
        CandidateGatherer g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        const auto a1 = v4(192, 168, 1, 5, 1000);
        const auto a2 = v4(192, 168, 1, 6, 1000);
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{a1}, InterfaceAddress{a2}})));

        auto ev1 = g.poll_read();
        auto ev2 = g.poll_read();
        auto ev3 = g.poll_read();
        REQUIRE(ev1.has_value());
        REQUIRE(ev2.has_value());
        REQUIRE(ev3.has_value());
        CHECK(ev1->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev2->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev3->kind == GatheredCandidate::Kind::Complete);
        CHECK(ev1->candidate.foundation != ev2->candidate.foundation);
    }

    TEST_CASE("IPv4 loopback is filtered out by default") {
        CandidateGatherer g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v4(127, 0, 0, 1, 1000)}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);  // no host candidate emitted
    }

    TEST_CASE("IPv4 loopback is included when configured") {
        GatherConfig cfg;
        cfg.include_loopback = true;
        CandidateGatherer g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        const auto addr = v4(127, 0, 0, 1, 1000);
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{addr}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev->candidate.address == addr);
    }

    TEST_CASE("IPv4 link-local (169.254/16) is filtered out by default") {
        CandidateGatherer g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v4(169, 254, 1, 1, 1000)}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
    }

    TEST_CASE("IPv6 loopback (::1) is filtered out by default") {
        CandidateGatherer g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        std::array<std::uint8_t, 16> loopback{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v6(loopback, 1000)}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
    }

    TEST_CASE("IPv6 link-local (fe80::/10) is filtered out by default") {
        CandidateGatherer g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        std::array<std::uint8_t, 16> ll{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v6(ll, 1000)}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
    }

    TEST_CASE("a routable IPv6 interface yields a host candidate") {
        CandidateGatherer g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        std::array<std::uint8_t, 16> routable{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                              0,    0,    0,    0,    0, 0, 0, 1};
        const auto addr = v6(routable, 5000);
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{addr}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev->candidate.address == addr);
    }

    TEST_CASE("zero supplied interfaces still signals Complete") {
        CandidateGatherer g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
        CHECK(!g.poll_read().has_value());
    }

    TEST_CASE("Cancel before completion marks the gatherer done with no further events") {
        CandidateGatherer g;
        CHECK(g.handle_write(start_gathering()));
        CHECK(g.handle_write(cancel_gathering()));
        CHECK(g.done());
        CHECK(!g.poll_read().has_value());
        // Interfaces supplied after Cancel are rejected (no longer enumerating).
        CHECK(!g.handle_write(supply_interfaces({InterfaceAddress{v4(10, 0, 0, 1, 0)}})));
    }

    TEST_CASE("respects a non-default component id") {
        GatherConfig cfg;
        cfg.component = kComponentRtcp;
        CandidateGatherer g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v4(10, 0, 0, 1, 9000)}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->candidate.component == kComponentRtcp);
    }
}
