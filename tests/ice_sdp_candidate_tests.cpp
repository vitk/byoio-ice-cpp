#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <array>
#include <cstdint>

#include "byoio/core/transport_address.hpp"
#include "byoio/ice/candidate.hpp"
#include "byoio/ice/sdp_candidate.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::ice;

TEST_SUITE("SDP candidate-attribute parsing (RFC 8839 §5.1)") {
    TEST_CASE("parses a plain UDP host candidate") {
        auto r =
            parse_candidate_attribute("candidate:1 1 UDP 2130706431 192.168.1.5 54321 typ host");
        REQUIRE(r);
        const auto& c = r.value();
        CHECK(c.foundation == "1");
        CHECK(c.component == kComponentRtp);
        CHECK(c.priority == 2130706431u);
        CHECK(c.type == CandidateType::Host);
        CHECK(c.address == TransportAddress::ipv4({192, 168, 1, 5}, 54321));
        CHECK(c.address == c.base);
        CHECK_FALSE(c.related_address.has_value());
    }

    TEST_CASE("accepts an 'a=' prefixed SDP attribute line") {
        auto r = parse_candidate_attribute("a=candidate:1 1 UDP 100 10.0.0.1 1000 typ host");
        REQUIRE(r);
        CHECK(r.value().priority == 100u);
    }

    TEST_CASE("parses srflx with raddr/rport") {
        auto r = parse_candidate_attribute(
            "candidate:2 1 UDP 1694498815 203.0.113.9 54321 typ srflx raddr 192.168.1.5 rport "
            "54321");
        REQUIRE(r);
        const auto& c = r.value();
        CHECK(c.type == CandidateType::ServerReflexive);
        CHECK(c.address == TransportAddress::ipv4({203, 0, 113, 9}, 54321));
        REQUIRE(c.related_address.has_value());
        CHECK(*c.related_address == TransportAddress::ipv4({192, 168, 1, 5}, 54321));
    }

    TEST_CASE("relay and prflx type tokens parse correctly") {
        auto relay = parse_candidate_attribute("candidate:3 2 UDP 1 198.51.100.1 3000 typ relay");
        REQUIRE(relay);
        CHECK(relay.value().type == CandidateType::Relay);
        CHECK(relay.value().component == kComponentRtcp);

        auto prflx = parse_candidate_attribute("candidate:4 1 UDP 1 198.51.100.2 3001 typ prflx");
        REQUIRE(prflx);
        CHECK(prflx.value().type == CandidateType::PeerReflexive);
    }

    TEST_CASE("transport is case-insensitive but must be UDP") {
        CHECK(parse_candidate_attribute("candidate:1 1 udp 1 10.0.0.1 1 typ host"));
        auto tcp = parse_candidate_attribute("candidate:1 1 TCP 1 10.0.0.1 1 typ host");
        CHECK_FALSE(tcp.has_value());
    }

    TEST_CASE("rejects unsupported candidate type") {
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 10.0.0.1 1 typ bogus");
        CHECK_FALSE(r.has_value());
    }

    TEST_CASE("rejects too few fields") {
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 10.0.0.1 1");
        CHECK_FALSE(r.has_value());
    }

    TEST_CASE("rejects a non-'candidate:' attribute") {
        auto r = parse_candidate_attribute("ice-ufrag:abcd");
        CHECK_FALSE(r.has_value());
    }

    TEST_CASE("rejects an FQDN / mDNS connection-address") {
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 host.local 1 typ host");
        CHECK_FALSE(r.has_value());
    }

    TEST_CASE("rejects raddr without a matching rport and vice versa") {
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 1 10.0.0.1 1 typ srflx raddr 10.0.0.2")
                .has_value());
    }

    TEST_CASE("component id must be in [1, 256]") {
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 0 UDP 1 10.0.0.1 1 typ host").has_value());
        CHECK(parse_candidate_attribute("candidate:1 256 UDP 1 10.0.0.1 1 typ host").has_value());
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 257 UDP 1 10.0.0.1 1 typ host").has_value());
    }

    TEST_CASE("rejects malformed IPv4 literals") {
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 1 999.1.1.1 1 typ host").has_value());
        CHECK_FALSE(parse_candidate_attribute("candidate:1 1 UDP 1 1.2.3 1 typ host").has_value());
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 1 1.2.3.4.5 1 typ host").has_value());
    }

    TEST_CASE("parses IPv6 literals, with and without '::' compression") {
        auto full = parse_candidate_attribute(
            "candidate:1 1 UDP 1 2001:0db8:0000:0000:0000:0000:0000:0001 1 typ host");
        REQUIRE(full);
        std::array<std::uint8_t, 16> expected{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                              0,    0,    0,    0,    0, 0, 0, 1};
        CHECK(full.value().address == TransportAddress::ipv6(expected, 1));

        auto compressed = parse_candidate_attribute("candidate:1 1 UDP 1 2001:db8::1 1 typ host");
        REQUIRE(compressed);
        CHECK(compressed.value().address == TransportAddress::ipv6(expected, 1));

        auto loopback = parse_candidate_attribute("candidate:1 1 UDP 1 ::1 1 typ host");
        REQUIRE(loopback);
        std::array<std::uint8_t, 16> loop_expected{};
        loop_expected[15] = 1;
        CHECK(loopback.value().address == TransportAddress::ipv6(loop_expected, 1));
    }

    TEST_CASE("rejects malformed IPv6 literals") {
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 1 2001:db8::1::2 1 typ host").has_value());
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 1 2001:db8:1 1 typ host").has_value());
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 1 2001:zzzz::1 1 typ host").has_value());
        // Triple colon produces an empty group when split around "::".
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 1 2001:::1 1 typ host").has_value());
        // A group with more than 4 hex digits.
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 1 20011:db8::1 1 typ host").has_value());
    }

    TEST_CASE("IPv6 literals accept uppercase hex digits") {
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 2001:DB8::1 1 typ host");
        REQUIRE(r);
        std::array<std::uint8_t, 16> expected{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                              0,    0,    0,    0,    0, 0, 0, 1};
        CHECK(r.value().address == TransportAddress::ipv6(expected, 1));
    }

    TEST_CASE("equals_ci treats differing-length tokens as unequal (not just wrong content)") {
        auto r = parse_candidate_attribute("candidate:1 1 SCTP 1 10.0.0.1 1 typ host");
        CHECK_FALSE(r.has_value());
    }

    TEST_CASE("rejects a malformed IPv4 literal with a non-digit octet") {
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 1 1.2.a.4 1 typ host").has_value());
    }

    TEST_CASE("rejects a candidate attribute with an empty or too-long foundation") {
        CHECK_FALSE(
            parse_candidate_attribute("candidate: 1 UDP 1 10.0.0.1 1 typ host").has_value());
        const std::string too_long_foundation(33, 'a');
        CHECK_FALSE(parse_candidate_attribute("candidate:" + too_long_foundation +
                                              " 1 UDP 1 10.0.0.1 1 typ host")
                        .has_value());
    }

    TEST_CASE("rejects a foundation with a character outside ice-char") {
        // RFC 8839 §5.1: "foundation = 1*32ice-char", and
        // "ice-char = ALPHA / DIGIT / \"+\" / \"/\"". The length was all the
        // parser checked.
        const auto legal =
            parse_candidate_attribute("candidate:Az09+/ 1 UDP 1 10.0.0.1 1 typ host");
        REQUIRE(legal);
        CHECK(legal.value().foundation == "Az09+/");
        for (const char bad : {'-', '_', '.', ':', '~', '='}) {
            const std::string foundation = std::string("ab") + bad + "cd";
            CAPTURE(foundation);
            CHECK_FALSE(parse_candidate_attribute("candidate:" + foundation +
                                                  " 1 UDP 1 10.0.0.1 1 typ host")
                            .has_value());
        }
    }

    TEST_CASE("rejects a priority outside 1 to 2^31 - 1") {
        // RFC 8839 §5.1: the priority "is a positive integer between 1 and
        // (2**31 - 1) inclusive"; RFC 8445 §5.1.2 says the same of every
        // candidate. The parser took anything that fit in 32 bits.
        const auto lowest = parse_candidate_attribute("candidate:1 1 UDP 1 10.0.0.1 1 typ host");
        const auto highest =
            parse_candidate_attribute("candidate:1 1 UDP 2147483647 10.0.0.1 1 typ host");
        REQUIRE(lowest);
        REQUIRE(highest);
        CHECK(highest.value().priority == 2147483647u);
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 0 10.0.0.1 1 typ host").has_value());
        CHECK_FALSE(parse_candidate_attribute("candidate:1 1 UDP 2147483648 10.0.0.1 1 typ host")
                        .has_value());
        CHECK_FALSE(parse_candidate_attribute("candidate:1 1 UDP 4294967295 10.0.0.1 1 typ host")
                        .has_value());
    }

    TEST_CASE("rejects non-numeric component, priority, and port fields") {
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 abc UDP 1 10.0.0.1 1 typ host").has_value());
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP abc 10.0.0.1 1 typ host").has_value());
        CHECK_FALSE(
            parse_candidate_attribute("candidate:1 1 UDP 1 10.0.0.1 abc typ host").has_value());
    }

    TEST_CASE("rejects a candidate attribute missing the 'typ' keyword") {
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 10.0.0.1 1 bogus host");
        CHECK_FALSE(r.has_value());
    }

    TEST_CASE("rejects a malformed rport number and a malformed raddr address") {
        CHECK_FALSE(parse_candidate_attribute(
                        "candidate:1 1 UDP 1 10.0.0.1 1 typ srflx raddr 10.0.0.2 rport abc")
                        .has_value());
        CHECK_FALSE(parse_candidate_attribute(
                        "candidate:1 1 UDP 1 10.0.0.1 1 typ srflx raddr bad.addr rport 1")
                        .has_value());
    }
}

TEST_SUITE("SDP candidate-attribute mDNS parsing (mDNS candidates draft)") {
    TEST_CASE("a '.local' address is rejected by default") {
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 abc123.local 1000 typ host");
        CHECK_FALSE(r.has_value());
    }

    TEST_CASE("a '.local' address is accepted unresolved when allow_mdns is set") {
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 abc123.local 1000 typ host", true);
        REQUIRE(r);
        const auto& c = r.value();
        REQUIRE(c.mdns_name.has_value());
        CHECK(*c.mdns_name == "abc123.local");
        // No address is invented for the name: the IP part of address/base
        // stays the all-zero sentinel. (The port is kept; see the next test.)
        CHECK(c.address == TransportAddress::ipv4({0, 0, 0, 0}, 1000));
        CHECK(c.base == c.address);
    }

    // mDNS candidates draft §3.1.2.4: a published candidate carries the
    // real port with the obfuscated name. A parsed one used to drop it (the
    // port stayed 0), so formatting the candidate back lost it.
    TEST_CASE("an unresolved mDNS candidate keeps its port and formats back unchanged") {
        const std::string line = "candidate:1 1 UDP 2130706431 abc123.local 8432 typ host";
        const auto c = parse_candidate_attribute(line, true);
        REQUIRE(c);
        REQUIRE(c.value().mdns_name.has_value());
        CHECK(c.value().address.port == 8432);
        CHECK(c.value().base.port == 8432);
        // No address was invented for the name.
        REQUIRE(std::holds_alternative<Ipv4>(c.value().address.ip));
        CHECK(std::get<Ipv4>(c.value().address.ip) == Ipv4{});
        CHECK(format_candidate_attribute(c.value()) == line);
    }

    TEST_CASE("a non-'.local' FQDN is still rejected even when allow_mdns is set") {
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 example.com 1000 typ host", true);
        CHECK_FALSE(r.has_value());
    }

    // Draft §3.2.1, step 1: a connection-address with more than one "." is
    // not resolved with mDNS but processed as an ordinary candidate. It is
    // then not an IP literal, so it is rejected rather than returned
    // unresolved.
    TEST_CASE("a '.local' name with more than one dot is not taken for an mDNS name") {
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 a.b.local 1000 typ host", true);
        CHECK_FALSE(r.has_value());
        // Also as raddr: there it is a non-literal either way (next test).
        auto r2 = parse_candidate_attribute(
            "candidate:2 1 UDP 1 203.0.113.9 54321 typ srflx raddr a.b.local rport 1000", true);
        CHECK_FALSE(r2.has_value());
    }

    // A related address has no unresolved form: the draft sends the
    // server-reflexive candidate of an obfuscated host candidate with raddr
    // "0.0.0.0"/"::" and rport 9 (§3.1.2.2), never a name. So raddr is
    // parsed as a literal even when allow_mdns is set. A comment on
    // parse_candidate_attribute() used to promise that raddr was accepted
    // unresolved; the code never did that, and this pins which one is right.
    TEST_CASE("an mDNS name in raddr is rejected even when allow_mdns is set") {
        auto r = parse_candidate_attribute(
            "candidate:2 1 UDP 1 203.0.113.9 54321 typ srflx raddr abc123.local rport 1000", true);
        CHECK_FALSE(r.has_value());
    }

    TEST_CASE("an IPv6-shaped host (contains ':') is never treated as an mDNS name") {
        // A malformed IPv6 literal must still fail as IPv6, not be reinterpreted
        // as a non-literal / mDNS host just because allow_mdns is set.
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 2001:zzzz::1 1 typ host", true);
        CHECK_FALSE(r.has_value());
    }

    TEST_CASE("a literal IPv4 address still parses normally when allow_mdns is set") {
        auto r = parse_candidate_attribute("candidate:1 1 UDP 1 192.168.1.5 1000 typ host", true);
        REQUIRE(r);
        CHECK_FALSE(r.value().mdns_name.has_value());
        CHECK(r.value().address == TransportAddress::ipv4({192, 168, 1, 5}, 1000));
    }
}

TEST_SUITE("SDP candidate-attribute formatting (RFC 8839 §5.1)") {
    TEST_CASE("format(parse(x)) round-trips for a host candidate") {
        const std::string original = "candidate:1 1 UDP 2130706431 192.168.1.5 54321 typ host";
        auto parsed = parse_candidate_attribute(original);
        REQUIRE(parsed);
        CHECK(format_candidate_attribute(parsed.value()) == original);
    }

    TEST_CASE("format(parse(x)) round-trips for a srflx candidate with raddr/rport") {
        const std::string original =
            "candidate:2 1 UDP 1694498815 203.0.113.9 54321 typ srflx raddr 192.168.1.5 rport "
            "54321";
        auto parsed = parse_candidate_attribute(original);
        REQUIRE(parsed);
        CHECK(format_candidate_attribute(parsed.value()) == original);
    }

    TEST_CASE("format(parse(x)) round-trips for an IPv6 candidate") {
        const std::string original = "candidate:1 1 UDP 1 2001:db8::1 1 typ host";
        auto parsed = parse_candidate_attribute(original);
        REQUIRE(parsed);
        // Formatting doesn't re-compress "::"; compare via re-parsing instead.
        auto reparsed = parse_candidate_attribute(format_candidate_attribute(parsed.value()));
        REQUIRE(reparsed);
        CHECK(reparsed.value().address == parsed.value().address);
    }

    TEST_CASE("format(parse(x)) round-trips for relay and prflx candidates") {
        const std::string relay = "candidate:3 2 UDP 1 198.51.100.1 3000 typ relay";
        auto parsed_relay = parse_candidate_attribute(relay);
        REQUIRE(parsed_relay);
        CHECK(format_candidate_attribute(parsed_relay.value()) == relay);

        const std::string prflx = "candidate:4 1 UDP 1 198.51.100.2 3001 typ prflx";
        auto parsed_prflx = parse_candidate_attribute(prflx);
        REQUIRE(parsed_prflx);
        CHECK(format_candidate_attribute(parsed_prflx.value()) == prflx);
    }

    TEST_CASE("a candidate with mdns_name set is formatted with the name, not the real address") {
        Candidate c;
        c.type = CandidateType::Host;
        c.address = TransportAddress::ipv4({10, 0, 0, 5}, 5000);
        c.base = c.address;
        c.component = kComponentRtp;
        c.foundation = "1";
        c.priority = 2130706431u;
        c.mdns_name = "abc123.local";

        const std::string out = format_candidate_attribute(c);
        CHECK(out == "candidate:1 1 UDP 2130706431 abc123.local 5000 typ host");

        // format(parse(x, allow_mdns=true)) round-trips the name (not the
        // real address, which the formatter never had in the first place).
        auto reparsed = parse_candidate_attribute(out, /*allow_mdns=*/true);
        REQUIRE(reparsed);
        REQUIRE(reparsed.value().mdns_name.has_value());
        CHECK(*reparsed.value().mdns_name == "abc123.local");
    }
}
