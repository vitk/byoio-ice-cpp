#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <cstdint>
#include <string_view>
#include <vector>

#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/stun/uri.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::stun;

namespace {

StunUri ok(std::string_view s) {
    auto r = parse_stun_uri(s);
    REQUIRE(r);
    return r.value();
}

}  // namespace

TEST_SUITE("StunUri parser") {
    TEST_CASE("stun:host uses the default port 3478") {
        const auto u = ok("stun:example.org");
        CHECK(!u.secure);
        CHECK(u.host == "example.org");
        CHECK(u.port == 3478);
    }

    TEST_CASE("stuns:host uses the default port 5349 and sets secure") {
        const auto u = ok("stuns:example.org");
        CHECK(u.secure);
        CHECK(u.host == "example.org");
        CHECK(u.port == 5349);
    }

    TEST_CASE("stun:host:port overrides the default port") {
        const auto u = ok("stun:example.org:7000");
        CHECK(!u.secure);
        CHECK(u.host == "example.org");
        CHECK(u.port == 7000);
    }

    TEST_CASE("scheme is case-insensitive") {
        const auto u = ok("STUN:Example.ORG:1234");
        CHECK(!u.secure);
        CHECK(u.host == "Example.ORG");
        CHECK(u.port == 1234);
    }

    TEST_CASE("bracketed IPv6 literal host") {
        const auto u = ok("stun:[2001:db8::1]:3478");
        CHECK(!u.secure);
        CHECK(u.host == "2001:db8::1");
        CHECK(u.port == 3478);
    }

    TEST_CASE("bracketed IPv6 literal with default port") {
        const auto u = ok("stuns:[2001:db8::1]");
        CHECK(u.secure);
        CHECK(u.host == "2001:db8::1");
        CHECK(u.port == 5349);
    }

    TEST_CASE("IPv4 literal host") {
        const auto u = ok("stun:192.0.2.1:3478");
        CHECK(u.host == "192.0.2.1");
        CHECK(u.port == 3478);
    }

    TEST_CASE("port 0 is accepted") {
        const auto u = ok("stun:example.org:0");
        CHECK(u.port == 0);
    }

    TEST_CASE("rejects an unknown scheme") {
        auto r = parse_stun_uri("http://example.org");
        CHECK(!r);
    }

    TEST_CASE("rejects an empty host") {
        auto r = parse_stun_uri("stun:");
        CHECK(!r);
    }

    TEST_CASE("rejects a non-numeric port") {
        auto r = parse_stun_uri("stun:example.org:abc");
        CHECK(!r);
    }

    TEST_CASE("rejects a port out of range") {
        auto r = parse_stun_uri("stun:example.org:65536");
        CHECK(!r);
    }

    TEST_CASE("a long port is out of range and never a wrapped one") {
        // The range check follows every digit, so the digits never leave 32
        // bits. With the check moved after the loop, 2^32 + 64 would read as
        // port 64 and 2^33 as port 0.
        for (const std::string_view uri :
             {"stun:example.org:4294967360", "stun:example.org:8589934592"}) {
            auto r = parse_stun_uri(uri);
            REQUIRE_FALSE(r);
            CHECK(r.error().message.value_or("") == "URI port out of range");
        }
    }

    TEST_CASE("rejects an empty port after colon") {
        auto r = parse_stun_uri("stun:example.org:");
        CHECK(!r);
    }

    TEST_CASE("rejects trailing garbage after host") {
        auto r = parse_stun_uri("stun:example.org/x");
        CHECK(!r);
    }

    TEST_CASE("rejects an unterminated IPv6 literal") {
        auto r = parse_stun_uri("stun:[2001:db8::1");
        CHECK(!r);
    }

    TEST_CASE("rejects an empty host before a colon") {
        auto r = parse_stun_uri("stun::");
        CHECK(!r);
    }

    TEST_CASE("rejects an empty host before a slash") {
        auto r = parse_stun_uri("stun:/path");
        CHECK(!r);
    }
}

// ---- StunDiscovery sans-IO machine ----

TEST_SUITE("StunDiscovery sans-IO") {
    // A fake adapter-side resolver: returns a canned address list.
    struct FakeDnsResolver {
        std::vector<TransportAddress> canned;
        result<std::vector<TransportAddress>, Error> resolve(const StunUri&) const {
            if (canned.empty()) {
                return Error{ErrorCategory::Invalid, 0, "no such host"};
            }
            return canned;
        }
    };
    static_assert(DnsResolver<FakeDnsResolver>);

    TEST_CASE("Start emits a ResolveRequest; result yields Discovered") {
        StunDiscovery d;
        const StunUri uri{false, "example.org", 3478};
        (void)d.handle_write({StunDiscoveryCmd::Kind::Start, uri});

        // The adapter polls the resolve request.
        const auto req = d.poll_event();
        REQUIRE(req.has_value());
        CHECK(req->uri == uri);

        // No result until the adapter pushes it back.
        CHECK(!d.poll_read().has_value());

        // Adapter resolves and pushes the result.
        const TransportAddress a = TransportAddress::ipv4({192, 0, 2, 1}, 3478);
        (void)d.handle_read({{a}, Error{}});
        CHECK(d.done());

        const auto out = d.poll_read();
        REQUIRE(out.has_value());
        REQUIRE(out->addresses.size() == 1);
        CHECK(out->addresses[0] == a);
        CHECK(out->error.ok());
        // The result is consumed.
        CHECK(!d.poll_read().has_value());
    }

    TEST_CASE("empty resolution carries the error") {
        StunDiscovery d;
        (void)d.handle_write({StunDiscoveryCmd::Kind::Start, StunUri{false, "nope.example", 3478}});
        (void)d.poll_event();
        (void)d.handle_read({{}, Error{ErrorCategory::Invalid, 0, "no such host"}});
        const auto out = d.poll_read();
        REQUIRE(out.has_value());
        CHECK(out->addresses.empty());
        CHECK(!out->error.ok());
    }

    TEST_CASE("Start while not idle is rejected") {
        StunDiscovery d;
        (void)d.handle_write({StunDiscoveryCmd::Kind::Start, StunUri{false, "a", 1}});
        auto r = d.handle_write({StunDiscoveryCmd::Kind::Start, StunUri{false, "b", 2}});
        CHECK(!r);
    }

    TEST_CASE("Cancel returns to idle and a fresh Start works") {
        StunDiscovery d;
        (void)d.handle_write({StunDiscoveryCmd::Kind::Start, StunUri{false, "a", 1}});
        (void)d.handle_write({StunDiscoveryCmd::Kind::Cancel, {}});
        auto r = d.handle_write({StunDiscoveryCmd::Kind::Start, StunUri{false, "b", 2}});
        CHECK(r);
        const auto req = d.poll_event();
        REQUIRE(req.has_value());
        CHECK(req->uri.host == "b");
    }

    // Regression: request_emitted_ used to stay true after Cancel once the
    // adapter had polled the first ResolveRequest, so a fresh Start never
    // re-emitted it and discovery hung forever.
    TEST_CASE("Cancel after the request was polled still allows a fresh Start") {
        StunDiscovery d;
        (void)d.handle_write({StunDiscoveryCmd::Kind::Start, StunUri{false, "a", 1}});
        REQUIRE(d.poll_event().has_value());  // adapter consumed the request
        (void)d.handle_write({StunDiscoveryCmd::Kind::Cancel, {}});
        auto r = d.handle_write({StunDiscoveryCmd::Kind::Start, StunUri{false, "b", 2}});
        CHECK(r);
        const auto req = d.poll_event();
        REQUIRE(req.has_value());
        CHECK(req->uri.host == "b");
        CHECK(!d.poll_event().has_value());
    }

    TEST_CASE("ResolveRequest is emitted exactly once") {
        StunDiscovery d;
        (void)d.handle_write({StunDiscoveryCmd::Kind::Start, StunUri{true, "s", 5349}});
        REQUIRE(d.poll_event().has_value());
        CHECK(!d.poll_event().has_value());
        CHECK(!d.poll_event().has_value());
    }

    TEST_CASE("handle_read before Start is ignored") {
        StunDiscovery d;
        (void)d.handle_read({{TransportAddress::ipv4({1, 2, 3, 4}, 5)}, Error{}});
        CHECK(!d.poll_read().has_value());
        CHECK(!d.done());
    }

    TEST_CASE("no-op Protocol methods are safe and return nullopt") {
        StunDiscovery d;
        (void)d.handle_write({StunDiscoveryCmd::Kind::Start, StunUri{false, "h", 3478}});
        (void)d.poll_event();
        // handle_event / handle_timeout are no-ops.
        CHECK(d.handle_event({}).has_value());
        CHECK(d.handle_timeout(TimePoint{}).has_value());
        // poll_write / poll_timeout always yield nullopt.
        CHECK(!d.poll_write().has_value());
        CHECK(!d.poll_timeout().has_value());
        // close() resets to idle.
        CHECK(d.close().has_value());
        CHECK(!d.done());
        CHECK(!d.poll_read().has_value());
    }
}
