#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <random>
#include <string>

#include "byoio/ice/mdns.hpp"
#include "doctest.h"

using namespace byoio::ice;

TEST_SUITE("mDNS name generation (RFC 8828 §3.1)") {
    TEST_CASE("generated names end in '.local' and are 32 hex chars + suffix") {
        std::mt19937_64 rng{42};
        auto name = generate_mdns_name(rng);
        REQUIRE(name.size() == 32 + 6);  // 32 hex chars + ".local"
        CHECK(name.substr(32) == ".local");
        for (char c : name.substr(0, 32)) {
            CHECK(((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')));
        }
    }

    TEST_CASE("a seeded RNG is deterministic; two different seeds differ") {
        std::mt19937_64 rng1{1};
        std::mt19937_64 rng2{1};
        CHECK(generate_mdns_name(rng1) == generate_mdns_name(rng2));

        std::mt19937_64 rng3{2};
        CHECK(generate_mdns_name(rng1) != generate_mdns_name(rng3));
    }

    TEST_CASE("consecutive names from the same RNG stream do not collide") {
        std::mt19937_64 rng{7};
        auto a = generate_mdns_name(rng);
        auto b = generate_mdns_name(rng);
        CHECK(a != b);
    }

    TEST_CASE("the no-argument overload also produces a well-formed name") {
        auto name = generate_mdns_name();
        CHECK(name.size() == 32 + 6);
        CHECK(name.substr(32) == ".local");
    }
}

TEST_SUITE("has_mdns_suffix") {
    TEST_CASE("matches a case-insensitive '.local' suffix") {
        CHECK(has_mdns_suffix("abc123.local"));
        CHECK(has_mdns_suffix("abc123.LOCAL"));
        CHECK(has_mdns_suffix("abc123.LoCaL"));
    }

    TEST_CASE("rejects non-'.local' hosts, bare '.local', and empty strings") {
        CHECK_FALSE(has_mdns_suffix("example.com"));
        CHECK_FALSE(has_mdns_suffix(".local"));  // no name before the suffix
        CHECK_FALSE(has_mdns_suffix(""));
        CHECK_FALSE(has_mdns_suffix("192.168.1.5"));
        CHECK_FALSE(has_mdns_suffix("notlocal"));
    }
}
