#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <random>
#include <set>
#include <string>

#include "byoio/crypto/null_crypto.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/mdns.hpp"
#include "doctest.h"

using namespace byoio::ice;

TEST_SUITE("mDNS name generation (mDNS candidates draft §3.1.1)") {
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

    // The former no-argument overload (std::mt19937_64 seeded from
    // std::random_device) was REMOVED: a Twister's state is recoverable from
    // its output, so observed names predicted later ones. The replacement
    // draws from the CryptoProvider.
    TEST_CASE("the CryptoProvider overload produces a well-formed name") {
        byoio::crypto::OpenSSLCrypto crypto;
        auto name = generate_mdns_name(crypto);
        CHECK(name.size() == 32 + 6);
        CHECK(name.substr(32) == ".local");
        for (char c : name.substr(0, 32)) {
            CHECK(((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')));
        }
    }

    TEST_CASE("the CryptoProvider overload does not repeat names") {
        // 128 CSPRNG bits: a collision in 64 draws would indicate a broken
        // randomness source, not bad luck.
        byoio::crypto::OpenSSLCrypto crypto;
        std::set<std::string> seen;
        for (int i = 0; i < 64; ++i) seen.insert(generate_mdns_name(crypto));
        CHECK(seen.size() == 64);
    }

    TEST_CASE("a deterministic provider yields distinct, well-formed names") {
        // NullCrypto draws from a counter SHARED across all instances (two
        // independently created machines must still get distinct ids), so
        // "two instances agree" is NOT a property it has -- an earlier draft
        // of this test asserted that and failed. What it does guarantee is
        // a strictly advancing sequence: never a repeat, always well-formed.
        byoio::crypto::NullCrypto a, b;
        const auto x = generate_mdns_name(a);
        const auto y = generate_mdns_name(b);
        CHECK(x != y);
        CHECK(x.size() == 32 + 6);
        CHECK(x.substr(32) == ".local");
        for (char c : x.substr(0, 32)) {
            CHECK(((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')));
        }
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
