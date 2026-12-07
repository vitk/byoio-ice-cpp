#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <algorithm>
#include <cstddef>
#include <random>
#include <set>
#include <string>

#include "byoio/crypto/null_crypto.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/mdns.hpp"
#include "doctest.h"

using namespace byoio::ice;

// ---- The shape the mDNS candidates draft requires
// (draft-ietf-mmusic-mdns-ice-candidates-03, §3.1.1 step 3) ----
//
// "The unique name MUST consist of a version 4 UUID as defined in
// [RFC4122], followed by '.local'." A version 4 UUID is 8-4-4-4-12 lowercase
// hex digits with the version in the high nibble of the third group and the
// variant in the first digit of the fourth. Names used to be 32 hex digits
// with no hyphens: not a UUID, so not what a browser generates or expects.
namespace {

bool is_lower_hex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

// "<version 4 UUID>.local"
bool is_uuid_v4_local(const std::string& name) {
    if (name.size() != 36 + 6 || name.substr(36) != ".local") return false;
    static constexpr std::size_t kGroups[] = {8, 4, 4, 4, 12};
    std::size_t at = 0;
    for (std::size_t g = 0; g < 5; ++g) {
        for (std::size_t i = 0; i < kGroups[g]; ++i, ++at) {
            if (!is_lower_hex(name[at])) return false;
        }
        if (g < 4) {
            if (name[at] != '-') return false;
            ++at;
        }
    }
    const char variant = name[19];
    return name[14] == '4' &&
           (variant == '8' || variant == '9' || variant == 'a' || variant == 'b');
}
}  // namespace

TEST_SUITE("mDNS name generation (mDNS candidates draft §3.1.1)") {
    TEST_CASE("generated names end in '.local' and are a version 4 UUID") {
        std::mt19937_64 rng{42};
        auto name = generate_mdns_name(rng);
        CHECK(is_uuid_v4_local(name));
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
        CHECK(is_uuid_v4_local(name));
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
        CHECK(is_uuid_v4_local(x));
        CHECK(is_uuid_v4_local(y));
    }
}

TEST_SUITE("mDNS name shape (mDNS candidates draft §3.1.1 step 3)") {
    TEST_CASE("names from the CryptoProvider overload are a version 4 UUID and '.local'") {
        byoio::crypto::OpenSSLCrypto crypto;
        for (int i = 0; i < 32; ++i) {
            const auto name = generate_mdns_name(crypto);
            INFO(name);
            CHECK(is_uuid_v4_local(name));
        }
    }

    TEST_CASE("names from the RNG overload are a version 4 UUID and '.local'") {
        std::mt19937_64 rng{42};
        for (int i = 0; i < 32; ++i) {
            const auto name = generate_mdns_name(rng);
            INFO(name);
            CHECK(is_uuid_v4_local(name));
        }
    }

    TEST_CASE("the version and variant are set whatever the random bytes are") {
        // Providers whose bytes have the version and variant bits clear, or
        // all set: the name must still say version 4 and variant 10. These
        // two values also tell octet 7 (random) from octet 8 (variant) apart:
        // a first implementation put the variant on octet 7 and got
        // "...-4080-0000-..." here.
        struct AllZerosCrypto : byoio::crypto::NullCrypto {
            void random_bytes(byoio::core::MutByteSpan out) const {
                std::fill(out.begin(), out.end(), std::byte{0x00});
            }
        };
        const auto name = generate_mdns_name(AllZerosCrypto{});
        CHECK(name == "00000000-0000-4000-8000-000000000000.local");
        struct AllOnesCrypto : byoio::crypto::NullCrypto {
            void random_bytes(byoio::core::MutByteSpan out) const {
                std::fill(out.begin(), out.end(), std::byte{0xFF});
            }
        };
        CHECK(generate_mdns_name(AllOnesCrypto{}) == "ffffffff-ffff-4fff-bfff-ffffffffffff.local");
    }
}

TEST_SUITE("has_mdns_suffix") {
    TEST_CASE("matches a case-insensitive '.local' suffix") {
        CHECK(has_mdns_suffix("abc123.local"));
        CHECK(has_mdns_suffix("abc123.LOCAL"));
        CHECK(has_mdns_suffix("abc123.LoCaL"));
    }

    // Draft §3.2.1, step 1: a connection-address that "contains more than
    // one '.'" is not resolved with mDNS but processed as an ordinary
    // candidate (so, here, rejected: it is not an IP literal). Such a name
    // was taken for an mDNS one.
    TEST_CASE("a name with more than one dot is not an mDNS candidate name") {
        CHECK_FALSE(has_mdns_suffix("a.b.local"));
        CHECK_FALSE(has_mdns_suffix("printer.example.local"));
        CHECK(has_mdns_suffix("uuid.local"));  // one dot: still an mDNS name
    }

    TEST_CASE("rejects non-'.local' hosts, bare '.local', and empty strings") {
        CHECK_FALSE(has_mdns_suffix("example.com"));
        CHECK_FALSE(has_mdns_suffix(".local"));  // no name before the suffix
        CHECK_FALSE(has_mdns_suffix(""));
        CHECK_FALSE(has_mdns_suffix("192.168.1.5"));
        CHECK_FALSE(has_mdns_suffix("notlocal"));
    }
}
