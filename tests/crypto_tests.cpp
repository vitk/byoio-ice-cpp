#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <algorithm>
#include <array>
#include <chrono>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/crypto/crypto_provider.hpp"
#include "byoio/crypto/null_crypto.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/check.hpp"
#include "byoio/ice/mdns.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/nonce.hpp"
#include "byoio/stun/txn_id.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::crypto;

namespace {
int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}
std::vector<std::byte> from_hex(const std::string& h) {
    std::vector<std::byte> out;
    out.reserve(h.size() / 2);
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
        out.push_back(std::byte{static_cast<std::uint8_t>((hexval(h[i]) << 4) | hexval(h[i + 1]))});
    }
    return out;
}
std::string to_hex(const std::byte* p, std::size_t n) {
    static const char* kDigits = "0123456789abcdef";
    std::string s;
    s.resize(n * 2);
    const auto* u = as_u8(p);
    for (std::size_t i = 0; i < n; ++i) {
        s[2 * i] = kDigits[u[i] >> 4];
        s[2 * i + 1] = kDigits[u[i] & 0x0F];
    }
    return s;
}
template <std::size_t N>
std::string to_hex(const std::array<std::byte, N>& a) {
    return to_hex(a.data(), N);
}
}  // namespace

// A span longer than an int can say, as address space rather than memory: the
// range is reserved up front and only its first page is ever committed, so a
// 4 GiB span costs one page. Test-only; the library has no platform includes.
// The system header is included here, after the library and doctest headers,
// because the Windows SDK defines macros (ERROR, DELETE, ...) that nothing
// else in this file should see.
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <sys/mman.h>
#endif

namespace {

class HugeRange {
public:
    explicit HugeRange(std::size_t size) : size_(size) {
#if defined(_WIN32)
        base_ = static_cast<std::byte*>(VirtualAlloc(nullptr, size, MEM_RESERVE, PAGE_READWRITE));
        if (base_ && !VirtualAlloc(base_, kPage, MEM_COMMIT, PAGE_READWRITE)) {
            VirtualFree(base_, 0, MEM_RELEASE);
            base_ = nullptr;
        }
#else
        void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        base_ = p == MAP_FAILED ? nullptr : static_cast<std::byte*>(p);
#endif
    }
    ~HugeRange() {
        if (!base_) return;
#if defined(_WIN32)
        VirtualFree(base_, 0, MEM_RELEASE);
#else
        munmap(base_, size_);
#endif
    }
    HugeRange(const HugeRange&) = delete;
    HugeRange& operator=(const HugeRange&) = delete;
    bool ok() const { return base_ != nullptr; }
    byoio::core::MutByteSpan first_page() const { return {base_, kPage}; }
    byoio::core::MutByteSpan whole() const { return {base_, size_}; }

private:
    static constexpr std::size_t kPage = 4096;
    std::size_t size_;
    std::byte* base_ = nullptr;
};
}  // namespace

// ---- The CryptoProvider concept is const-correct (option A).  These are
// compile-time checks on purpose: a concept that loosens back to `C&` would
// not fail any runtime test, it would just quietly start accepting providers
// that mutate -- and then break deep inside whichever machine needs const.
namespace {
struct ConstProvider {
    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan, byoio::core::ByteSpan) const {
        return {};
    }
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan, byoio::core::ByteSpan) const {
        return {};
    }
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan) const { return {}; }
    std::array<std::byte, 16> md5(byoio::core::ByteSpan) const { return {}; }
    std::uint32_t crc32(byoio::core::ByteSpan) const noexcept { return 0; }
    void random_bytes(byoio::core::MutByteSpan out) const {
        std::fill(out.begin(), out.end(), std::byte{1});
    }
};
// Same shape, every method NON-const: must NOT be a CryptoProvider.
struct MutatingProvider {
    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan, byoio::core::ByteSpan) { return {}; }
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan, byoio::core::ByteSpan) {
        return {};
    }
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan) { return {}; }
    std::array<std::byte, 16> md5(byoio::core::ByteSpan) { return {}; }
    std::uint32_t crc32(byoio::core::ByteSpan) noexcept { return 0; }
    void random_bytes(byoio::core::MutByteSpan out) {
        for (auto& b : out) b = std::byte{2};
    }
};

static_assert(byoio::crypto::CryptoProvider<ConstProvider>);
static_assert(byoio::crypto::CryptoProvider<byoio::crypto::OpenSSLCrypto>);
static_assert(byoio::crypto::CryptoProvider<byoio::crypto::NullCrypto>);
static_assert(!byoio::crypto::CryptoProvider<MutatingProvider>,
              "a provider with non-const methods must be rejected");

// A const provider must be usable with every machine that takes one.
static_assert(requires(const ConstProvider& c) {
    byoio::stun::random_txn_id(c);
    byoio::ice::generate_mdns_name(c);
    { byoio::stun::ServerNonces<ConstProvider>{c} };
    {
        std::declval<const byoio::stun::ServerNonces<ConstProvider>&>().issue(
            std::declval<byoio::core::TransportAddress&>(), std::declval<byoio::stun::TimePoint&>(),
            c)
    } -> std::same_as<std::string>;
});
}  // namespace

TEST_SUITE("crypto concept") {
    TEST_CASE("CryptoProvider concept holds") {
        static_assert(CryptoProvider<NullCrypto>);
        static_assert(CryptoProvider<OpenSSLCrypto>);
    }
}

TEST_SUITE("NullCrypto") {
    TEST_CASE("deterministic zeros") {
        NullCrypto c;
        CHECK(c.hmac_sha1({}, {}).size() == 20);
        CHECK(c.hmac_sha256({}, {}).size() == 32);
        CHECK(c.sha256({}).size() == 32);
        CHECK(c.md5({}).size() == 16);
        CHECK(c.crc32({}) == 0);
        std::vector<std::byte> key(4, std::byte{1});
        CHECK(to_hex(c.hmac_sha256(to_span(key), {})) == std::string(64, '0'));
    }
    TEST_CASE("NullCrypto::random_bytes is safe to call from many threads") {
        // The library documents that machines may run on separate threads
        // (IceAgent: "agents on two threads no longer share one mutable
        // static"), so the shared id counter must not race. A plain
        // ++counter was measured losing most increments -- 8 threads x
        // 20000 draws gave only ~48000 DISTINCT ids.
        //
        // Two layers enforce this, and both are checked in CI:
        //  - this test asserts the observable consequence (uniqueness), and
        //    runs in EVERY configuration: on a non-atomic counter it fails
        //    8 of 8 runs without any sanitizer (lost updates are real
        //    duplicates);
        //  - the "thread sanitizer" CI job builds the suite with
        //    ThreadSanitizer, which additionally reports the data race
        //    itself at the exact line.
        constexpr int kThreads = 8, kIters = 4000;
        byoio::crypto::NullCrypto c;
        std::vector<std::vector<std::uint64_t>> seen(kThreads);
        std::vector<std::thread> threads;
        threads.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            threads.emplace_back([&, t] {
                seen[t].reserve(kIters);
                for (int i = 0; i < kIters; ++i) {
                    std::array<std::byte, 8> b{};
                    c.random_bytes(b);
                    std::uint64_t v = 0;
                    for (int k = 7; k >= 0; --k) {
                        v = (v << 8) | std::to_integer<std::uint8_t>(b[k]);
                    }
                    seen[t].push_back(v);
                }
            });
        }
        for (auto& th : threads) th.join();
        std::set<std::uint64_t> uniq;
        std::size_t total = 0;
        for (const auto& v : seen) {
            total += v.size();
            for (auto x : v) uniq.insert(x);
        }
        CHECK(total == std::size_t{kThreads} * kIters);
        CHECK(uniq.size() == total);  // every draw distinct: no lost updates
    }
}

TEST_SUITE("OpenSSLCrypto vectors") {
    TEST_CASE("HMAC-SHA1 RFC 2202 case 1") {
        OpenSSLCrypto c;
        std::vector<std::byte> key(20, std::byte{0x0b});
        auto msg = from_hex("4869205468657265");  // "Hi There"
        CHECK(to_hex(c.hmac_sha1(to_span(key), to_span(msg))) ==
              "b617318655057264e28bc0b6fb378c8ef146be00");
    }
    TEST_CASE("HMAC-SHA256 RFC 4231 case 1") {
        OpenSSLCrypto c;
        std::vector<std::byte> key(20, std::byte{0x0b});
        auto msg = from_hex("4869205468657265");
        CHECK(to_hex(c.hmac_sha256(to_span(key), to_span(msg))) ==
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    }
    TEST_CASE("SHA256(abc)") {
        OpenSSLCrypto c;
        auto msg = from_hex("616263");
        CHECK(to_hex(c.sha256(to_span(msg))) ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
    TEST_CASE("MD5(abc)") {
        OpenSSLCrypto c;
        auto msg = from_hex("616263");
        CHECK(to_hex(c.md5(to_span(msg))) == "900150983cd24fb0d6963f7d28e17f72");
    }
    TEST_CASE("CRC32(123456789) == 0xCBF43926") {
        OpenSSLCrypto c;
        auto msg = from_hex("313233343536373839");
        CHECK(c.crc32(to_span(msg)) == 0xCBF43926u);
    }
}

// ---- random_bytes (added for P1-2: every security-relevant random value is
// drawn through the provider) ------------------------------------------------
TEST_SUITE("random_bytes") {
    TEST_CASE("OpenSSLCrypto fills every byte and does not repeat") {
        OpenSSLCrypto c;
        std::array<std::byte, 32> a{}, b{};
        c.random_bytes(a);
        c.random_bytes(b);
        CHECK(a != b);
        // All-zero output would mean the CSPRNG silently failed: with 32
        // random bytes the chance of that is 2^-256.
        bool any = false;
        for (auto x : a) any |= std::to_integer<std::uint8_t>(x) != 0;
        CHECK(any);
        // Uniformity smoke test, not a statistical proof: across 4096 bytes
        // each of the 8 bit positions should be set roughly half the time.
        std::array<int, 8> ones{};
        constexpr int kRuns = 512;
        for (int i = 0; i < kRuns; ++i) {
            c.random_bytes(a);
            for (auto x : a) {
                const auto v = std::to_integer<std::uint8_t>(x);
                for (int bit = 0; bit < 8; ++bit) ones[bit] += (v >> bit) & 1;
            }
        }
        for (int bit = 0; bit < 8; ++bit) {
            // 16384 draws per bit; mean 8192, sd ~64. 5 sd = 320.
            CHECK(ones[bit] > 8192 - 320);
            CHECK(ones[bit] < 8192 + 320);
        }
    }

    TEST_CASE("OpenSSLCrypto::random_bytes on an empty span is a no-op") {
        OpenSSLCrypto c;
        c.random_bytes(byoio::core::MutByteSpan{});  // must not throw or read
    }

    // RAND_bytes takes an int. A longer span used to be narrowed to that int
    // before the call: 4 GiB + 64 KiB arrived as 64 KiB, RAND_bytes filled
    // those and returned success, and the caller got the rest back unwritten
    // from a function whose contract is "fill every byte or throw". The first
    // size is the smallest one past the bound (it used to throw a generic
    // std::runtime_error); the second wraps to a positive int.
    TEST_CASE("OpenSSLCrypto::random_bytes refuses a span longer than INT_MAX") {
        OpenSSLCrypto c;
        const std::size_t past_int_max = std::size_t{std::numeric_limits<int>::max()} + 1;
        for (const std::size_t size : {past_int_max, (std::size_t{1} << 32) + 65536}) {
            HugeRange range(size);
            REQUIRE(range.ok());  // any 64-bit target has this much address space
            std::fill(range.first_page().begin(), range.first_page().end(), std::byte{0xA5});
            CHECK_THROWS_AS(c.random_bytes(range.whole()), std::length_error);
            // Refused before RAND_bytes was called: not even the part that
            // would have fit in an int was written.
            bool untouched = true;
            for (auto b : range.first_page()) untouched &= b == std::byte{0xA5};
            CHECK(untouched);
        }
    }

    TEST_CASE("NullCrypto::random_bytes is a strictly advancing shared counter") {
        // NOT zeros: identical transaction ids collide in the (address, id)
        // keyed caches. The counter is shared across instances so two
        // independently created machines still draw distinct ids.
        NullCrypto a, b;
        std::array<std::byte, 12> x{}, y{}, z{};
        a.random_bytes(x);
        b.random_bytes(y);
        a.random_bytes(z);
        CHECK(x != y);
        CHECK(y != z);
        CHECK(x != z);
        // Little-endian, repeating every 8 bytes: the low byte is the
        // sequence number (mod 256), the next 7 bytes are zero for small
        // values -- unless a previous test consumed ids, so only check the
        // SHAPE, not absolute values.
        auto low_differs =
            std::to_integer<std::uint8_t>(y[0]) != std::to_integer<std::uint8_t>(x[0]);
        CHECK(low_differs);
        // Distinct lengths are fine: the counter repeats every 8 bytes.
        std::array<std::byte, 20> w{};
        a.random_bytes(w);
        bool nonzero = false;
        for (auto v : w) nonzero |= std::to_integer<std::uint8_t>(v) != 0;
        CHECK(nonzero);
    }
}

// A provider that records what it was asked for, to prove the protocol
// layers actually route their randomness through the concept (and never
// through some other source).
namespace {
struct RecordingCrypto {
    mutable int calls = 0;
    mutable std::size_t last_n = 0;
    mutable std::size_t first_n = 0;  // size of the very first request
    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan, byoio::core::ByteSpan) const {
        return {};
    }
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan, byoio::core::ByteSpan) const {
        return {};
    }
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan) const { return {}; }
    std::array<std::byte, 16> md5(byoio::core::ByteSpan) const { return {}; }
    std::uint32_t crc32(byoio::core::ByteSpan) const noexcept { return 0; }
    // Fills with a recognisable pattern so the test can see it was used.
    void random_bytes(byoio::core::MutByteSpan out) const {
        if (calls == 0) first_n = out.size();
        ++calls;
        last_n = out.size();
        for (std::size_t i = 0; i < out.size(); ++i) out[i] = std::byte{0xA5};
    }
};
static_assert(byoio::crypto::CryptoProvider<RecordingCrypto>);
}  // namespace

// Built field-by-field: designated initializers trip -Werror=missing-field-
// initializers, and Candidate has more members than a test wants to name.
namespace {
byoio::ice::Candidate host_cand(byoio::core::TransportAddress a) {
    byoio::ice::Candidate c{};
    c.type = byoio::ice::CandidateType::Host;
    c.address = a;
    c.base = a;
    c.component = 1;
    c.foundation = "1";
    return c;
}
}  // namespace

TEST_SUITE("protocol randomness is routed through the provider") {
    TEST_CASE("random_txn_id draws 12 bytes from the provider") {
        RecordingCrypto c;
        const auto id = byoio::stun::random_txn_id(c);
        CHECK(c.calls == 1);
        CHECK(c.last_n == 12);
        for (auto b : id) CHECK(std::to_integer<std::uint8_t>(b) == 0xA5);
    }

    TEST_CASE("the ICE tiebreaker is the provider's very first draw, 8 bytes") {
        // The constructor seeds an unset tiebreaker before anything else can
        // ask for randomness, so the provider's FIRST request is that draw.
        // (The agent owns its provider, so observe it through the agent.)
        byoio::ice::IceAgentConfig cfg;
        cfg.local = {"u", "p"};
        cfg.remote = {"r", "q"};
        byoio::ice::IceAgent<RecordingCrypto> agent{cfg};
        const auto& rec = agent.crypto();
        REQUIRE(rec.calls >= 1);  // at least the tiebreaker draw
        CHECK(rec.first_n == 8);  // and it was 8 bytes, as §16.1 needs
    }

    TEST_CASE("the seeded tiebreaker lands on the wire in [0, 2^63-1]") {
        // 0xA5 repeated is 0xA5A5A5A5A5A5A5A5; the mask clears the top bit.
        constexpr std::uint64_t kExpected = 0xA5A5A5A5A5A5A5A5ull & 0x7FFF'FFFF'FFFF'FFFFull;
        byoio::ice::IceAgentConfig cfg;
        cfg.local = {"u", "p"};
        cfg.remote = {"r", "q"};
        cfg.role = byoio::ice::IceRole::Controlling;
        byoio::ice::IceAgent<RecordingCrypto> agent{cfg};
        REQUIRE(agent.handle_write(byoio::ice::add_local_candidate(
            host_cand(byoio::core::TransportAddress::ipv4({127, 0, 0, 1}, 1)))));
        REQUIRE(agent.handle_write(byoio::ice::add_remote_candidate(
            host_cand(byoio::core::TransportAddress::ipv4({127, 0, 0, 1}, 2)))));
        REQUIRE(agent.handle_write(byoio::ice::start_ice_checks()));
        REQUIRE(agent.handle_timeout(byoio::ice::IceAgent<RecordingCrypto>::time_type{} +
                                     std::chrono::milliseconds(5)));
        auto out = agent.poll_write();
        REQUIRE(out.has_value());
        auto m = byoio::stun::decode(to_span(out->bytes));
        REQUIRE(m.has_value());
        std::optional<std::uint64_t> seen;
        for (const auto& a : m.value().attrs) {
            if (a.type == byoio::stun::kAttrIceControlling) {
                if (const auto* c = std::get_if<byoio::stun::IceControlling>(&a.value))
                    seen = c->tiebreaker;
            }
        }
        REQUIRE(seen.has_value());
        CHECK(*seen == kExpected);
        CHECK(*seen <= 0x7FFF'FFFF'FFFF'FFFFull);  // IceAgent's own bound, not an RFC one
    }

    TEST_CASE("the server nonce secret is ONE 32-byte draw from the provider") {
        // HMAC-SHA256 key size, drawn directly -- not assembled from 12-byte
        // transaction IDs as an earlier version did. ServerNonces takes a
        // non-const provider today (the concept permits non-const methods).
        RecordingCrypto crypto;
        byoio::stun::ServerNonces<RecordingCrypto> nonces{crypto};
        CHECK(crypto.calls == 1);
        CHECK(crypto.last_n == 32);  // one draw, a full SHA-256 key
    }

    // The 16 provider bytes as a version 4 UUID: octet 6 gets the version
    // (0xA5 -> 0x45). Octet 8 gets the variant, which 0xA5 already carries,
    // so this exact string does not show which octet the variant lands on;
    // tests/ice_mdns_tests.cpp ("...whatever the random bytes are") does.
    TEST_CASE("the mDNS name is the 16 provider bytes as a version 4 UUID") {
        RecordingCrypto c;
        const auto name = byoio::ice::generate_mdns_name(c);
        CHECK(c.calls == 1);
        CHECK(c.last_n == 16);
        CHECK(name == "a5a5a5a5-a5a5-45a5-a5a5-a5a5a5a5a5a5.local");
    }
}
