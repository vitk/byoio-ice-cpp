#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/crypto/crypto_provider.hpp"
#include "byoio/crypto/null_crypto.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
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
