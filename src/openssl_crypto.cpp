#include "byoio/crypto/openssl_crypto.hpp"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <memory>
#include <stdexcept>
#include <vector>

namespace byoio::crypto {
namespace {

// RAII wrappers so a thrown exception (on any failed EVP_* call below) still
// frees the EVP_MAC/EVP_MAC_CTX via stack unwinding, without duplicating
// cleanup calls at every error-check site.
struct EvpMacDeleter {
    void operator()(EVP_MAC* m) const noexcept { EVP_MAC_free(m); }
};
struct EvpMacCtxDeleter {
    void operator()(EVP_MAC_CTX* c) const noexcept { EVP_MAC_CTX_free(c); }
};
using EvpMacPtr = std::unique_ptr<EVP_MAC, EvpMacDeleter>;

// HMAC via the OpenSSL 3.0 EVP_MAC API (non-deprecated). Every EVP_* call
// here can fail (e.g. the requested digest unavailable under a restrictive
// provider/FIPS configuration); silently ignoring that previously produced a
// zero-filled "MAC" instead of a clear failure, which is the wrong failure
// mode for security-sensitive code. Throw instead.
std::vector<unsigned char> hmac_digest(const char* mdname, const unsigned char* key, size_t keylen,
                                       const unsigned char* msg, size_t msglen) {
    // Start from a clean error queue and capture the queued reason on
    // failure: without this, a caught exception leaves stale error strings
    // (e.g. "EVP_MAC_init failed") that pollute the next ERR_* diagnostic on
    // this thread -- which TLS streams share.
    ERR_clear_error();
    // The fetched HMAC method is immutable and provider-scoped: fetch once
    // per process instead of once per MAC call.
    static EvpMacPtr hmac_mac = []() -> EvpMacPtr {
        EvpMacPtr m{EVP_MAC_fetch(nullptr, "HMAC", nullptr)};
        return m;
    }();
    if (!hmac_mac) throw std::runtime_error("OpenSSLCrypto: EVP_MAC_fetch(HMAC) failed");
    OSSL_PARAM params[2];
    params[0] =
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, const_cast<char*>(mdname), 0);
    params[1] = OSSL_PARAM_construct_end();
    std::unique_ptr<EVP_MAC_CTX, EvpMacCtxDeleter> ctx{EVP_MAC_CTX_new(hmac_mac.get())};
    if (!ctx) throw std::runtime_error("OpenSSLCrypto: EVP_MAC_CTX_new failed");
    if (EVP_MAC_init(ctx.get(), key, keylen, params) != 1) {
        throw std::runtime_error("OpenSSLCrypto: EVP_MAC_init failed");
    }
    if (EVP_MAC_update(ctx.get(), msg, msglen) != 1) {
        throw std::runtime_error("OpenSSLCrypto: EVP_MAC_update failed");
    }
    size_t outlen = 0;
    if (EVP_MAC_final(ctx.get(), nullptr, &outlen, 0) != 1) {
        throw std::runtime_error("OpenSSLCrypto: EVP_MAC_final (size query) failed");
    }
    std::vector<unsigned char> out(outlen);
    if (EVP_MAC_final(ctx.get(), out.data(), &outlen, out.size()) != 1) {
        throw std::runtime_error("OpenSSLCrypto: EVP_MAC_final failed");
    }
    out.resize(outlen);
    return out;
}

// Plain hash (SHA-256 / MD5) via the one-shot EVP_Digest helper.
std::vector<unsigned char> plain_digest(const EVP_MD* md, const unsigned char* msg, size_t msglen) {
    ERR_clear_error();
    std::vector<unsigned char> out(static_cast<size_t>(EVP_MD_size(md)));
    unsigned int n = 0;
    if (EVP_Digest(msg, msglen, out.data(), &n, md, nullptr) != 1) {
        throw std::runtime_error("OpenSSLCrypto: EVP_Digest failed");
    }
    out.resize(n);
    return out;
}

}  // namespace

std::array<std::byte, 20> OpenSSLCrypto::hmac_sha1(byoio::core::ByteSpan key,
                                                   byoio::core::ByteSpan msg) const {
    const auto o = hmac_digest("SHA1", byoio::core::as_u8(key.data()), key.size(),
                               byoio::core::as_u8(msg.data()), msg.size());
    std::array<std::byte, 20> r{};
    std::memcpy(r.data(), o.data(), std::min(o.size(), r.size()));
    return r;
}

std::array<std::byte, 32> OpenSSLCrypto::hmac_sha256(byoio::core::ByteSpan key,
                                                     byoio::core::ByteSpan msg) const {
    const auto o = hmac_digest("SHA256", byoio::core::as_u8(key.data()), key.size(),
                               byoio::core::as_u8(msg.data()), msg.size());
    std::array<std::byte, 32> r{};
    std::memcpy(r.data(), o.data(), std::min(o.size(), r.size()));
    return r;
}

std::array<std::byte, 32> OpenSSLCrypto::sha256(byoio::core::ByteSpan msg) const {
    const auto o = plain_digest(EVP_sha256(), byoio::core::as_u8(msg.data()), msg.size());
    std::array<std::byte, 32> r{};
    std::memcpy(r.data(), o.data(), std::min(o.size(), r.size()));
    return r;
}

std::array<std::byte, 16> OpenSSLCrypto::md5(byoio::core::ByteSpan msg) const {
    const auto o = plain_digest(EVP_md5(), byoio::core::as_u8(msg.data()), msg.size());
    std::array<std::byte, 16> r{};
    std::memcpy(r.data(), o.data(), std::min(o.size(), r.size()));
    return r;
}

std::uint32_t OpenSSLCrypto::crc32(byoio::core::ByteSpan msg) const noexcept {
    constexpr auto make_table = []() constexpr {
        std::array<std::uint32_t, 256> t{};
        for (std::uint32_t i = 0; i < 256; ++i) {
            std::uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            }
            t[i] = c;
        }
        return t;
    };
    static constexpr auto kTable = make_table();
    std::uint32_t crc = 0xFFFFFFFFu;
    for (auto b : msg) {
        crc = kTable[(crc ^ static_cast<std::uint32_t>(static_cast<std::uint8_t>(b))) & 0xFFu] ^
              (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
}

void OpenSSLCrypto::random_bytes(byoio::core::MutByteSpan out) const {
    // RAND_bytes is the CSPRNG (a DRBG seeded from the OS). Unlike
    // RAND_priv_bytes it is fine for values that are not long-term secrets;
    // transaction IDs and tiebreakers are sent on the wire anyway. An empty
    // span is a no-op -- RAND_bytes(., 0) returns 1, but not every provider
    // treats it that way and callers rely on the uniform contract.
    if (out.empty()) return;
    // RAND_bytes takes an int. A longer span has to be refused, not narrowed:
    // 4 GiB + 64 KiB used to arrive as 64 KiB, and RAND_bytes filled those and
    // reported success while the rest of `out` went back unwritten.
    if (out.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw std::length_error("OpenSSLCrypto::random_bytes: span longer than INT_MAX bytes");
    }
    // std::byte is guaranteed to have the same size, alignment and
    // representation as unsigned char, so this is the one cast that is
    // always valid.
    auto* dst = reinterpret_cast<unsigned char*>(out.data());
    if (RAND_bytes(dst, static_cast<int>(out.size())) != 1) {
        // Do not scrub: the caller must not use `out` after this throws,
        // and partial bytes from a failed RAND_bytes carry no secret.
        throw std::runtime_error("OpenSSLCrypto: RAND_bytes failed");
    }
}

}  // namespace byoio::crypto
