#include "byoio/crypto/openssl_crypto.hpp"

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

namespace byoio::crypto {
namespace {

// HMAC via the OpenSSL 3.0 EVP_MAC API (non-deprecated).
std::vector<unsigned char> hmac_digest(const char* mdname, const unsigned char* key, size_t keylen,
                                       const unsigned char* msg, size_t msglen) {
    EVP_MAC* mac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
    OSSL_PARAM params[2];
    params[0] =
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, const_cast<char*>(mdname), 0);
    params[1] = OSSL_PARAM_construct_end();
    EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_init(ctx, key, keylen, params);
    EVP_MAC_update(ctx, msg, msglen);
    size_t outlen = 0;
    EVP_MAC_final(ctx, nullptr, &outlen, 0);
    std::vector<unsigned char> out(outlen);
    EVP_MAC_final(ctx, out.data(), &outlen, out.size());
    out.resize(outlen);
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return out;
}

// Plain hash (SHA-256 / MD5) via the one-shot EVP_Digest helper.
std::vector<unsigned char> plain_digest(const EVP_MD* md, const unsigned char* msg, size_t msglen) {
    std::vector<unsigned char> out(static_cast<size_t>(EVP_MD_size(md)));
    unsigned int n = 0;
    EVP_Digest(msg, msglen, out.data(), &n, md, nullptr);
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

}  // namespace byoio::crypto
