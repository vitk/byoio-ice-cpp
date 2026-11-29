// byoio::crypto — OpenSSLCrypto: default CryptoProvider backend.
//
// HMAC (SHA1/SHA256) via the OpenSSL 3.0 EVP_MAC API; SHA-256 and MD5 via
// EVP_Digest one-shot; random_bytes via RAND_bytes (the OS CSPRNG); CRC-32
// implemented in-house (poly 0xEDB88320) because libcrypto does not expose a
// simple CRC-32.  SHA-1 and MD5 are required by the STUN/TURN specs even
// though they are deprecated elsewhere.
#pragma once

#include <array>
#include <cstdint>

#include "byoio/core/bytes.hpp"
#include "byoio/crypto/crypto_provider.hpp"

namespace byoio::crypto {

class OpenSSLCrypto {
public:
    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan key, byoio::core::ByteSpan msg) const;
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan key,
                                          byoio::core::ByteSpan msg) const;
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan msg) const;
    std::array<std::byte, 16> md5(byoio::core::ByteSpan msg) const;
    std::uint32_t crc32(byoio::core::ByteSpan msg) const noexcept;
    // Cryptographically secure random bytes (RAND_bytes). Throws
    // std::runtime_error if the DRBG cannot be seeded or fails; never
    // returns a partially filled buffer.
    void random_bytes(byoio::core::MutByteSpan out) const;
};

static_assert(CryptoProvider<OpenSSLCrypto>);

}  // namespace byoio::crypto
