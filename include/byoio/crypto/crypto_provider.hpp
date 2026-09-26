// byoio::crypto — CryptoProvider concept.
//
// STUN/TURN cryptography is protocol-mandated (not optional): long-term auth
// uses MD5 of ha1, MESSAGE-INTEGRITY uses HMAC-SHA1, MESSAGE-INTEGRITY-SHA256
// uses HMAC-SHA256, FINGERPRINT uses CRC-32.  The core depends only on this
// concept, never on a concrete backend, so tests inject NullCrypto and
// production injects OpenSSLCrypto.
#pragma once

#include <array>
#include <concepts>
#include <cstdint>

#include "byoio/core/bytes.hpp"

namespace byoio::crypto {

template <class C>
concept CryptoProvider = requires(C& c, byoio::core::ByteSpan key, byoio::core::ByteSpan msg) {
    { c.hmac_sha1(key, msg) } -> std::same_as<std::array<std::byte, 20>>;
    { c.hmac_sha256(key, msg) } -> std::same_as<std::array<std::byte, 32>>;
    { c.sha256(msg) } -> std::same_as<std::array<std::byte, 32>>;
    { c.md5(msg) } -> std::same_as<std::array<std::byte, 16>>;
    { c.crc32(msg) } -> std::same_as<std::uint32_t>;
};

}  // namespace byoio::crypto
