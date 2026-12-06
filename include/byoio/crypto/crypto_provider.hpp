// byoio::crypto — CryptoProvider concept.
//
// STUN/TURN cryptography is protocol-mandated (not optional): long-term auth
// uses MD5 of ha1, MESSAGE-INTEGRITY uses HMAC-SHA1, MESSAGE-INTEGRITY-SHA256
// uses HMAC-SHA256, FINGERPRINT uses CRC-32, and every security-relevant
// random value comes from random_bytes.  The core depends only on this
// concept, never on a concrete backend, so tests inject NullCrypto and
// production injects OpenSSLCrypto.
#pragma once

#include <array>
#include <concepts>
#include <cstdint>

#include "byoio/core/bytes.hpp"

namespace byoio::crypto {

// `random_bytes` is the randomness source for every security-relevant value
// the protocol layers draw: STUN/TURN transaction IDs, ICE tiebreakers, mDNS
// obfuscation names and server nonce secrets. RFC 8445 §16.1 says only that a
// tiebreaker "contains a random number"; a peer that could predict it could
// force the role (§7.3.1.1). It MUST fill every byte of `out`.
//
// Failure contract: a provider that cannot obtain secure randomness THROWS
// (std::runtime_error, like the hashing methods). It must never return with
// `out` partly or wholly unfilled, and never fall back to a weaker source:
// a predictable transaction ID or tiebreaker is a protocol-level weakness
// (response spoofing, forcing the ICE role), so failing loudly is the only
// safe outcome. The method is `const` so it can be called from `const`
// members (nonce issuance) and from a constructor body.
// The throw is for the application to see: no function on a path that draws
// from here, directly or through a call, is `noexcept`. One was, and a
// provider failing on the TURN server's relay path ended the process.
// `const C& c`: a provider must be callable through a const reference.
// Every method is logically a pure computation, so requiring them to be
// const lets every protocol function take the provider by `const CP&`. The
// concept previously spelled `C& c`, which also accepted providers whose
// methods were non-const -- and then had to pass the provider by non-const
// reference everywhere (ServerNonces still did), while half the library was
// already `const CP&` and simply failed to compile for such a provider. A
// provider with non-const methods is now rejected at the static_assert
// instead of deep inside whichever machine first needs const.
template <class C>
concept CryptoProvider = requires(const C& c, byoio::core::ByteSpan key, byoio::core::ByteSpan msg,
                                  byoio::core::MutByteSpan out) {
    { c.hmac_sha1(key, msg) } -> std::same_as<std::array<std::byte, 20>>;
    { c.hmac_sha256(key, msg) } -> std::same_as<std::array<std::byte, 32>>;
    { c.sha256(msg) } -> std::same_as<std::array<std::byte, 32>>;
    { c.md5(msg) } -> std::same_as<std::array<std::byte, 16>>;
    { c.crc32(msg) } -> std::same_as<std::uint32_t>;
    { c.random_bytes(out) } -> std::same_as<void>;
};

}  // namespace byoio::crypto
