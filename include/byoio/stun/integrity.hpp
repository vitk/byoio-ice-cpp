// byoio::stun — MESSAGE-INTEGRITY, MESSAGE-INTEGRITY-SHA256, and FINGERPRINT.
//
// These are computed over the (partially) serialized message because their
// values depend on the final length field.  Each helper appends its attribute
// to the buffer, patches the header length field to cover up to (and including)
// the attribute, then computes the hash/CRC over [0, value_offset) and writes
// the result into the value.  RFC 8489 §14.5 has the hash cover the message
// with the length field pointing past the attribute; as that field is 16 bits,
// this library clamps it to 0xFFFF when the body exceeds 65535 bytes.
//
// verify_* recompute and compare against the value present in the buffer.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

#include "byoio/core/bytes.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/ints.hpp"
#include "byoio/core/result.hpp"
#include "byoio/crypto/crypto_provider.hpp"
#include "byoio/stun/attr.hpp"

namespace byoio::stun {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::kMagicCookie;
using byoio::core::kStunHeaderLen;
using byoio::core::result;
using byoio::core::Writer;

// XOR constant applied to the CRC-32 in FINGERPRINT (RFC 8489 §14.7).
inline constexpr std::uint32_t kFingerprintXor = 0x5354554Eu;

// Constant-time equality for fixed-length secrets (MACs, auth tags).
//
// std::equal / operator== on byte sequences short-circuit at the first
// mismatch, so the comparison time reveals the length of the matching
// prefix -- a classic timing oracle on a value the attacker controls the
// guess for. This helper folds the XOR of every byte into one accumulator
// and tests it once, so the data-dependent time is independent of WHERE the
// inputs differ. Both inputs MUST have exactly `n` readable bytes: the
// length is public here (the MAC's fixed size), so only byte values, never
// the length, must stay out of the timing channel.
//
// THIS IS A PROPERTY OF THE OPTIMIZED MACHINE CODE, NOT OF THIS SOURCE. An
// optimizer is free to recognize the fold and re-introduce an early exit,
// which would silently undo the fix; it just as legitimately vectorizes
// the loop (fine: the SIMD version still branches only on the index). No
// behavioral test can tell the two apart -- they are functionally
// identical. tools/check_constant_time.py compiles noinline callers of this
// helper (a run-time length, and the 20- and 32-byte MAC lengths), follows
// it wherever the compiler put it, and runs a taint analysis over the
// disassembly. A branch whose condition derives from the compared bytes is
// a violation -- and so is any call: with libstdc++ 15, std::equal compiles
// to a call to memcmp, which has no compare instruction to look at. The
// gate passes on this source and FAILS on every body in
// tools/mutate_constant_time.py -- verified with clang 18 and 21 and gcc 13
// and 15, at -O0 through -Oz, for baseline x86-64 and the v2, v3 (AVX2) and
// AVX-512 targets. Re-run it when this helper, the compiler or the
// optimization flags change.
//
// If a crypto backend offers a memcmp with an explicit constant-time
// contract (e.g. CRYPTO_memcmp), routing it through the CryptoProvider
// concept would be stronger than this portable fold; it is not done here
// because it would make the concept depend on a backend that not every
// CryptoProvider (NullCrypto) can honor.
[[nodiscard]] inline bool fixed_time_equal(const std::byte* a, const std::byte* b,
                                           std::size_t n) noexcept {
    unsigned difference = 0;
    for (std::size_t i = 0; i < n; ++i) {
        difference |= static_cast<unsigned>(std::to_integer<std::uint8_t>(a[i])) ^
                      static_cast<unsigned>(std::to_integer<std::uint8_t>(b[i]));
    }
    return difference == 0;
}

namespace detail {

// Locate an attribute of `type` in a serialized message; returns the offset of
// the attribute's *value* (just past the 4-byte TLV header).  An error if the
// message is malformed or the attribute is absent.
// Not noexcept: each error it returns owns a message string that can allocate,
// and an allocation failure must escape as std::bad_alloc rather than terminate
// the process (same reasoning as core::Cursor's readers).
inline result<std::size_t, Error> find_attr_value_offset(ByteSpan msg, std::uint16_t type) {
    if (msg.size() < kStunHeaderLen) {
        return Error{ErrorCategory::Buffer, 0, "message too short"};
    }
    const std::uint16_t body_len = byoio::core::load_be16(byoio::core::as_u8(msg.data()) + 2);
    const std::size_t body_end = kStunHeaderLen + body_len;
    if (body_end > msg.size()) {
        return Error{ErrorCategory::Parse, 0, "length exceeds buffer"};
    }
    std::size_t off = kStunHeaderLen;
    while (off + 4 <= body_end) {
        const auto* p = byoio::core::as_u8(msg.data()) + off;
        const std::uint16_t atype = byoio::core::load_be16(p);
        const std::uint16_t alen = byoio::core::load_be16(p + 2);
        const std::size_t padded = (alen + 3u) & ~std::size_t{3u};
        if (off + 4 + padded > body_end) {
            return Error{ErrorCategory::Parse, 0, "attribute overruns body"};
        }
        if (atype == type) {
            return off + 4;
        }
        off += 4 + padded;
    }
    return Error{ErrorCategory::Parse, 0, "attribute not found"};
}

// Write the 16-bit length field in the header (offset 2).
inline void set_length(Bytes& msg, std::uint16_t len) noexcept {
    byoio::core::store_be16(byoio::core::as_u8(msg.data()) + 2, len);
}

}  // namespace detail

// Append MESSAGE-INTEGRITY (HMAC-SHA1, 20 bytes).  `key` is the HMAC key
// (short-term: the password; long-term: ha1).  After this call the message
// length field covers up to and including the integrity attribute.
namespace detail {
// Appending `attr_total` more bytes (TLV header + value, already 4-aligned)
// must keep the 16-bit message length honest: refuse instead of wrapping it
// (the old clamp reported success with a wire length that had wrapped to 0).
inline result<void, Error> check_append_capacity(std::size_t msg_size, std::size_t attr_total) {
    if (msg_size - kStunHeaderLen + attr_total > 0xFFFFu) {
        return Error{ErrorCategory::Buffer, 0, "security attribute would exceed message length"};
    }
    return {};
}
}  // namespace detail

inline result<void, Error> add_message_integrity(Bytes& msg, ByteSpan key,
                                                 const crypto::CryptoProvider auto& crypto) {
    if (msg.size() < kStunHeaderLen) {
        return Error{ErrorCategory::Buffer, 0, "message too short"};
    }
    if (auto cap = detail::check_append_capacity(msg.size(), 24); !cap) return cap.error();
    const std::size_t value_off = msg.size() + 4;  // after we append the TLV header
    // Append TLV header (length patched after) + 20 zero bytes.
    Writer w{std::move(msg)};
    w.write_be16(kAttrMessageIntegrity);
    w.write_be16(20);
    w.write_zeros(20);
    msg = std::move(w).buffer();
    // Patch header length to cover up to end of this attribute, clamped to 0xFFFF.
    const std::uint32_t covered = static_cast<std::uint32_t>(value_off + 20 - kStunHeaderLen);
    const std::uint16_t len_field =
        covered > 0xFFFFu ? 0xFFFFu : static_cast<std::uint16_t>(covered);
    detail::set_length(msg, len_field);
    // HMAC-SHA1 over [0, attr_start) = [0, value_off - 4): the MESSAGE-INTEGRITY
    // attribute's own TLV header is not part of the hashed contents (RFC 8489 §14.5).
    const auto mac = crypto.hmac_sha1(key, ByteSpan{msg.data(), value_off - 4});
    std::copy(mac.begin(), mac.end(), msg.begin() + value_off);
    // Set final length to the real covered value (may be > 0xFFFF; stored truncated).
    detail::set_length(msg, static_cast<std::uint16_t>(covered));
    return {};
}

// Append MESSAGE-INTEGRITY-SHA256 (HMAC-SHA256, default 32 bytes).  digest_len
// must be 16..32 and a multiple of 4 (RFC 8489 §14.6).
inline result<void, Error> add_message_integrity_sha256(Bytes& msg, ByteSpan key,
                                                        const crypto::CryptoProvider auto& crypto,
                                                        std::size_t digest_len = 32) {
    // RFC 8489 §14.6: "at most 32 bytes, but it MUST be at least 16 bytes and
    // MUST be a multiple of 4 bytes" (full 32 unless a STUN usage explicitly
    // allows truncation).
    if (digest_len < 16 || digest_len > 32 || digest_len % 4 != 0) {
        return Error{ErrorCategory::Invalid, 0, "digest length out of range"};
    }
    if (msg.size() < kStunHeaderLen) {
        return Error{ErrorCategory::Buffer, 0, "message too short"};
    }
    if (auto cap = detail::check_append_capacity(msg.size(), 4 + digest_len); !cap) {
        return cap.error();
    }
    const std::size_t value_off = msg.size() + 4;
    Writer w{std::move(msg)};
    w.write_be16(kAttrMessageIntegritySha256);
    w.write_be16(static_cast<std::uint16_t>(digest_len));
    w.write_zeros(digest_len);
    msg = std::move(w).buffer();
    const std::uint32_t covered =
        static_cast<std::uint32_t>(value_off + digest_len - kStunHeaderLen);
    const std::uint16_t len_field =
        covered > 0xFFFFu ? 0xFFFFu : static_cast<std::uint16_t>(covered);
    detail::set_length(msg, len_field);
    const auto mac = crypto.hmac_sha256(key, ByteSpan{msg.data(), value_off - 4});
    std::copy(mac.begin(), mac.begin() + digest_len, msg.begin() + value_off);
    detail::set_length(msg, static_cast<std::uint16_t>(covered));
    return {};
}

// Append FINGERPRINT (CRC-32 XOR 0x5354554E).  Must be the last attribute.
inline result<void, Error> add_fingerprint(Bytes& msg, const crypto::CryptoProvider auto& crypto) {
    if (msg.size() < kStunHeaderLen) {
        return Error{ErrorCategory::Buffer, 0, "message too short"};
    }
    if (auto cap = detail::check_append_capacity(msg.size(), 8); !cap) return cap.error();
    const std::size_t value_off = msg.size() + 4;
    Writer w{std::move(msg)};
    w.write_be16(kAttrFingerprint);
    w.write_be16(4);
    w.write_be32(0);
    msg = std::move(w).buffer();
    const std::uint32_t covered = static_cast<std::uint32_t>(value_off + 4 - kStunHeaderLen);
    detail::set_length(msg, static_cast<std::uint16_t>(covered));
    // CRC-32 over [0, attr_start) = [0, value_off - 4); FINGERPRINT's own TLV header
    // is not hashed (RFC 5389 §15.5).
    const std::uint32_t crc = crypto.crc32(ByteSpan{msg.data(), value_off - 4}) ^ kFingerprintXor;
    byoio::core::store_be32(byoio::core::as_u8(msg.data()) + value_off, crc);
    return {};
}

// ---- Verification: recompute over [0, value_off) with the header length
//      field patched to cover only up to the attribute (the value present in
//      a fully-encoded message may cover later attributes such as FINGERPRINT) ----

namespace detail {

// Build a copy of msg[0, len) with the header length field set to `patched_len`.
inline Bytes patched_prefix(ByteSpan msg, std::size_t len, std::uint16_t patched_len) {
    Bytes copy{msg.begin(), msg.begin() + len};
    byoio::core::store_be16(byoio::core::as_u8(copy.data()) + 2, patched_len);
    return copy;
}

}  // namespace detail

inline result<bool, Error> verify_message_integrity(ByteSpan msg, ByteSpan key,
                                                    const crypto::CryptoProvider auto& crypto) {
    auto off = detail::find_attr_value_offset(msg, kAttrMessageIntegrity);
    if (!off) return off.error();
    const std::size_t value_off = off.value();
    if (value_off + 20 > msg.size()) {
        return Error{ErrorCategory::Parse, 0, "MESSAGE-INTEGRITY truncated"};
    }
    // Length field as seen by the HMAC covers up to end of this attribute.
    const std::uint32_t covered = static_cast<std::uint32_t>(value_off + 20 - kStunHeaderLen);
    const std::uint16_t len_field =
        covered > 0xFFFFu ? 0xFFFFu : static_cast<std::uint16_t>(covered);
    const auto input = detail::patched_prefix(msg, value_off - 4, len_field);
    const auto mac = crypto.hmac_sha1(key, ByteSpan{input.data(), input.size()});
    // Constant-time: a short-circuiting compare would leak the matching
    // prefix length of the MAC through the response time.
    return fixed_time_equal(mac.data(), msg.data() + value_off, mac.size());
}

inline result<bool, Error> verify_fingerprint(ByteSpan msg,
                                              const crypto::CryptoProvider auto& crypto) {
    auto off = detail::find_attr_value_offset(msg, kAttrFingerprint);
    if (!off) return off.error();
    const std::size_t value_off = off.value();
    if (value_off + 4 > msg.size()) {
        return Error{ErrorCategory::Parse, 0, "FINGERPRINT truncated"};
    }
    const std::uint16_t len_field = static_cast<std::uint16_t>(value_off + 4 - kStunHeaderLen);
    const auto input = detail::patched_prefix(msg, value_off - 4, len_field);
    const std::uint32_t crc = crypto.crc32(ByteSpan{input.data(), input.size()}) ^ kFingerprintXor;
    const std::uint32_t present =
        byoio::core::load_be32(byoio::core::as_u8(msg.data()) + value_off);
    return crc == present;
}

inline result<bool, Error> verify_message_integrity_sha256(
    ByteSpan msg, ByteSpan key, const crypto::CryptoProvider auto& crypto) {
    auto off = detail::find_attr_value_offset(msg, kAttrMessageIntegritySha256);
    if (!off) return off.error();
    const std::size_t value_off = off.value();
    if (value_off < 4 || value_off + 4 > msg.size()) {
        return Error{ErrorCategory::Parse, 0, "MESSAGE-INTEGRITY-SHA256 truncated"};
    }
    // The attribute's value length is in the TLV header, 2 bytes before the value.
    const std::size_t digest_len =
        byoio::core::load_be16(byoio::core::as_u8(msg.data()) + value_off - 2);
    // RFC 8489 §14.6: 16..32 bytes, a multiple of 4.
    if (digest_len < 16 || digest_len > 32 || digest_len % 4 != 0 ||
        value_off + digest_len > msg.size()) {
        return Error{ErrorCategory::Parse, 0, "bad MESSAGE-INTEGRITY-SHA256 length"};
    }
    const std::uint32_t covered =
        static_cast<std::uint32_t>(value_off + digest_len - kStunHeaderLen);
    const std::uint16_t len_field =
        covered > 0xFFFFu ? 0xFFFFu : static_cast<std::uint16_t>(covered);
    const auto input = detail::patched_prefix(msg, value_off - 4, len_field);
    const auto mac = crypto.hmac_sha256(key, ByteSpan{input.data(), input.size()});
    // Only the first `digest_len` bytes are on the wire (RFC 8489 §14.6
    // permits a truncated SHA-256 tag); compare exactly those, in constant
    // time.
    return fixed_time_equal(mac.data(), msg.data() + value_off, digest_len);
}

}  // namespace byoio::stun
