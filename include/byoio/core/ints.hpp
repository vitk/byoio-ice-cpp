// byoio::core — big-endian integer codec.
//
// All STUN/TURN multi-byte fields are big-endian (network order).  The
// primitive load/store helpers take uint8_t pointers (constexpr-friendly);
// the Cursor/Writer use them after casting std::byte buffers via as_u8().
#pragma once

#include <cstdint>

namespace byoio::core {

// RFC 8489: magic cookie in the STUN header.
inline constexpr uint32_t kMagicCookie = 0x2112A442u;
// First 16 bits of the magic cookie, used to XOR ports in XOR-MAPPED-ADDRESS.
inline constexpr uint16_t kMagicCookieHi16 = 0x2112u;
inline constexpr uint16_t kStunHeaderLen = 20;
// Transaction id is 96 bits.
inline constexpr std::size_t kTxnIdLen = 12;

inline constexpr uint16_t load_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]));
}

inline constexpr uint32_t load_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline constexpr void store_be16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}

inline constexpr void store_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

inline constexpr uint64_t load_be64(const uint8_t* p) noexcept {
    return (static_cast<uint64_t>(load_be32(p)) << 32) | static_cast<uint64_t>(load_be32(p + 4));
}

inline constexpr void store_be64(uint8_t* p, uint64_t v) noexcept {
    store_be32(p, static_cast<uint32_t>(v >> 32));
    store_be32(p + 4, static_cast<uint32_t>(v));
}

}  // namespace byoio::core
