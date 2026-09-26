// byoio::core — byte buffer primitives.
//
// All protocol parsing/serialization operates on std::byte spans so the core
// never touches raw char* or socket buffers.  Bytes is the owned outgoing
// buffer type (analogous to Rust's Vec<u8>).
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace byoio::core {

using ByteSpan = std::span<const std::byte>;
using MutByteSpan = std::span<std::byte>;
using Bytes = std::vector<std::byte>;

// std::byte is, by definition, an enumeration with underlying type unsigned
// char, so casting between std::byte* and uint8_t* is well-defined and does
// not violate strict aliasing (char/unsigned char may alias anything).
inline const uint8_t* as_u8(const std::byte* p) noexcept {
    return reinterpret_cast<const uint8_t*>(p);
}
inline uint8_t* as_u8(std::byte* p) noexcept {
    return reinterpret_cast<uint8_t*>(p);
}

inline const std::byte* as_byte(const uint8_t* p) noexcept {
    return reinterpret_cast<const std::byte*>(p);
}
inline std::byte* as_byte(uint8_t* p) noexcept {
    return reinterpret_cast<std::byte*>(p);
}

inline ByteSpan to_span(const Bytes& b) noexcept {
    return ByteSpan{b.data(), b.size()};
}

}  // namespace byoio::core
