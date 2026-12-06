// byoio::stun — STUN message header, message-type encoding (RFC 8489 §5 + App. A),
// and the StunMessage aggregate.
//
// The 14-bit message type interleaves a 12-bit method and 2-bit class:
//   decode: class  = ((type >> 8) & 1) << 1 | ((type >> 4) & 1)
//           method = (type & 0x000F) | ((type & 0x00E0) >> 1) | ((type & 0x3E00) >> 2)
//   encode: the inverse, validated against RFC 8489 Appendix A.
#pragma once

#include <array>
#include <cstdint>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/ints.hpp"
#include "byoio/stun/attr.hpp"

namespace byoio::stun {

enum class MsgClass : std::uint8_t {
    Request = 0,
    Indication = 1,
    Success = 2,
    Error = 3,
};

// IANA method values (RFC 8489 §18.2 / RFC 8656 §17).
inline constexpr std::uint16_t kMethodBinding = 0x001;
inline constexpr std::uint16_t kMethodAllocate = 0x003;
inline constexpr std::uint16_t kMethodRefresh = 0x004;
inline constexpr std::uint16_t kMethodSend = 0x006;
inline constexpr std::uint16_t kMethodData = 0x007;
inline constexpr std::uint16_t kMethodCreatePermission = 0x008;
inline constexpr std::uint16_t kMethodChannelBind = 0x009;
// RFC 6062 (TURN TCP allocations) — the codec knows these method numbers;
// no client or server state machine handles them (docs/conformance.md).
inline constexpr std::uint16_t kMethodConnect = 0x00A;
inline constexpr std::uint16_t kMethodConnectionBind = 0x00B;
inline constexpr std::uint16_t kMethodConnectionAttempt = 0x00C;

inline constexpr std::uint16_t encode_type(std::uint16_t method, MsgClass cls) noexcept {
    const std::uint16_t c = static_cast<std::uint16_t>(cls);
    return static_cast<std::uint16_t>((method & 0x000F) | ((c & 1) << 4) |
                                      ((method & 0x0070) << 1) | (((c >> 1) & 1) << 8) |
                                      ((method & 0x0F80) << 2));
}

inline constexpr MsgClass decode_class(std::uint16_t type) noexcept {
    const std::uint16_t c = static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(((type >> 8) & 1) << 1) | ((type >> 4) & 1));
    return static_cast<MsgClass>(c);
}

inline constexpr std::uint16_t decode_method(std::uint16_t type) noexcept {
    return static_cast<std::uint16_t>((type & 0x000F) | ((type & 0x00E0) >> 1) |
                                      ((type & 0x3E00) >> 2));
}

struct StunMessage {
    std::uint16_t method = 0;
    MsgClass cls = MsgClass::Request;
    TxnId txn_id{};
    std::vector<Attr> attrs;

    std::uint16_t type() const noexcept { return encode_type(method, cls); }
};

}  // namespace byoio::stun
