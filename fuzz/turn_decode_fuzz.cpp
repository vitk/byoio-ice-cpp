// fuzz/turn_decode_fuzz — libFuzzer target for stt::turn::decode.
//
// TURN messages are STUN-formatted but parsed with the TURN attribute value
// parser (decode_turn_attr_value).  Feeds arbitrary bytes to stt::turn::decode;
// invariant under fuzz is no crash / no OOB (the codec is bounds-checked and
// discards malformed input).
#include <cstddef>
#include <cstdint>

#include "stt/core/bytes.hpp"
#include "stt/turn/codec.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const auto sp = stt::core::ByteSpan(stt::core::as_byte(data), size);
    (void)stt::turn::decode(sp);
    return 0;
}
