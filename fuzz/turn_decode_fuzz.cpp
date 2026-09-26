// fuzz/turn_decode_fuzz — libFuzzer target for byoio::turn::decode.
//
// TURN messages are STUN-formatted but parsed with the TURN attribute value
// parser (decode_turn_attr_value).  Feeds arbitrary bytes to byoio::turn::decode;
// invariant under fuzz is no crash / no OOB (the codec is bounds-checked and
// discards malformed input).
#include <cstddef>
#include <cstdint>

#include "byoio/core/bytes.hpp"
#include "byoio/turn/codec.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const auto sp = byoio::core::ByteSpan(byoio::core::as_byte(data), size);
    (void)byoio::turn::decode(sp);
    return 0;
}
