// fuzz/stun_decode_fuzz — libFuzzer target for stt::stun::decode.
//
// Feeds arbitrary bytes to the STUN decoder.  The decoder is bounds-checked
// (Cursor returns errors on overrun) and silently discards malformed input
// per RFC 8489 §6.3, so the invariant under fuzz is: no crash / no OOB.  Any
// non-zero return or sanitizer trip is a bug.
#include <cstddef>
#include <cstdint>

#include "stt/core/bytes.hpp"
#include "stt/stun/codec.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const auto sp = stt::core::ByteSpan(stt::core::as_byte(data), size);
    (void)stt::stun::decode(sp);
    return 0;
}
