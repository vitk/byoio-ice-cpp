// fuzz/channel_data_fuzz — libFuzzer target for TURN ChannelData framing.
//
// ChannelData is not STUN-formatted (4-byte header + padded data, RFC 8656
// §12.4) and is demultiplexed from STUN by the first byte (RFC 7983).  This
// target feeds arbitrary bytes through the demux classify() and, when it looks
// like ChannelData, through decode_channel_data(); invariant under fuzz is no
// crash / no OOB.
#include <cstddef>
#include <cstdint>

#include "byoio/core/bytes.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/turn/codec.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const auto sp = byoio::core::ByteSpan(byoio::core::as_byte(data), size);
    // Exercise the demux first-byte classifier on every input.
    if (!sp.empty()) (void)byoio::stun::classify(byoio::core::as_u8(sp.data())[0]);
    if (byoio::turn::is_channel_data(sp)) (void)byoio::turn::decode_channel_data(sp);
    return 0;
}
