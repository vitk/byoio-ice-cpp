// byoio::turn — TURN message codec and ChannelData framing (RFC 8656).
//
// TURN messages are STUN-formatted (same 20-byte header, same TLV attributes), so
// turn::decode reuses byoio::stun::decode_header + byoio::stun::for_each_attr and only
// swaps in the TURN attribute value parser.  The ChannelData message is NOT
// STUN-formatted: it has its own 4-byte header (channel + length) and is padded to
// a 4-byte boundary on the wire; it is demultiplexed from STUN by the first byte
// (0x40-0x4F) per RFC 7983.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/ints.hpp"
#include "byoio/core/result.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/turn/attr.hpp"

namespace byoio::turn {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::kMagicCookie;
using byoio::core::kStunHeaderLen;
using byoio::core::result;
using byoio::core::Writer;
using byoio::stun::decode_header;
using byoio::stun::encode_type;
using byoio::stun::for_each_attr;
using byoio::stun::MsgClass;
using byoio::stun::TxnId;

// A STUN-formatted TURN message.  Same shape as byoio::stun::StunMessage but with
// the broader TurnAttrValue variant that also holds TURN-specific attributes.
struct TurnMessage {
    std::uint16_t method = 0;
    MsgClass cls = MsgClass::Request;
    TxnId txn_id{};
    std::vector<TurnAttr> attrs;

    std::uint16_t type() const noexcept { return encode_type(method, cls); }
};

inline result<TurnMessage, Error> decode(ByteSpan buf) {
    auto h = decode_header(buf);
    if (!h) return h.error();
    TurnMessage msg;
    msg.method = h.value().method;
    msg.cls = h.value().cls;
    msg.txn_id = h.value().txn_id;
    auto r = for_each_attr(
        buf.subspan(kStunHeaderLen, h.value().body_len), msg.txn_id,
        [&](std::uint16_t type, ByteSpan val, const TxnId& txn) -> result<void, Error> {
            auto av = decode_turn_attr_value(type, val, txn);
            if (!av) return av.error();
            msg.attrs.push_back(TurnAttr{type, std::move(av.value())});
            return {};
        });
    if (!r) return r.error();
    return msg;
}

// Serialize a TURN message.  Shared attributes are delegated to byoio::stun::encode_attr_value;
// TURN-specific attributes are encoded by encode_turn_attr_value.  Attribute order
// is preserved; integrity/fingerprint values are written as stored (use the add_*
// helpers in byoio/stun/integrity.hpp to compute them for new messages).
inline Bytes encode(const TurnMessage& msg) {
    Writer w;
    w.write_be16(encode_type(msg.method, msg.cls));
    w.write_be16(0);  // length placeholder
    w.write_be32(kMagicCookie);
    w.write_bytes(ByteSpan{msg.txn_id.data(), msg.txn_id.size()});

    for (const auto& a : msg.attrs) {
        Writer vw;
        (void)encode_turn_attr_value(vw, a.type, a.value, msg.txn_id);
        const auto& vbytes = vw.bytes();
        w.write_be16(a.type);
        w.write_be16(static_cast<std::uint16_t>(vbytes.size()));
        w.write_bytes(ByteSpan{vbytes.data(), vbytes.size()});
        const std::size_t pad = (4u - (vbytes.size() % 4u)) % 4u;
        if (pad) w.write_zeros(pad);
    }

    Bytes out = std::move(w).buffer();
    const std::uint16_t len = static_cast<std::uint16_t>(out.size() - kStunHeaderLen);
    byoio::core::store_be16(byoio::core::as_u8(out.data()) + 2, len);
    return out;
}

// ---- ChannelData message (not STUN-formatted; RFC 8656 §12.4) ----
//
//   0                   1                   2                   3
//   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |         Channel Number         |            Length          |
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//  |                         Application Data                     ...
//  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
// Channel number is 0x4000-0x4FFF; Length is the unpadded data length; the message
// is padded to a 4-byte boundary on the wire.

struct ChannelData {
    std::uint16_t channel = 0;
    Bytes data;

    bool operator==(const ChannelData&) const = default;
};

inline constexpr bool is_channel_number(std::uint16_t ch) noexcept {
    return ch >= kChannelMin && ch <= kChannelMax;
}

// Does the first byte indicate a ChannelData message (RFC 7983 demux)?
inline bool is_channel_data(ByteSpan buf) noexcept {
    if (buf.size() < 4) return false;
    return byoio::stun::classify(byoio::core::as_u8(buf.data())[0]) ==
           byoio::stun::DemuxType::ChannelData;
}

inline result<ChannelData, Error> decode_channel_data(ByteSpan buf) {
    if (buf.size() < 4) {
        return Error{ErrorCategory::Buffer, 0, "ChannelData shorter than 4 bytes"};
    }
    const auto* p = byoio::core::as_u8(buf.data());
    const std::uint16_t channel = byoio::core::load_be16(p);
    if (!is_channel_number(channel)) {
        return Error{ErrorCategory::Parse, 0, "channel number out of range"};
    }
    const std::uint16_t length = byoio::core::load_be16(p + 2);
    if (static_cast<std::size_t>(4u + length) > buf.size()) {
        return Error{ErrorCategory::Parse, 0, "ChannelData length exceeds buffer"};
    }
    ChannelData cd;
    cd.channel = channel;
    cd.data.assign(buf.begin() + 4, buf.begin() + 4 + length);
    return cd;
}

inline Bytes encode_channel_data(const ChannelData& cd) {
    Writer w;
    w.write_be16(cd.channel);
    w.write_be16(static_cast<std::uint16_t>(cd.data.size()));
    w.write_bytes(ByteSpan{cd.data.data(), cd.data.size()});
    // Pad to a 4-byte boundary on the wire (Length stays the unpadded data length).
    const std::size_t pad = (4u - (cd.data.size() % 4u)) % 4u;
    if (pad) w.write_zeros(pad);
    return std::move(w).buffer();
}

}  // namespace byoio::turn
