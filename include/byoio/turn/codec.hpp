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

// As stun::decode() walks a STUN message, with the TURN attribute values; and
// as there, an address attribute of a family no reader reads -- XOR-PEER-ADDRESS
// and XOR-RELAYED-ADDRESS here too -- is left out of a response (RFC 8489
// §6.3.3), and fails a request or an indication as unreadable.
inline result<TurnMessage, Error> decode(ByteSpan buf) {
    auto h = decode_header(buf);
    if (!h) return h.error();
    TurnMessage msg;
    msg.method = h.value().method;
    msg.cls = h.value().cls;
    msg.txn_id = h.value().txn_id;
    const bool is_response = h.value().cls == MsgClass::Success || h.value().cls == MsgClass::Error;
    auto r = for_each_attr(
        buf.subspan(kStunHeaderLen, h.value().body_len), msg.txn_id,
        [&](std::uint16_t type, ByteSpan val, const TxnId& txn) -> result<void, Error> {
            const bool address = byoio::stun::is_address_attr(type) ||
                                 type == kAttrXorPeerAddress || type == kAttrXorRelayedAddress;
            if (is_response && address && byoio::core::names_unsupported_address_family(val)) {
                return {};
            }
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
// Uses byoio::stun's shared frame writer, which fails (rather than silently
// truncating a 16-bit length field) when an attribute value or the message
// body exceeds 65535 bytes.
inline result<Bytes, Error> encode(const TurnMessage& msg) {
    return byoio::stun::detail::encode_frame(
        msg.method, msg.cls, msg.txn_id, msg.attrs,
        [](Writer& w, std::uint16_t type, const TurnAttrValue& v, const TxnId& txn) {
            return encode_turn_attr_value(w, type, v, txn);
        });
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

// RFC 8656 §9: permissions are per remote *IP*, independent of port -- the
// key both the client (refresh bookkeeping) and the server (relay checks)
// index their permission tables by. Shared here so the two cannot drift.
[[nodiscard]] inline TransportAddress permission_key(TransportAddress peer) noexcept {
    peer.port = 0;
    return peer;
}

// Does the first byte indicate a ChannelData message (RFC 7983 demux)?
inline bool is_channel_data(ByteSpan buf) noexcept {
    if (buf.size() < 4) return false;
    return byoio::stun::classify(byoio::core::as_u8(buf.data())[0]) ==
           byoio::stun::DemuxType::ChannelData;
}

// Reads the ChannelData message at the start of a datagram. What follows
// the payload and its padding, if anything does, is ignored: RFC 8656 §12.5
// makes the padding optional over UDP, §12.6 has a datagram too short for
// the claimed length discarded and says nothing of a longer one, and the
// STUN decoder reads past a message's length the same way.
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

// Fails when the data exceeds 65535 bytes (the Length field is 16-bit and
// would otherwise silently wrap into a corrupt frame).
inline result<Bytes, Error> encode_channel_data(const ChannelData& cd) {
    if (cd.data.size() > 0xFFFFu) {
        return Error{ErrorCategory::Buffer, 0, "ChannelData exceeds 65535 bytes"};
    }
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
