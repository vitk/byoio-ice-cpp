// byoio::stun — STUN message decode/encode and RFC 7983 demultiplexing.
//
// decode() validates the header (first two bits 0, magic cookie, length sanity,
// length % 4 == 0) and parses attributes, preserving order.  Unknown attribute
// types decode into RawAttr (opaque passthrough) so encode(decode(x)) == x.
// encode() serializes the header + attributes in insertion order; integrity and
// fingerprint attributes are written with their stored values (round-trip path).
// To build a freshly authenticated message, encode the non-security attributes,
// then call the add_message_integrity*/add_fingerprint helpers in integrity.hpp.
//
// decode_header() and for_each_attr() are exposed so byoio::turn::decode can reuse
// the STUN header parse + TLV iteration without duplicating them (TURN messages
// are STUN-formatted).
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/cursor.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/ints.hpp"
#include "byoio/core/result.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/message.hpp"

namespace byoio::stun {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Cursor;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::kMagicCookie;
using byoio::core::kStunHeaderLen;
using byoio::core::result;
using byoio::core::Writer;

// RFC 7983 demultiplex classification by first byte.
enum class DemuxType { Stun, ChannelData, Dtls, Srtp, Zrtp, Unknown };

inline constexpr DemuxType classify(std::uint8_t first) noexcept {
    if (first <= 0x03) return DemuxType::Stun;  // 0x00-0x03
    if (first >= 0x10 && first <= 0x13) return DemuxType::Zrtp;
    if (first >= 0x14 && first <= 0x3F) return DemuxType::Dtls;
    if (first >= 0x40 && first <= 0x4F) return DemuxType::ChannelData;  // TURN channels
    if (first >= 0x80 && first <= 0xBF) return DemuxType::Srtp;
    return DemuxType::Unknown;
}

// Is `buf` a STUN message? (first two bits 0 + magic cookie + min header size).
inline bool is_stun(ByteSpan buf) noexcept {
    if (buf.size() < kStunHeaderLen) return false;
    if ((byoio::core::as_u8(buf.data())[0] & 0xC0u) != 0) return false;
    return byoio::core::load_be32(byoio::core::as_u8(buf.data()) + 4) == kMagicCookie;
}

// Parsed STUN header (shared by STUN and TURN, since TURN messages are STUN-formatted).
struct DecodedHeader {
    std::uint16_t method;
    MsgClass cls;
    TxnId txn_id;
    std::uint16_t body_len;
};

// Validate and parse the 20-byte STUN header.  Reusable by byoio::turn::decode.
inline result<DecodedHeader, Error> decode_header(ByteSpan buf) {
    if (buf.size() < kStunHeaderLen) {
        return Error{ErrorCategory::Buffer, 0, "message shorter than 20 bytes"};
    }
    const auto* p = byoio::core::as_u8(buf.data());
    if ((p[0] & 0xC0u) != 0) {
        return Error{ErrorCategory::Parse, 0, "first two bits not zero"};
    }
    if (byoio::core::load_be32(p + 4) != kMagicCookie) {
        return Error{ErrorCategory::Parse, 0, "bad magic cookie"};
    }
    const std::uint16_t body_len = byoio::core::load_be16(p + 2);
    if (body_len % 4 != 0) {
        return Error{ErrorCategory::Parse, 0, "message length not multiple of 4"};
    }
    const std::size_t body_end = kStunHeaderLen + body_len;
    if (body_end > buf.size()) {
        return Error{ErrorCategory::Parse, 0, "message length exceeds buffer"};
    }
    DecodedHeader h;
    const std::uint16_t type = byoio::core::load_be16(p);
    h.method = decode_method(type);
    h.cls = decode_class(type);
    std::copy_n(buf.begin() + 8, byoio::core::kTxnIdLen, h.txn_id.begin());
    h.body_len = body_len;
    return h;
}

// Iterate the attribute TLVs in a message body, invoking on_attr(type, value, txn) for
// each.  Reusable by byoio::turn::decode so TURN does not duplicate the loop logic.
//
// RFC 8489 §9: "agents MUST ignore all attributes that follow MESSAGE-INTEGRITY,
// with the exception of the MESSAGE-INTEGRITY-SHA256 and FINGERPRINT attributes.
// Similarly, agents MUST ignore all attributes that follow the
// MESSAGE-INTEGRITY-SHA256 attribute if the MESSAGE-INTEGRITY attribute is not
// present, with the exception of the FINGERPRINT attribute." Without this, an
// on-path attacker who cannot forge the HMAC could still append or mutate
// attributes the integrity check never covered and have them accepted as if
// authenticated (e.g. a different XOR-MAPPED-ADDRESS after a valid
// MESSAGE-INTEGRITY). The TLV stream is still fully walked for buffer-bounds
// correctness; only delivery to on_attr is suppressed once the boundary is
// crossed. This is the single shared iteration point for both byoio::stun::decode
// and byoio::turn::decode, so the fix applies uniformly to every consumer.
template <class F>
inline result<void, Error> for_each_attr(ByteSpan body, const TxnId& txn, F&& on_attr) {
    enum class IntegritySeen { None, MessageIntegrity, MessageIntegritySha256 };
    IntegritySeen seen = IntegritySeen::None;

    Cursor c{body};
    while (!c.empty()) {
        auto atype = c.read_be16();
        if (!atype) return atype.error();
        auto alen = c.read_be16();
        if (!alen) return alen.error();
        const std::size_t padded = (static_cast<std::size_t>(alen.value()) + 3u) & ~std::size_t{3u};
        auto val = c.read_span(static_cast<std::size_t>(alen.value()));
        if (!val) return val.error();
        auto skip = c.skip(padded - static_cast<std::size_t>(alen.value()));
        if (!skip) return skip.error();

        const std::uint16_t type = atype.value();
        bool deliver = true;
        if (seen == IntegritySeen::MessageIntegrity) {
            deliver = (type == kAttrMessageIntegritySha256 || type == kAttrFingerprint);
        } else if (seen == IntegritySeen::MessageIntegritySha256) {
            deliver = (type == kAttrFingerprint);
        }
        if (deliver) {
            if (auto r = on_attr(type, val.value(), txn); !r) return r.error();
        }
        if (type == kAttrMessageIntegrity) {
            seen = IntegritySeen::MessageIntegrity;
        } else if (type == kAttrMessageIntegritySha256 && seen == IntegritySeen::None) {
            seen = IntegritySeen::MessageIntegritySha256;
        }
    }
    return {};
}

// Deserialize a STUN message, as for_each_attr() walks it. An address
// attribute naming a family no reader of this library reads (a family byte
// other than 0x01 and 0x02) is left out of a response, and the client that
// reads the response finds no address where it looked: StunClientTransaction
// ends the transaction with an Error at once, TurnClient does not apply an
// Allocate, and ice::CheckClientTransaction succeeds with no mapped address.
// RFC 8489 §6.3.3, of the mapped address: "If it is an unsupported address
// family, the attribute SHOULD be ignored." Until it was, the message did not
// decode, and a transaction answered so went on retransmitting to a timeout. A
// request or an indication carrying such an attribute does not decode, as any
// message with an attribute that cannot be read.
inline result<StunMessage, Error> decode(ByteSpan buf) {
    auto h = decode_header(buf);
    if (!h) return h.error();
    StunMessage msg;
    msg.method = h.value().method;
    msg.cls = h.value().cls;
    msg.txn_id = h.value().txn_id;
    const bool is_response = h.value().cls == MsgClass::Success || h.value().cls == MsgClass::Error;
    auto r = for_each_attr(
        buf.subspan(kStunHeaderLen, h.value().body_len), msg.txn_id,
        [&](std::uint16_t type, ByteSpan val, const TxnId& txn) -> result<void, Error> {
            if (is_response && is_address_attr(type) &&
                byoio::core::names_unsupported_address_family(val)) {
                return {};
            }
            auto av = decode_attr_value(type, val, txn);
            if (!av) return av.error();
            msg.attrs.push_back(Attr{type, std::move(av.value())});
            return {};
        });
    if (!r) return r.error();
    return msg;
}

namespace detail {
// Shared STUN frame writer for stun::encode() and turn::encode() (the two
// differed only in their attribute-value encoder; the duplicated length
// handling had already drifted). Renders the 20-byte header plus attribute
// frames, validating every 16-bit length field instead of silently
// truncating oversized messages into corrupt-but-sendable datagrams.
// `encode_value(Writer&, type, value, txn) -> result<void, Error>` renders
// one attribute's value.
template <typename Attr, typename EncodeValue>
result<Bytes, Error> encode_frame(std::uint16_t method, MsgClass cls, const TxnId& txn,
                                  const std::vector<Attr>& attrs, EncodeValue encode_value) {
    using byoio::core::Error;
    using byoio::core::ErrorCategory;
    Writer w;
    w.write_be16(encode_type(method, cls));
    w.write_be16(0);  // length placeholder
    w.write_be32(kMagicCookie);
    w.write_bytes(ByteSpan{txn.data(), txn.size()});

    for (const auto& a : attrs) {
        Writer vw;
        auto vr = encode_value(vw, a.type, a.value, txn);
        if (!vr) return vr.error();
        const auto& vbytes = vw.bytes();
        if (vbytes.size() > 0xFFFFu) {
            return Error{ErrorCategory::Buffer, 0, "attribute value exceeds 65535 bytes"};
        }
        // The message length field counts everything past the header,
        // including each attribute's 4-byte padding -- the bound is on the
        // body, not on header+body (the old comparison was 20 bytes too
        // strict, capping the body at 65515).
        const std::size_t padded = (vbytes.size() + 3u) & ~std::size_t{3u};
        if (w.size() + 4 + padded > kStunHeaderLen + 0xFFFFu) {
            return Error{ErrorCategory::Buffer, 0, "message body exceeds 65535 bytes"};
        }
        w.write_be16(a.type);
        w.write_be16(static_cast<std::uint16_t>(vbytes.size()));
        w.write_bytes(ByteSpan{vbytes.data(), vbytes.size()});
        // Pad attribute to 4-byte boundary.
        const std::size_t pad = padded - vbytes.size();
        if (pad) w.write_zeros(pad);
    }

    Bytes out = std::move(w).buffer();
    const auto len = static_cast<std::uint16_t>(out.size() - kStunHeaderLen);
    byoio::core::store_be16(byoio::core::as_u8(out.data()) + 2, len);
    return out;
}
}  // namespace detail

// Serialize a StunMessage. Integrity/fingerprint attributes are written with
// their stored values (use the add_* helpers to compute them for new
// messages). Fails (rather than silently truncating a 16-bit length field)
// when an attribute value or the message body exceeds 65535 bytes.
inline result<Bytes, Error> encode(const StunMessage& msg) {
    return detail::encode_frame(
        msg.method, msg.cls, msg.txn_id, msg.attrs,
        [](Writer& w, std::uint16_t type, const AttrValue& v, const TxnId& txn) {
            return encode_attr_value(w, type, v, txn);
        });
}

}  // namespace byoio::stun
