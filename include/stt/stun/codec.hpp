// stt::stun — STUN message decode/encode and RFC 7983 demultiplexing.
//
// decode() validates the header (first two bits 0, magic cookie, length sanity,
// length % 4 == 0) and parses attributes, preserving order.  Unknown attribute
// types decode into RawAttr (opaque passthrough) so encode(decode(x)) == x.
// encode() serializes the header + attributes in insertion order; integrity and
// fingerprint attributes are written with their stored values (round-trip path).
// To build a freshly authenticated message, encode the non-security attributes,
// then call the add_message_integrity*/add_fingerprint helpers in integrity.hpp.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "stt/core/bytes.hpp"
#include "stt/core/cursor.hpp"
#include "stt/core/error.hpp"
#include "stt/core/ints.hpp"
#include "stt/core/result.hpp"
#include "stt/stun/attr.hpp"
#include "stt/stun/message.hpp"

namespace stt::stun {

using stt::core::Bytes;
using stt::core::ByteSpan;
using stt::core::Cursor;
using stt::core::Error;
using stt::core::ErrorCategory;
using stt::core::kMagicCookie;
using stt::core::kStunHeaderLen;
using stt::core::result;
using stt::core::Writer;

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
    if ((stt::core::as_u8(buf.data())[0] & 0xC0u) != 0) return false;
    return stt::core::load_be32(stt::core::as_u8(buf.data()) + 4) == kMagicCookie;
}

inline result<StunMessage, Error> decode(ByteSpan buf) {
    if (buf.size() < kStunHeaderLen) {
        return Error{ErrorCategory::Buffer, 0, "message shorter than 20 bytes"};
    }
    const auto* p = stt::core::as_u8(buf.data());
    if ((p[0] & 0xC0u) != 0) {
        return Error{ErrorCategory::Parse, 0, "first two bits not zero"};
    }
    if (stt::core::load_be32(p + 4) != kMagicCookie) {
        return Error{ErrorCategory::Parse, 0, "bad magic cookie"};
    }
    const std::uint16_t body_len = stt::core::load_be16(p + 2);
    if (body_len % 4 != 0) {
        return Error{ErrorCategory::Parse, 0, "message length not multiple of 4"};
    }
    const std::size_t body_end = kStunHeaderLen + body_len;
    if (body_end > buf.size()) {
        return Error{ErrorCategory::Parse, 0, "message length exceeds buffer"};
    }

    StunMessage msg;
    const std::uint16_t type = stt::core::load_be16(p);
    msg.method = decode_method(type);
    msg.cls = decode_class(type);
    std::copy_n(buf.begin() + 8, stt::core::kTxnIdLen, msg.txn_id.begin());

    Cursor c{buf.subspan(kStunHeaderLen, body_len)};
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

        auto av = decode_attr_value(atype.value(), val.value(), msg.txn_id);
        if (!av) return av.error();
        msg.attrs.push_back(Attr{atype.value(), std::move(av.value())});
    }
    return msg;
}

// Serialize a StunMessage.  Integrity/fingerprint attributes are written with
// their stored values (use the add_* helpers to compute them for new messages).
inline Bytes encode(const StunMessage& msg) {
    Writer w;
    w.write_be16(encode_type(msg.method, msg.cls));
    w.write_be16(0);  // length placeholder
    w.write_be32(kMagicCookie);
    w.write_bytes(ByteSpan{msg.txn_id.data(), msg.txn_id.size()});

    for (const auto& a : msg.attrs) {
        Writer vw;
        (void)encode_attr_value(vw, a.type, a.value, msg.txn_id);
        const auto& vbytes = vw.bytes();
        w.write_be16(a.type);
        w.write_be16(static_cast<std::uint16_t>(vbytes.size()));
        w.write_bytes(ByteSpan{vbytes.data(), vbytes.size()});
        // Pad attribute to 4-byte boundary.
        const std::size_t pad = (4u - (vbytes.size() % 4u)) % 4u;
        if (pad) w.write_zeros(pad);
    }

    Bytes out = std::move(w).buffer();
    const std::uint16_t len = static_cast<std::uint16_t>(out.size() - kStunHeaderLen);
    stt::core::store_be16(stt::core::as_u8(out.data()) + 2, len);
    return out;
}

}  // namespace stt::stun
