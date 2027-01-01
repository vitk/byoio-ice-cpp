// byoio::stun — STUN attribute types, value structs, and the discriminated Attr.
//
// Known v1 attributes decode into typed payloads; unknown attributes decode
// into Raw (opaque passthrough) so round-trip preserves them.  XOR address
// attributes carry the *decoded* (un-XORed) TransportAddress; the XOR mask is
// applied during encode/decode using the message's transaction id.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <variant>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/cursor.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/ints.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"

namespace byoio::stun {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Cursor;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::kMagicCookie;
using byoio::core::result;
using byoio::core::TransportAddress;
using byoio::core::Writer;

// Transaction id: 96 bits (RFC 8489 §5).
using TxnId = std::array<std::byte, byoio::core::kTxnIdLen>;

// ---- IANA attribute type values (RFC 8489 / RFC 8656) ----
inline constexpr std::uint16_t kAttrMappedAddress = 0x0001;
inline constexpr std::uint16_t kAttrUsername = 0x0006;
inline constexpr std::uint16_t kAttrMessageIntegrity = 0x0008;
inline constexpr std::uint16_t kAttrErrorCode = 0x0009;
inline constexpr std::uint16_t kAttrUnknownAttributes = 0x000A;
inline constexpr std::uint16_t kAttrRealm = 0x0014;
inline constexpr std::uint16_t kAttrNonce = 0x0015;
inline constexpr std::uint16_t kAttrMessageIntegritySha256 = 0x001C;
inline constexpr std::uint16_t kAttrPasswordAlgorithm = 0x001D;
inline constexpr std::uint16_t kAttrUserhash = 0x001E;
inline constexpr std::uint16_t kAttrXorMappedAddress = 0x0020;
inline constexpr std::uint16_t kAttrAlternateDomain = 0x8003;
inline constexpr std::uint16_t kAttrPasswordAlgorithms = 0x8002;
inline constexpr std::uint16_t kAttrSoftware = 0x8022;
inline constexpr std::uint16_t kAttrAlternateServer = 0x8023;
inline constexpr std::uint16_t kAttrFingerprint = 0x8028;
// ICE (RFC 8445 §16.1 / §7.1): connectivity-check attributes carried on
// ordinary STUN Binding requests/responses, not a new message type — unlike
// TURN, ICE doesn't need its own message struct, just these extra attributes.
inline constexpr std::uint16_t kAttrPriority = 0x0024;
inline constexpr std::uint16_t kAttrUseCandidate = 0x0025;
inline constexpr std::uint16_t kAttrIceControlled = 0x8029;
inline constexpr std::uint16_t kAttrIceControlling = 0x802A;
// RFC 8445 §7.3.1.1 / §16.2: the error-response code for role conflicts.
inline constexpr std::uint16_t kErrRoleConflict = 487;

// Comprehension-required types are 0x0000-0x7FFF; 0x8000+ are optional.
inline constexpr bool attr_comprehension_required(std::uint16_t type) noexcept {
    return type < 0x8000;
}

// The comprehension-required attribute types this library's STUN decoders
// understand (RFC 8489 core + RFC 8445 ICE). Shared by StunServerAgent and
// TurnServerAgent (which extends it with RFC 8656 TURN attributes) so their
// 420 decisions cannot drift apart -- sibling copies of this table did
// before. Notably PRIORITY and USE-CANDIDATE are comprehension-required:
// without them a server 420s every RFC 8445 connectivity check.
inline bool is_known_stun_attr(std::uint16_t type) noexcept {
    switch (type) {
        // RFC 8489
        case kAttrMappedAddress:
        case kAttrUsername:
        case kAttrMessageIntegrity:
        case kAttrErrorCode:
        case kAttrUnknownAttributes:
        case kAttrRealm:
        case kAttrNonce:
        case kAttrMessageIntegritySha256:
        case kAttrPasswordAlgorithm:
        case kAttrUserhash:
        case kAttrXorMappedAddress:
        case kAttrPasswordAlgorithms:
        case kAttrAlternateDomain:
        case kAttrSoftware:
        case kAttrAlternateServer:
        case kAttrFingerprint:
        // RFC 8445 (connectivity checks)
        case kAttrPriority:
        case kAttrUseCandidate:
        case kAttrIceControlled:
        case kAttrIceControlling:
            return true;
        default:
            return false;
    }
}

// Whether a reader of a message has grounds to call `type` unknown, as RFC
// 8489 §6.3 does. Only a comprehension-required attribute has to be understood,
// so this is true for every comprehension-optional one; of a required one it
// says that the library understands it in some layer, and no client reading a
// message then refuses the message for it.
//
// What is understood is is_known_stun_attr()'s table, the comprehension-required
// attributes of RFC 8656 (§18.1-§18.10), CONNECTION-ID (RFC 6062 §6.2.1) and
// PADDING of RFC 5780 §7.6, which a Binding response may carry and whose value
// does not matter. These are written by number, the TURN ones as well, because
// byoio/turn/attr.hpp, which names them, includes this header; tests/stun_tests.cpp
// pins each to its constant where there is one. Of the registry's other assigned
// comprehension-required attributes, RESPONSE-PORT (RFC 5780 §7.5) and
// ACCESS-TOKEN (RFC 7635 §6.2) go in requests only, and every other number of
// that range is reserved or unassigned: so none is in a response a client reads.
//
// The two servers keep their own, narrower lists for the 420 they answer a
// request with (is_known_stun_attr() above, and TurnServerAgent's own): what
// this adds does not change that answer. A type either of them takes as known
// is understood here.
inline bool is_understood_attr(std::uint16_t type) noexcept {
    if (!attr_comprehension_required(type)) return true;
    if (is_known_stun_attr(type)) return true;
    switch (type) {
        case 0x000C:  // CHANNEL-NUMBER
        case 0x000D:  // LIFETIME
        case 0x0012:  // XOR-PEER-ADDRESS
        case 0x0013:  // DATA
        case 0x0016:  // XOR-RELAYED-ADDRESS
        case 0x0017:  // REQUESTED-ADDRESS-FAMILY
        case 0x0018:  // EVEN-PORT
        case 0x0019:  // REQUESTED-TRANSPORT
        case 0x001A:  // DONT-FRAGMENT
        case 0x0022:  // RESERVATION-TOKEN
        case 0x0026:  // PADDING (RFC 5780 §7.6)
        case 0x002A:  // CONNECTION-ID (RFC 6062 §6.2.1)
            return true;
        default:
            return false;
    }
}

// Whether a type is one the STUN decoder reads as an address: MAPPED-ADDRESS,
// XOR-MAPPED-ADDRESS and ALTERNATE-SERVER (RFC 8489 §14.1-§14.3), each of the
// wire form read_address_value() reads. The decoders leave one of a family no
// reader reads out of a response (stun::decode()).
[[nodiscard]] inline bool is_address_attr(std::uint16_t type) noexcept {
    return type == kAttrMappedAddress || type == kAttrXorMappedAddress ||
           type == kAttrAlternateServer;
}

// ---- Typed attribute payloads ----
struct MappedAddr {
    TransportAddress addr;
    bool operator==(const MappedAddr&) const = default;
};
struct XorMappedAddr {
    TransportAddress addr;  // decoded (un-XORed)
    bool operator==(const XorMappedAddr&) const = default;
};
struct TextAttr {
    std::string s;
    bool operator==(const TextAttr&) const = default;
};
struct Userhash {
    std::array<std::byte, 32> h{};
    bool operator==(const Userhash&) const = default;
};
struct MsgIntegrity {
    std::array<std::byte, 20> mac{};
    bool operator==(const MsgIntegrity&) const = default;
};
struct MsgIntegritySha256 {
    std::vector<std::byte> mac;  // 16..32 bytes, a multiple of 4 (RFC 8489 §14.6)
    bool operator==(const MsgIntegritySha256&) const = default;
};
struct Fingerprint {
    std::uint32_t value = 0;
    bool operator==(const Fingerprint&) const = default;
};
struct ErrorCode {
    std::uint16_t code = 0;  // class*100 + number
    std::string reason;
    bool operator==(const ErrorCode&) const = default;
};
struct PwdAlg {
    std::uint16_t algorithm = 0;
    Bytes parameters;
    bool operator==(const PwdAlg&) const = default;
};
struct PwdAlgorithms {
    std::vector<PwdAlg> algs;
    bool operator==(const PwdAlgorithms&) const = default;
};
struct PwdAlgorithm {
    std::uint16_t algorithm = 0;
    bool operator==(const PwdAlgorithm&) const = default;
};
struct UnknownAttrs {
    std::vector<std::uint16_t> types;
    bool operator==(const UnknownAttrs&) const = default;
};
struct RawAttr {
    Bytes value;
    bool operator==(const RawAttr&) const = default;
};
// PRIORITY (RFC 8445 §7.1.1): 4-byte candidate priority (§5.1.2.1 formula).
struct Priority {
    std::uint32_t value = 0;
    bool operator==(const Priority&) const = default;
};
// USE-CANDIDATE (RFC 8445 §7.1.2): zero-length presence flag; regular
// nomination sets this on the check that designates the nominated pair.
struct UseCandidate {
    bool operator==(const UseCandidate&) const = default;
};
// ICE-CONTROLLED / ICE-CONTROLLING (RFC 8445 §7.1.3): 8-byte tiebreaker,
// a random number used to detect and repair role conflicts (§7.3.1.1).
struct IceControlled {
    std::uint64_t tiebreaker = 0;
    bool operator==(const IceControlled&) const = default;
};
struct IceControlling {
    std::uint64_t tiebreaker = 0;
    bool operator==(const IceControlling&) const = default;
};

using AttrValue =
    std::variant<MappedAddr, XorMappedAddr, TextAttr, Userhash, MsgIntegrity, MsgIntegritySha256,
                 Fingerprint, ErrorCode, PwdAlgorithms, PwdAlgorithm, UnknownAttrs, Priority,
                 UseCandidate, IceControlled, IceControlling, RawAttr>;

struct Attr {
    std::uint16_t type = 0;
    AttrValue value{RawAttr{}};

    bool operator==(const Attr&) const = default;
};

// ---- Attribute value decode/encode (operating on the value bytes, no TLV
//      header; the caller handles the 4-byte header and 4-byte padding) ----

inline result<AttrValue, Error> decode_attr_value(std::uint16_t type, ByteSpan val,
                                                  const TxnId& txn) {
    Cursor c{val};
    switch (type) {
        case kAttrMappedAddress:
        case kAttrAlternateServer: {
            auto r = byoio::core::read_address_value(c);
            if (!r) return r.error();
            return MappedAddr{r.value()};
        }
        case kAttrXorMappedAddress: {
            auto r = byoio::core::read_xor_address_value(c, kMagicCookie,
                                                         ByteSpan{txn.data(), txn.size()});
            if (!r) return r.error();
            return XorMappedAddr{r.value()};
        }
        case kAttrUsername:
        case kAttrRealm:
        case kAttrNonce:
        case kAttrSoftware:
        case kAttrAlternateDomain: {
            std::string s;
            s.resize(val.size());
            const auto* src = byoio::core::as_u8(val.data());
            for (std::size_t i = 0; i < val.size(); ++i) {
                s[i] = static_cast<char>(src[i]);
            }
            return TextAttr{std::move(s)};
        }
        case kAttrUserhash: {
            if (val.size() != 32) {
                return Error{ErrorCategory::Parse, 0, "USERHASH must be 32 bytes"};
            }
            Userhash u;
            std::copy(val.begin(), val.end(), u.h.begin());
            return u;
        }
        case kAttrMessageIntegrity: {
            if (val.size() != 20) {
                return Error{ErrorCategory::Parse, 0, "MESSAGE-INTEGRITY must be 20 bytes"};
            }
            MsgIntegrity m;
            std::copy(val.begin(), val.end(), m.mac.begin());
            return m;
        }
        case kAttrMessageIntegritySha256: {
            // RFC 8489 §14.6: 16..32 bytes, a multiple of 4.
            if (val.size() < 16 || val.size() > 32 || val.size() % 4 != 0) {
                return Error{ErrorCategory::Parse, 0,
                             "MESSAGE-INTEGRITY-SHA256 length out of range"};
            }
            return MsgIntegritySha256{Bytes{val.begin(), val.end()}};
        }
        case kAttrFingerprint: {
            if (val.size() != 4) {
                return Error{ErrorCategory::Parse, 0, "FINGERPRINT must be 4 bytes"};
            }
            return Fingerprint{byoio::core::load_be32(byoio::core::as_u8(val.data()))};
        }
        case kAttrErrorCode: {
            if (val.size() < 4) {
                return Error{ErrorCategory::Parse, 0, "ERROR-CODE too short"};
            }
            const auto* p = byoio::core::as_u8(val.data());
            const std::uint8_t cls = p[2] & 0x07;
            const std::uint8_t num = p[3];
            // RFC 8489 §14.8: class is 3-6 and number 0-99. Out-of-range
            // values would decode to non-canonical codes that re-encode to
            // different bytes (e.g. wire (3,255) -> 555 -> re-encode (5,55)).
            if (cls < 3 || cls > 6 || num > 99) {
                return Error{ErrorCategory::Parse, 0, "ERROR-CODE out of range"};
            }
            ErrorCode e;
            e.code = static_cast<std::uint16_t>(cls) * 100 + num;
            e.reason.resize(val.size() - 4);
            for (std::size_t i = 0; i < e.reason.size(); ++i) {
                e.reason[i] = static_cast<char>(p[4 + i]);
            }
            return e;
        }
        case kAttrPasswordAlgorithms: {
            PwdAlgorithms out;
            std::size_t off = 0;
            while (off + 4 <= val.size()) {
                const auto* p = byoio::core::as_u8(val.data()) + off;
                PwdAlg a;
                a.algorithm = byoio::core::load_be16(p);
                const std::uint16_t plen = byoio::core::load_be16(p + 2);
                off += 4;
                if (off + plen > val.size()) {
                    return Error{ErrorCategory::Parse, 0, "PASSWORD-ALGORITHMS overflow"};
                }
                a.parameters.assign(val.begin() + off, val.begin() + off + plen);
                // RFC 8489 §14.11: each entry's parameters are padded to a
                // 32-bit boundary "in the same manner as an attribute"; the
                // padding bits are ignored on receipt. The final entry's
                // padding may be truncated out of the attribute value.
                off = (off + plen + 3) & ~std::size_t{3};
                if (off > val.size()) off = val.size();
                out.algs.push_back(std::move(a));
            }
            // An empty algorithm list (including any value too short to
            // hold a single entry header) is meaningless -- RFC 8489
            // §14.11 describes the attribute as the list the server uses
            // to derive the long-term password.
            if (out.algs.empty()) {
                return Error{ErrorCategory::Parse, 0, "PASSWORD-ALGORITHMS empty"};
            }
            return out;
        }
        case kAttrPasswordAlgorithm: {
            // RFC 8489 §14.12: Algorithm (2 bytes) + Algorithm Parameters
            // Length (2 bytes) + the parameters, padded. MD5 and SHA-256 take
            // no parameters, so 4 bytes is the shortest well-formed value. The
            // parameters of an algorithm that has any are not interpreted, but
            // the value must hold as many of them as it announces, and may
            // hold up to three bytes more, their padding, which the receiver
            // ignores. The length used to be read by nothing.
            if (val.size() < 4) {
                return Error{ErrorCategory::Parse, 0, "PASSWORD-ALGORITHM too short"};
            }
            const auto* p = byoio::core::as_u8(val.data());
            const std::size_t held = val.size() - 4;
            const std::size_t announced = byoio::core::load_be16(p + 2);
            if (held < announced || held > announced + 3) {
                return Error{ErrorCategory::Parse, 0,
                             "PASSWORD-ALGORITHM parameters do not match their length"};
            }
            return PwdAlgorithm{byoio::core::load_be16(p)};
        }
        case kAttrUnknownAttributes: {
            if (val.size() % 2 != 0) {
                return Error{ErrorCategory::Parse, 0, "UNKNOWN-ATTRIBUTES odd length"};
            }
            UnknownAttrs u;
            for (std::size_t i = 0; i + 2 <= val.size(); i += 2) {
                u.types.push_back(byoio::core::load_be16(byoio::core::as_u8(val.data()) + i));
            }
            return u;
        }
        case kAttrPriority: {
            if (val.size() != 4) {
                return Error{ErrorCategory::Parse, 0, "PRIORITY must be 4 bytes"};
            }
            return Priority{byoio::core::load_be32(byoio::core::as_u8(val.data()))};
        }
        case kAttrUseCandidate: {
            if (val.size() != 0) {
                return Error{ErrorCategory::Parse, 0, "USE-CANDIDATE must be empty"};
            }
            return UseCandidate{};
        }
        case kAttrIceControlled: {
            if (val.size() != 8) {
                return Error{ErrorCategory::Parse, 0, "ICE-CONTROLLED must be 8 bytes"};
            }
            return IceControlled{byoio::core::load_be64(byoio::core::as_u8(val.data()))};
        }
        case kAttrIceControlling: {
            if (val.size() != 8) {
                return Error{ErrorCategory::Parse, 0, "ICE-CONTROLLING must be 8 bytes"};
            }
            return IceControlling{byoio::core::load_be64(byoio::core::as_u8(val.data()))};
        }
        default:
            return RawAttr{Bytes{val.begin(), val.end()}};
    }
}

inline result<void, Error> encode_attr_value(Writer& w, std::uint16_t type, const AttrValue& v,
                                             const TxnId& txn) {
    switch (type) {
        case kAttrMappedAddress:
        case kAttrAlternateServer: {
            const auto& a = std::get<MappedAddr>(v);
            return byoio::core::write_address_value(w, a.addr);
        }
        case kAttrXorMappedAddress: {
            const auto& a = std::get<XorMappedAddr>(v);
            return byoio::core::write_xor_address_value(w, a.addr, kMagicCookie,
                                                        ByteSpan{txn.data(), txn.size()});
        }
        case kAttrUsername:
        case kAttrRealm:
        case kAttrNonce:
        case kAttrSoftware:
        case kAttrAlternateDomain: {
            const auto& t = std::get<TextAttr>(v);
            w.write_bytes(
                ByteSpan{byoio::core::as_byte(reinterpret_cast<const std::uint8_t*>(t.s.data())),
                         t.s.size()});
            return {};
        }
        case kAttrUserhash: {
            const auto& u = std::get<Userhash>(v);
            w.write_bytes(ByteSpan{u.h.data(), u.h.size()});
            return {};
        }
        case kAttrMessageIntegrity: {
            const auto& m = std::get<MsgIntegrity>(v);
            w.write_bytes(ByteSpan{m.mac.data(), m.mac.size()});
            return {};
        }
        case kAttrMessageIntegritySha256: {
            const auto& m = std::get<MsgIntegritySha256>(v);
            w.write_bytes(ByteSpan{m.mac.data(), m.mac.size()});
            return {};
        }
        case kAttrFingerprint: {
            const auto& f = std::get<Fingerprint>(v);
            w.write_be32(f.value);
            return {};
        }
        case kAttrErrorCode: {
            const auto& e = std::get<ErrorCode>(v);
            if (e.code < 300 || e.code > 699) {
                return Error{ErrorCategory::Invalid, 0, "ERROR-CODE outside 300-699"};
            }
            const std::uint8_t cls = static_cast<std::uint8_t>((e.code / 100) & 0x07);
            const std::uint8_t num = static_cast<std::uint8_t>(e.code % 100);
            w.write_u8(0x00);
            w.write_u8(0x00);
            w.write_u8(cls);
            w.write_u8(num);
            w.write_bytes(ByteSpan{
                byoio::core::as_byte(reinterpret_cast<const std::uint8_t*>(e.reason.data())),
                e.reason.size()});
            return {};
        }
        case kAttrPasswordAlgorithms: {
            const auto& pas = std::get<PwdAlgorithms>(v);
            for (const auto& a : pas.algs) {
                w.write_be16(a.algorithm);
                w.write_be16(static_cast<std::uint16_t>(a.parameters.size()));
                w.write_bytes(ByteSpan{a.parameters.data(), a.parameters.size()});
                // RFC 8489 §14.11: pad each entry's parameters to a 32-bit
                // boundary, with zero padding, "in the same manner as an
                // attribute". Entries start 4-aligned, so aligning the writer
                // aligns the entry.
                w.pad_to(4);
            }
            return {};
        }
        case kAttrPasswordAlgorithm: {
            // RFC 8489 §14.12: value = algorithm(2) + Algorithm Parameters
            // Length(2), which is 0: PwdAlgorithm carries no parameters.
            const auto& a = std::get<PwdAlgorithm>(v);
            w.write_be16(a.algorithm);
            w.write_be16(0);
            return {};
        }
        case kAttrUnknownAttributes: {
            const auto& u = std::get<UnknownAttrs>(v);
            for (auto t : u.types) w.write_be16(t);
            return {};
        }
        case kAttrPriority: {
            w.write_be32(std::get<Priority>(v).value);
            return {};
        }
        case kAttrUseCandidate: {
            return {};  // zero-length
        }
        case kAttrIceControlled:
        case kAttrIceControlling: {
            const std::uint64_t tie = type == kAttrIceControlled
                                          ? std::get<IceControlled>(v).tiebreaker
                                          : std::get<IceControlling>(v).tiebreaker;
            std::byte tmp[8];
            byoio::core::store_be64(byoio::core::as_u8(tmp), tie);
            w.write_bytes(ByteSpan{tmp, 8});
            return {};
        }
        default: {
            const auto& r = std::get<RawAttr>(v);
            w.write_bytes(ByteSpan{r.value.data(), r.value.size()});
            return {};
        }
    }
}

}  // namespace byoio::stun
