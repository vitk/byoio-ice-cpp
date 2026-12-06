// byoio::turn — TURN attribute types, value structs, and the discriminated TurnAttr.
//
// TURN (RFC 8656) is a STUN extension: most TURN messages are STUN-formatted, and TURN
// reuses STUN's shared attributes (USERNAME, REALM, NONCE, MESSAGE-INTEGRITY, etc.).
// TURN-specific attributes decode into the typed payloads below; shared attributes delegate
// to byoio::stun::decode_attr_value and are held as a byoio::stun::AttrValue inside
// TurnAttrValue, so the TURN codec does not duplicate the STUN value parsers.
//
// XOR-PEER-ADDRESS and XOR-RELAYED-ADDRESS share the XOR-MAPPED-ADDRESS encoding
// (RFC 8489 §14.2): port XOR magic-cookie-hi16, address XOR cookie (v4) or
// cookie||txn-id (v6).  The decoded (un-XORed) TransportAddress is stored.
#pragma once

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
#include "byoio/stun/attr.hpp"

namespace byoio::turn {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Cursor;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::kMagicCookie;
using byoio::core::result;
using byoio::core::TransportAddress;
using byoio::core::Writer;

// ---- IANA attribute type values (RFC 8656 §18) ----
inline constexpr std::uint16_t kAttrChannelNumber = 0x000C;
inline constexpr std::uint16_t kAttrLifetime = 0x000D;
inline constexpr std::uint16_t kAttrXorPeerAddress = 0x0012;
inline constexpr std::uint16_t kAttrData = 0x0013;
inline constexpr std::uint16_t kAttrXorRelayedAddress = 0x0016;
inline constexpr std::uint16_t kAttrRequestedAddressFamily = 0x0017;
inline constexpr std::uint16_t kAttrEvenPort = 0x0018;
inline constexpr std::uint16_t kAttrRequestedTransport = 0x0019;
inline constexpr std::uint16_t kAttrDontFragment = 0x001A;
inline constexpr std::uint16_t kAttrReservationToken = 0x0022;
inline constexpr std::uint16_t kAttrConnectionId = 0x002A;  // RFC 6062
inline constexpr std::uint16_t kAttrAdditionalAddressFamily = 0x8000;
inline constexpr std::uint16_t kAttrAddressErrorCode = 0x8001;
inline constexpr std::uint16_t kAttrIcmp = 0x8004;

// Address family byte values (RFC 8656 §18.6).
inline constexpr std::uint8_t kFamilyIpv4 = 0x01;
inline constexpr std::uint8_t kFamilyIpv6 = 0x02;

// TURN channel-number range (RFC 8656 §12.4 / IANA).
inline constexpr std::uint16_t kChannelMin = 0x4000;
inline constexpr std::uint16_t kChannelMax = 0x4FFF;

// IP protocol numbers used with REQUESTED-TRANSPORT.
inline constexpr std::uint8_t kProtoUdp = 17;

// ---- TURN error response codes (RFC 8656 §19) ----
// Used in the ERROR-CODE (RFC 8489 §14.8) and ADDRESS-ERROR-CODE attributes.
inline constexpr std::uint16_t kErrForbidden = 403;
inline constexpr std::uint16_t kErrAllocationMismatch = 437;
inline constexpr std::uint16_t kErrAddressFamilyNotSupported = 440;
inline constexpr std::uint16_t kErrWrongCredentials = 441;
inline constexpr std::uint16_t kErrUnsupportedTransportProtocol = 442;
inline constexpr std::uint16_t kErrPeerAddressFamilyMismatch = 443;
inline constexpr std::uint16_t kErrAllocationQuotaReached = 486;
inline constexpr std::uint16_t kErrInsufficientCapacity = 508;

// ---- TURN-specific value structs ----

// CHANNEL-NUMBER (§18.1): channel(2) + RFFU(2, must be 0).
struct ChannelNumber {
    std::uint16_t channel = 0;
    bool operator==(const ChannelNumber&) const = default;
};

// LIFETIME (§18.2): time in seconds (u32 BE).
struct Lifetime {
    std::uint32_t seconds = 0;
    bool operator==(const Lifetime&) const = default;
};

// XOR-PEER-ADDRESS (§18.3): decoded peer transport address.
struct XorPeerAddress {
    TransportAddress addr;
    bool operator==(const XorPeerAddress&) const = default;
};

// DATA (§18.4): application data.
struct Data {
    Bytes data;
    bool operator==(const Data&) const = default;
};

// XOR-RELAYED-ADDRESS (§18.5): decoded relayed transport address.
struct XorRelayedAddress {
    TransportAddress addr;
    bool operator==(const XorRelayedAddress&) const = default;
};

// REQUESTED-ADDRESS-FAMILY (§18.6): family(1) + reserved(3).
struct RequestedAddressFamily {
    std::uint8_t family = 0;  // 0x01 IPv4, 0x02 IPv6
    bool operator==(const RequestedAddressFamily&) const = default;
};

// ADDITIONAL-ADDRESS-FAMILY (§18.11): same 4-byte layout as REQUESTED-ADDRESS-FAMILY.
struct AdditionalAddressFamily {
    std::uint8_t family = 0;
    bool operator==(const AdditionalAddressFamily&) const = default;
};

// EVEN-PORT (§18.7): 1 byte = R bit (high bit) + reserved(7).
struct EvenPort {
    bool reserve = false;
    bool operator==(const EvenPort&) const = default;
};

// REQUESTED-TRANSPORT (§18.8): protocol(1) + reserved(3).
struct RequestedTransport {
    std::uint8_t protocol = 0;  // 17 = UDP
    bool operator==(const RequestedTransport&) const = default;
};

// DONT-FRAGMENT (§18.9): 0-byte presence flag.
struct DontFragment {
    bool operator==(const DontFragment&) const = default;
};

// RESERVATION-TOKEN (§18.10): 8-byte token (u64 BE).
struct ReservationToken {
    std::uint64_t token = 0;
    bool operator==(const ReservationToken&) const = default;
};

// ADDRESS-ERROR-CODE (§18.12): family(1) + reserved(1) + class&0x07(1) + number(1) + reason(var).
struct AddressErrorCode {
    std::uint8_t family = 0;
    std::uint16_t code = 0;  // class*100 + number
    std::string reason;
    bool operator==(const AddressErrorCode&) const = default;
};

// ICMP (§18.13): type(1) + code(1) + reserved(2) + original-ICMP-data(var).
struct Icmp {
    std::uint8_t type = 0;
    std::uint8_t code = 0;
    Bytes data;
    bool operator==(const Icmp&) const = default;
};

// CONNECTION-ID (RFC 6062): 4-byte id (u32 BE).
struct ConnectionId {
    std::uint32_t id = 0;
    bool operator==(const ConnectionId&) const = default;
};

// A TURN attribute value is either a shared STUN attribute (held as the
// byoio::stun::AttrValue it parsed into) or a TURN-specific payload.
using TurnAttrValue =
    std::variant<byoio::stun::AttrValue,  // shared STUN attributes (delegation)
                 ChannelNumber, Lifetime, XorPeerAddress, Data, XorRelayedAddress,
                 RequestedAddressFamily, AdditionalAddressFamily, EvenPort, RequestedTransport,
                 DontFragment, ReservationToken, AddressErrorCode, Icmp, ConnectionId>;

struct TurnAttr {
    std::uint16_t type = 0;
    TurnAttrValue value{byoio::stun::RawAttr{}};

    bool operator==(const TurnAttr&) const = default;
};

// ---- value decode/encode (operating on the value bytes, no TLV header) ----

inline result<TurnAttrValue, Error> decode_turn_attr_value(std::uint16_t type, ByteSpan val,
                                                           const byoio::stun::TxnId& txn) {
    Cursor c{val};
    switch (type) {
        case kAttrChannelNumber: {
            if (val.size() != 4) {
                return Error{ErrorCategory::Parse, 0, "CHANNEL-NUMBER must be 4 bytes"};
            }
            return ChannelNumber{byoio::core::load_be16(byoio::core::as_u8(val.data()))};
        }
        case kAttrLifetime: {
            if (val.size() != 4) {
                return Error{ErrorCategory::Parse, 0, "LIFETIME must be 4 bytes"};
            }
            return Lifetime{byoio::core::load_be32(byoio::core::as_u8(val.data()))};
        }
        case kAttrXorPeerAddress: {
            auto r = byoio::core::read_xor_address_value(c, kMagicCookie,
                                                         ByteSpan{txn.data(), txn.size()});
            if (!r) return r.error();
            return XorPeerAddress{r.value()};
        }
        case kAttrData: {
            return Data{Bytes{val.begin(), val.end()}};
        }
        case kAttrXorRelayedAddress: {
            auto r = byoio::core::read_xor_address_value(c, kMagicCookie,
                                                         ByteSpan{txn.data(), txn.size()});
            if (!r) return r.error();
            return XorRelayedAddress{r.value()};
        }
        case kAttrRequestedAddressFamily: {
            if (val.size() != 4) {
                return Error{ErrorCategory::Parse, 0, "REQUESTED-ADDRESS-FAMILY must be 4 bytes"};
            }
            return RequestedAddressFamily{byoio::core::as_u8(val.data())[0]};
        }
        case kAttrAdditionalAddressFamily: {
            if (val.size() != 4) {
                return Error{ErrorCategory::Parse, 0, "ADDITIONAL-ADDRESS-FAMILY must be 4 bytes"};
            }
            return AdditionalAddressFamily{byoio::core::as_u8(val.data())[0]};
        }
        case kAttrEvenPort: {
            if (val.size() != 1) {
                return Error{ErrorCategory::Parse, 0, "EVEN-PORT must be 1 byte"};
            }
            return EvenPort{(byoio::core::as_u8(val.data())[0] & 0x80u) != 0};
        }
        case kAttrRequestedTransport: {
            if (val.size() != 4) {
                return Error{ErrorCategory::Parse, 0, "REQUESTED-TRANSPORT must be 4 bytes"};
            }
            return RequestedTransport{byoio::core::as_u8(val.data())[0]};
        }
        case kAttrDontFragment: {
            if (val.size() != 0) {
                return Error{ErrorCategory::Parse, 0, "DONT-FRAGMENT must be 0 bytes"};
            }
            return DontFragment{};
        }
        case kAttrReservationToken: {
            if (val.size() != 8) {
                return Error{ErrorCategory::Parse, 0, "RESERVATION-TOKEN must be 8 bytes"};
            }
            return ReservationToken{byoio::core::load_be64(byoio::core::as_u8(val.data()))};
        }
        case kAttrConnectionId: {
            if (val.size() != 4) {
                return Error{ErrorCategory::Parse, 0, "CONNECTION-ID must be 4 bytes"};
            }
            return ConnectionId{byoio::core::load_be32(byoio::core::as_u8(val.data()))};
        }
        case kAttrAddressErrorCode: {
            if (val.size() < 4) {
                return Error{ErrorCategory::Parse, 0, "ADDRESS-ERROR-CODE too short"};
            }
            const auto* p = byoio::core::as_u8(val.data());
            AddressErrorCode a;
            a.family = p[0];
            const std::uint8_t cls = static_cast<std::uint8_t>(p[2] & 0x07u);
            const std::uint8_t num = p[3];
            // RFC 8656 §18.12 defines Class and Number as RFC 8489 §14.8
            // does: class 3-6, number 0-99, the rule ERROR-CODE is held to.
            if (cls < 3 || cls > 6 || num > 99) {
                return Error{ErrorCategory::Parse, 0, "ADDRESS-ERROR-CODE out of range"};
            }
            a.code = static_cast<std::uint16_t>(cls) * 100 + num;
            a.reason.resize(val.size() - 4);
            for (std::size_t i = 0; i < a.reason.size(); ++i) {
                a.reason[i] = static_cast<char>(p[4 + i]);
            }
            return a;
        }
        case kAttrIcmp: {
            // RFC 8656 §18.13: Reserved(2) + ICMP Type(1) + ICMP Code(1) + Error Data(var).
            if (val.size() < 4) {
                return Error{ErrorCategory::Parse, 0, "ICMP attribute too short"};
            }
            const auto* p = byoio::core::as_u8(val.data());
            Icmp ic;
            ic.type = p[2];
            ic.code = p[3];
            ic.data.assign(val.begin() + 4, val.end());
            return ic;
        }
        default: {
            auto av = byoio::stun::decode_attr_value(type, val, txn);
            if (!av) return av.error();
            return TurnAttrValue{std::move(av.value())};
        }
    }
}

inline result<void, Error> encode_turn_attr_value(Writer& w, std::uint16_t type,
                                                  const TurnAttrValue& v,
                                                  const byoio::stun::TxnId& txn) {
    switch (type) {
        case kAttrChannelNumber: {
            const auto& a = std::get<ChannelNumber>(v);
            w.write_be16(a.channel);
            w.write_be16(0);  // RFFU
            return {};
        }
        case kAttrLifetime: {
            w.write_be32(std::get<Lifetime>(v).seconds);
            return {};
        }
        case kAttrXorPeerAddress: {
            const auto& a = std::get<XorPeerAddress>(v);
            return byoio::core::write_xor_address_value(w, a.addr, kMagicCookie,
                                                        ByteSpan{txn.data(), txn.size()});
        }
        case kAttrData: {
            const auto& d = std::get<Data>(v);
            w.write_bytes(ByteSpan{d.data.data(), d.data.size()});
            return {};
        }
        case kAttrXorRelayedAddress: {
            const auto& a = std::get<XorRelayedAddress>(v);
            return byoio::core::write_xor_address_value(w, a.addr, kMagicCookie,
                                                        ByteSpan{txn.data(), txn.size()});
        }
        case kAttrRequestedAddressFamily: {
            const auto& a = std::get<RequestedAddressFamily>(v);
            w.write_u8(a.family);
            w.write_be16(0);
            w.write_u8(0);
            return {};
        }
        case kAttrAdditionalAddressFamily: {
            const auto& a = std::get<AdditionalAddressFamily>(v);
            w.write_u8(a.family);
            w.write_be16(0);
            w.write_u8(0);
            return {};
        }
        case kAttrEvenPort: {
            const auto& a = std::get<EvenPort>(v);
            w.write_u8(a.reserve ? 0x80u : 0x00u);
            return {};
        }
        case kAttrRequestedTransport: {
            const auto& a = std::get<RequestedTransport>(v);
            w.write_u8(a.protocol);
            w.write_be16(0);
            w.write_u8(0);
            return {};
        }
        case kAttrDontFragment: {
            return {};  // 0-byte value
        }
        case kAttrReservationToken: {
            const auto tok = std::get<ReservationToken>(v).token;
            std::byte tmp[8];
            byoio::core::store_be32(byoio::core::as_u8(tmp), static_cast<std::uint32_t>(tok >> 32));
            byoio::core::store_be32(byoio::core::as_u8(tmp) + 4, static_cast<std::uint32_t>(tok));
            w.write_bytes(ByteSpan{tmp, 8});
            return {};
        }
        case kAttrConnectionId: {
            w.write_be32(std::get<ConnectionId>(v).id);
            return {};
        }
        case kAttrAddressErrorCode: {
            const auto& a = std::get<AddressErrorCode>(v);
            // The same bound as ERROR-CODE's encoder.
            if (a.code < 300 || a.code > 699) {
                return Error{ErrorCategory::Invalid, 0, "ADDRESS-ERROR-CODE outside 300-699"};
            }
            const std::uint8_t cls = static_cast<std::uint8_t>((a.code / 100) & 0x07);
            const std::uint8_t num = static_cast<std::uint8_t>(a.code % 100);
            w.write_u8(a.family);
            w.write_u8(0x00);
            w.write_u8(cls);
            w.write_u8(num);
            w.write_bytes(ByteSpan{
                byoio::core::as_byte(reinterpret_cast<const std::uint8_t*>(a.reason.data())),
                a.reason.size()});
            return {};
        }
        case kAttrIcmp: {
            // RFC 8656 §18.13: Reserved(2) + ICMP Type(1) + ICMP Code(1) + Error Data(var).
            const auto& a = std::get<Icmp>(v);
            w.write_be16(0);  // Reserved
            w.write_u8(a.type);
            w.write_u8(a.code);
            w.write_bytes(ByteSpan{a.data.data(), a.data.size()});
            return {};
        }
        default: {
            const auto* sv = std::get_if<byoio::stun::AttrValue>(&v);
            if (!sv) {
                return Error{ErrorCategory::Invalid, 0, "TURN attr type/shared value mismatch"};
            }
            return byoio::stun::encode_attr_value(w, type, *sv, txn);
        }
    }
}

}  // namespace byoio::turn
