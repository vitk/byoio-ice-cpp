// byoio::core — transport address (IP+port) and MAPPED-ADDRESS / XOR-MAPPED-ADDRESS
// value codecs shared by STUN and TURN.
//
// The XOR variant XORs the port with the high 16 bits of the magic cookie and
// the address with the cookie (IPv4) or cookie||transaction-id (IPv6), per
// RFC 8489 §14.2.  XOR is involutive, so encode and decode share one routine.
#pragma once

#include <algorithm>
#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <variant>

#include "byoio/core/bytes.hpp"
#include "byoio/core/cursor.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/ints.hpp"
#include "byoio/core/result.hpp"

namespace byoio::core {

enum class Family : std::uint8_t { IPv4 = 0x01, IPv6 = 0x02 };

struct Ipv4 {
    std::array<std::uint8_t, 4> octets{};
    bool operator==(const Ipv4&) const = default;
    std::strong_ordering operator<=>(const Ipv4&) const = default;
};

struct Ipv6 {
    std::array<std::uint8_t, 16> octets{};
    // IPv6 zone index for link-local addresses (sin6_scope_id). Purely
    // local: never encoded on the wire (MAPPED-/XOR-MAPPED-ADDRESS carry
    // addresses only), but without it a link-local address learned from
    // recvfrom() cannot be sent back to (scope 0 is unroutable on Linux).
    std::uint32_t scope_id = 0;
    bool operator==(const Ipv6&) const = default;
    std::strong_ordering operator<=>(const Ipv6&) const = default;
};

struct TransportAddress {
    Family family{Family::IPv4};
    std::variant<Ipv4, Ipv6> ip;
    std::uint16_t port = 0;

    static TransportAddress ipv4(std::array<std::uint8_t, 4> oct, std::uint16_t p) {
        TransportAddress a;
        a.family = Family::IPv4;
        a.ip = Ipv4{oct};
        a.port = p;
        return a;
    }
    static TransportAddress ipv6(std::array<std::uint8_t, 16> oct, std::uint16_t p) {
        TransportAddress a;
        a.family = Family::IPv6;
        a.ip = Ipv6{oct};
        a.port = p;
        return a;
    }

    bool operator==(const TransportAddress&) const = default;
    // Strong ordering so TransportAddress can be a std::map key (permissions are keyed
    // by peer address).  spaceship generates ==, !=, <, <=, >, >= automatically.
    friend std::strong_ordering operator<=>(const TransportAddress& a,
                                            const TransportAddress& b) noexcept {
        if (auto c = static_cast<int>(a.family) <=> static_cast<int>(b.family); c != 0) return c;
        if (a.family == Family::IPv4) {
            // std::get_if (no-throw) rather than std::get (throws
            // bad_variant_access): the family/ip invariant is maintained by the
            // static factories, but get_if keeps operator<=> genuinely
            // exception-free (clang-tidy bugprone-exception-escape).
            const auto* x = std::get_if<Ipv4>(&a.ip);
            const auto* y = std::get_if<Ipv4>(&b.ip);
            if (x != nullptr && y != nullptr) {
                if (auto c = *x <=> *y; c != 0) return c;
            }
        } else {
            const auto* x = std::get_if<Ipv6>(&a.ip);
            const auto* y = std::get_if<Ipv6>(&b.ip);
            if (x != nullptr && y != nullptr) {
                if (auto c = *x <=> *y; c != 0) return c;
            }
        }
        return a.port <=> b.port;
    }
};

// MAPPED-ADDRESS family byte values (RFC 8489 §14.1).
inline constexpr std::uint8_t kFamilyByteIPv4 = 0x01;
inline constexpr std::uint8_t kFamilyByteIPv6 = 0x02;

// Whether a family byte is one an address is read from: RFC 8489 §14.1
// defines these two and no other.
[[nodiscard]] inline bool is_supported_family_byte(std::uint8_t family) noexcept {
    return family == kFamilyByteIPv4 || family == kFamilyByteIPv6;
}

// Whether the value of a MAPPED-ADDRESS-style attribute names a family no
// reader of this library reads: its family byte (the second byte: a reserved
// byte comes first) is neither IPv4's nor IPv6's. A value too short to have a
// family byte is not judged here; it is a truncated attribute, which
// read_address_value() refuses.
[[nodiscard]] inline bool names_unsupported_address_family(ByteSpan value) noexcept {
    return value.size() >= 2 && !is_supported_family_byte(as_u8(value.data())[1]);
}

// Write the MAPPED-ADDRESS-style attribute value (reserved+family+port+addr),
// without XOR.  The caller is responsible for any 4-byte attribute padding.
inline result<void, Error> write_address_value(Writer& w, const TransportAddress& a) {
    if (a.family == Family::IPv4) {
        if (!std::holds_alternative<Ipv4>(a.ip)) {
            return Error{ErrorCategory::Invalid, 0, "ipv4 family with non-ipv4 ip"};
        }
        w.write_u8(0x00);
        w.write_u8(kFamilyByteIPv4);
        w.write_be16(a.port);
        const auto& ip = std::get<Ipv4>(a.ip);
        w.write_bytes(ByteSpan{as_byte(ip.octets.data()), ip.octets.size()});
        return {};
    }
    if (a.family == Family::IPv6) {
        if (!std::holds_alternative<Ipv6>(a.ip)) {
            return Error{ErrorCategory::Invalid, 0, "ipv6 family with non-ipv6 ip"};
        }
        w.write_u8(0x00);
        w.write_u8(kFamilyByteIPv6);
        w.write_be16(a.port);
        const auto& ip = std::get<Ipv6>(a.ip);
        w.write_bytes(ByteSpan{as_byte(ip.octets.data()), ip.octets.size()});
        return {};
    }
    return Error{ErrorCategory::Invalid, 0, "unknown address family"};
}

// Read a MAPPED-ADDRESS-style attribute value.
inline result<TransportAddress, Error> read_address_value(Cursor& c) {
    auto reserved = c.read_u8();
    if (!reserved) return reserved.error();
    auto fam = c.read_u8();
    if (!fam) return fam.error();
    auto port = c.read_be16();
    if (!port) return port.error();

    TransportAddress a;
    a.port = port.value();
    if (fam.value() == kFamilyByteIPv4) {
        auto sp = c.read_span(4);
        if (!sp) return sp.error();
        a.family = Family::IPv4;
        Ipv4 ip;
        const auto* src = as_u8(sp.value().data());
        std::copy(src, src + 4, ip.octets.begin());
        a.ip = ip;
        return a;
    }
    if (fam.value() == kFamilyByteIPv6) {
        auto sp = c.read_span(16);
        if (!sp) return sp.error();
        a.family = Family::IPv6;
        Ipv6 ip;
        const auto* src = as_u8(sp.value().data());
        std::copy(src, src + 16, ip.octets.begin());
        a.ip = ip;
        return a;
    }
    return Error{ErrorCategory::Parse, 0, "unknown address family byte"};
}

// XOR the port and address in place using the STUN magic cookie (and the
// transaction id for IPv6).  Involutive: same routine for encode and decode.
inline void xor_in_place(TransportAddress& a, std::uint32_t magic, ByteSpan txn_id) {
    a.port ^= static_cast<std::uint16_t>(magic >> 16);
    if (a.family == Family::IPv4) {
        auto& ip = std::get<Ipv4>(a.ip);
        std::uint8_t mb[4];
        store_be32(mb, magic);
        for (std::size_t i = 0; i < 4; ++i) {
            ip.octets[i] = static_cast<std::uint8_t>(ip.octets[i] ^ mb[i]);
        }
    } else {
        auto& ip = std::get<Ipv6>(a.ip);
        std::uint8_t key[16]{};
        store_be32(key, magic);
        const auto* t = as_u8(txn_id.data());
        const std::size_t tn = txn_id.size() < 12 ? txn_id.size() : 12;
        for (std::size_t i = 0; i < tn; ++i) key[4 + i] = t[i];
        for (std::size_t i = 0; i < 16; ++i) {
            ip.octets[i] = static_cast<std::uint8_t>(ip.octets[i] ^ key[i]);
        }
    }
}

inline result<void, Error> write_xor_address_value(Writer& w, const TransportAddress& a,
                                                   std::uint32_t magic, ByteSpan txn_id) {
    TransportAddress x = a;
    xor_in_place(x, magic, txn_id);
    return write_address_value(w, x);
}

inline result<TransportAddress, Error> read_xor_address_value(Cursor& c, std::uint32_t magic,
                                                              ByteSpan txn_id) {
    auto r = read_address_value(c);
    if (!r) return r.error();
    xor_in_place(r.value(), magic, txn_id);
    return r;
}

}  // namespace byoio::core
