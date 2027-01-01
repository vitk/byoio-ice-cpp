// Test helpers that more than one test executable needs.
//
// Each of these used to be defined in every file that used it -- `unwrap`
// in ten files, `from_hex` in seven and in three spellings, one of which
// read no uppercase digit. One definition of each is here, in
// `byoio::test`. The per-area headers (turn_client_support.hpp,
// turn_server_support.hpp, ice_agent_support.hpp) include this one; a test
// file that needs nothing else includes it directly. Each is a template or
// says `inline`, because more than one translation unit includes the
// header.
//
// None of them has a test of its own; they are checked through the tests
// that use them, and breaking any one of them fails at least one
// executable.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/crypto/null_crypto.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/turn/attr.hpp"
#include "byoio/turn/codec.hpp"
#include "doctest.h"

namespace byoio::test {

// The checked encoders return result<T, Error>; every test-built message is
// known-small, so unwrap once here.
template <class T>
T unwrap(byoio::core::result<T, byoio::core::Error> r) {
    REQUIRE(r.has_value());
    return std::move(r.value());
}

// A hex digit's value; 0 for anything else, which is what from_hex() then
// reads there.
inline int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}

// "0011Aa" -> {0x00, 0x11, 0xaa}. A trailing odd digit is dropped.
inline byoio::core::Bytes from_hex(std::string_view h) {
    byoio::core::Bytes out;
    out.reserve(h.size() / 2);
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
        out.push_back(std::byte{static_cast<std::uint8_t>((hexval(h[i]) << 4) | hexval(h[i + 1]))});
    }
    return out;
}

// The reverse of from_hex(), in lower case.
inline std::string to_hex(byoio::core::ByteSpan b) {
    static const char* kDigits = "0123456789abcdef";
    std::string s;
    s.resize(b.size() * 2);
    const auto* u = byoio::core::as_u8(b.data());
    for (std::size_t i = 0; i < b.size(); ++i) {
        s[2 * i] = kDigits[u[i] >> 4];
        s[2 * i + 1] = kDigits[u[i] & 0x0F];
    }
    return s;
}

template <std::size_t N>
std::string to_hex(const std::array<std::byte, N>& a) {
    return to_hex(byoio::core::ByteSpan{a.data(), N});
}

// The transaction id of an encoded message, read with the STUN decoder,
// which accepts any well-formed frame.
inline byoio::stun::TxnId stun_txn_of(byoio::core::ByteSpan bytes) {
    auto r = byoio::stun::decode(bytes);
    REQUIRE(r);
    return r.value().txn_id;
}

// The same read with the TURN decoder: the STUN one, with the lengths of
// TURN's own attributes checked as well. For a message a TurnClient built
// the two agree; the TURN tests keep the stricter reading.
inline byoio::stun::TxnId turn_txn_of(byoio::core::ByteSpan bytes) {
    auto r = byoio::turn::decode(bytes);
    REQUIRE(r);
    return r.value().txn_id;
}

// Append MESSAGE-INTEGRITY, computed with byoio::crypto::NullCrypto, whose
// HMAC ignores its inputs and always returns zero bytes -- so any key
// "verifies". What a test relies on is that the attribute is *present*: a
// client with a key, or with a signed request, requires it on the responses
// to them (stun/client.hpp, turn/client.hpp) and discards the rest.
inline byoio::core::Bytes sign(byoio::core::Bytes enc) {
    byoio::crypto::NullCrypto crypto;
    (void)byoio::stun::add_message_integrity(enc, byoio::core::to_span(byoio::core::Bytes{}),
                                             crypto);
    return enc;
}

// Like sign(), with MESSAGE-INTEGRITY-SHA256 instead.
inline byoio::core::Bytes sign_sha256(byoio::core::Bytes enc) {
    byoio::crypto::NullCrypto crypto;
    (void)byoio::stun::add_message_integrity_sha256(enc, byoio::core::to_span(byoio::core::Bytes{}),
                                                    crypto);
    return enc;
}

// Build a TurnAttr holding a shared STUN AttrValue (delegation). Two-step
// construction avoids nested-variant brace-init ambiguity.
inline byoio::turn::TurnAttr shared_attr(std::uint16_t type, byoio::stun::AttrValue v) {
    byoio::turn::TurnAttr a;
    a.type = type;
    a.value = byoio::turn::TurnAttrValue(std::in_place_type<byoio::stun::AttrValue>, std::move(v));
    return a;
}

// ---- Password algorithms (RFC 8489 §9.2) ----
// For the server, client and nonce tests of the negotiation, which live in
// three executables.

// A PASSWORD-ALGORITHMS value out of algorithm numbers that take no
// parameters: pwd_list({kPwdAlgMd5}).
inline byoio::stun::PwdAlgorithms pwd_list(const std::vector<std::uint16_t>& algorithms) {
    byoio::stun::PwdAlgorithms out;
    for (const auto algorithm : algorithms) out.algs.push_back({algorithm, {}});
    return out;
}

// What a message says about password algorithms: PASSWORD-ALGORITHMS where
// `list` is set, PASSWORD-ALGORITHM where `algorithm` is. Either can be
// absent, which is what the shapes §9.2.4 refuses need.
struct AlgorithmPair {
    std::optional<byoio::stun::PwdAlgorithms> list;
    std::optional<std::uint16_t> algorithm;
};

// Put `pair` on a StunMessage or a TurnMessage as it stands.
template <class Msg>
void add_algorithm_pair(Msg& msg, const AlgorithmPair& pair) {
    if (pair.list) msg.attrs.push_back({byoio::stun::kAttrPasswordAlgorithms, *pair.list});
    if (pair.algorithm) {
        msg.attrs.push_back(
            {byoio::stun::kAttrPasswordAlgorithm, byoio::stun::PwdAlgorithm{*pair.algorithm}});
    }
}

// How many attributes of `type` the message carries.
template <class Msg>
std::size_t count_attr(const Msg& msg, std::uint16_t type) {
    std::size_t n = 0;
    for (const auto& a : msg.attrs) n += a.type == type;
    return n;
}

// The text of a StunMessage's first attribute of `type`, when it is a text
// one; the same for a TurnMessage below.
inline std::optional<std::string> text_of_attr(const byoio::stun::StunMessage& msg,
                                               std::uint16_t type) {
    for (const auto& a : msg.attrs) {
        if (a.type != type) continue;
        if (const auto* text = std::get_if<byoio::stun::TextAttr>(&a.value)) return text->s;
    }
    return std::nullopt;
}

inline std::optional<std::string> text_of_attr(const byoio::turn::TurnMessage& msg,
                                               std::uint16_t type) {
    for (const auto& a : msg.attrs) {
        if (a.type != type) continue;
        if (const auto* shared = std::get_if<byoio::stun::AttrValue>(&a.value)) {
            if (const auto* text = std::get_if<byoio::stun::TextAttr>(shared)) return text->s;
        }
    }
    return std::nullopt;
}

// Where the first attribute of `type` starts in an encoded message (its type
// field), or none when the message has no such attribute inside its body.
inline std::optional<std::size_t> attr_offset(const byoio::core::Bytes& bytes, std::uint16_t type) {
    const auto* raw = byoio::core::as_u8(bytes.data());
    const std::size_t body_end = byoio::core::kStunHeaderLen + byoio::core::load_be16(raw + 2);
    std::size_t at = byoio::core::kStunHeaderLen;
    while (at + 4 <= body_end) {
        const std::size_t len = byoio::core::load_be16(raw + at + 2);
        if (byoio::core::load_be16(raw + at) == type) return at;
        at += 4 + ((len + 3u) & ~std::size_t{3u});
    }
    return std::nullopt;
}

// The message again, with the family byte of its first address attribute of
// `type` set to `family`. The value of one is a reserved byte, then the family
// byte, the port and the address (RFC 8489 §14.1): the encoders write 0x01
// there for an IPv4 address, and no family byte other than 0x02 is defined.
// The case fails when there is no such attribute of eight bytes.
inline byoio::core::Bytes with_address_family(byoio::core::Bytes bytes, std::uint16_t type,
                                              std::uint8_t family) {
    const auto at = attr_offset(bytes, type);
    REQUIRE(at.has_value());
    REQUIRE(byoio::core::load_be16(byoio::core::as_u8(bytes.data()) + *at + 2) == 8);
    REQUIRE(bytes[*at + 5] == std::byte{0x01});
    bytes[*at + 5] = static_cast<std::byte>(family);
    return bytes;
}

// The message again, with its first attribute of `type` cut to `len` bytes of
// value, its padding kept and the header's length to match. The attribute is
// to be the last in the message, of eight bytes as the encoders write an
// address; the case fails otherwise.
inline byoio::core::Bytes with_value_cut(byoio::core::Bytes bytes, std::uint16_t type,
                                         std::size_t len) {
    const auto at = attr_offset(bytes, type);
    REQUIRE(at.has_value());
    auto* raw = byoio::core::as_u8(bytes.data());
    const std::size_t body_end = byoio::core::kStunHeaderLen + byoio::core::load_be16(raw + 2);
    REQUIRE(byoio::core::load_be16(raw + *at + 2) == 8);
    REQUIRE(*at + 4 + 8 == body_end);
    REQUIRE(len < 8);
    byoio::core::store_be16(raw + *at + 2, static_cast<std::uint16_t>(len));
    const std::size_t padded = (len + 3u) & ~std::size_t{3u};
    byoio::core::store_be16(
        raw + 2, static_cast<std::uint16_t>(*at + 4 + padded - byoio::core::kStunHeaderLen));
    bytes.resize(*at + 4 + padded);
    return bytes;
}

}  // namespace byoio::test
