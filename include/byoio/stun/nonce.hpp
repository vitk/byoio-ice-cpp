// Stateless, source-bound long-term-auth nonces. No per-client challenge cache.
#pragma once
#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <variant>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/stun/txn_id.hpp"

namespace byoio::stun {
namespace detail {
// Unpadded base64url (RFC 4648 §5, '-_' alphabet). The 71-byte nonce body
// hex-encodes to 142 characters, 149 with the "byoio1:" prefix -- over NONCE's
// "MUST be fewer than 128 characters" budget (RFC 8489 §14.10) -- but to 95
// in base64url, so the whole prefixed token stays at 102.
inline std::string base64url_encode(core::ByteSpan in) {
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((in.size() + 2) / 3 * 4);
    for (std::size_t i = 0; i < in.size(); i += 3) {
        const std::uint32_t b0 = std::to_integer<unsigned>(in[i]);
        const std::uint32_t b1 = i + 1 < in.size() ? std::to_integer<unsigned>(in[i + 1]) : 0;
        const std::uint32_t b2 = i + 2 < in.size() ? std::to_integer<unsigned>(in[i + 2]) : 0;
        const std::uint32_t v = (b0 << 16) | (b1 << 8) | b2;
        out += alphabet[(v >> 18) & 63];
        out += alphabet[(v >> 12) & 63];
        if (i + 1 < in.size()) out += alphabet[(v >> 6) & 63];
        if (i + 2 < in.size()) out += alphabet[v & 63];
    }
    return out;
}
inline bool base64url_decode(std::string_view in, core::Bytes& out) {
    auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    };
    out.clear();
    if (in.size() % 4 == 1) return false;
    for (std::size_t i = 0; i < in.size(); i += 4) {
        const auto v0 = value(in[i]);
        const auto v1 = value(in[i + 1]);
        const bool has2 = i + 2 < in.size(), has3 = i + 3 < in.size();
        const auto v2 = has2 ? value(in[i + 2]) : 0;
        const auto v3 = has3 ? value(in[i + 3]) : 0;
        if (v0 < 0 || v1 < 0 || (has2 && v2 < 0) || (has3 && v3 < 0)) return false;
        out.push_back(std::byte((v0 << 2) | (v1 >> 4)));
        if (has2) out.push_back(std::byte(((v1 & 15) << 4) | (v2 >> 2)));
        if (has3) out.push_back(std::byte(((v2 & 3) << 6) | v3));
    }
    return true;
}
}  // namespace detail

template <class CP>
class ServerNonces {
public:
    // The HMAC key that makes issued nonces unforgeable is drawn from the
    // provider's CSPRNG at construction. There is no default constructor:
    // a nonce validator with no provider would have no secure way to seed
    // its secret, and a weak secret here would let a client mint valid
    // nonces for any source address. The constructing server MUST pass its
    // crypto member (by const reference -- nothing here mutates it), which must be declared BEFORE
    // this object (members initialize in declaration order -- passing a not-yet-constructed
    // provider compiles and silently yields a predictable secret).
    explicit ServerNonces(const CP& crypto) {
        // One direct draw of a full 32 bytes: the HMAC-SHA256 key size. (An
        // earlier version assembled 24 bytes out of two 12-byte transaction
        // IDs, which worked but coupled the secret's size to the txn-id
        // length.) The secret is never serialized -- only ever used as the
        // HMAC key -- so its length is free to match the primitive.
        crypto.random_bytes(core::MutByteSpan{secret_.data(), secret_.size()});
    }
    std::string issue(const core::TransportAddress& source, TimePoint now, const CP& crypto) const {
        core::Bytes body(39);
        const auto expires =
            std::chrono::floor<std::chrono::seconds>(now.time_since_epoch()).count() + 3600;
        for (std::size_t i = 0; i < 8; ++i)
            body[i] = std::byte(static_cast<std::uint64_t>(expires) >> (56 - i * 8));
        write_source(body, source);
        const auto salt = random_txn_id(crypto);
        std::copy(salt.begin(), salt.end(), body.begin() + 27);
        const auto mac = crypto.hmac_sha256(core::ByteSpan{secret_}, core::to_span(body));
        body.insert(body.end(), mac.begin(), mac.end());
        return "byoio1:" + detail::base64url_encode(core::to_span(body));
    }
    bool valid(std::string_view token, const core::TransportAddress& source, TimePoint now,
               const CP& crypto) const {
        if (!token.starts_with("byoio1:")) return false;
        core::Bytes bytes;
        if (!detail::base64url_decode(token.substr(7), bytes) || bytes.size() != 71) return false;
        core::Bytes expected(39);
        write_source(expected, source);
        if (!std::equal(bytes.begin() + 8, bytes.begin() + 27, expected.begin() + 8)) return false;
        std::uint64_t expires = 0;
        for (std::size_t i = 0; i < 8; ++i)
            expires = (expires << 8) | std::to_integer<unsigned>(bytes[i]);
        const auto seconds =
            std::chrono::floor<std::chrono::seconds>(now.time_since_epoch()).count();
        if (std::bit_cast<std::int64_t>(expires) <= seconds) return false;
        const auto mac =
            crypto.hmac_sha256(core::ByteSpan{secret_}, core::to_span(bytes).first(39));
        // The token's MAC is an auth tag: compare in constant time (shared
        // helper -- this was the one site that already did, by hand).
        return fixed_time_equal(mac.data(), bytes.data() + 39, mac.size());
    }

private:
    static void write_source(core::Bytes& out, const core::TransportAddress& source) {
        out[8] = std::byte(static_cast<unsigned>(source.family));
        if (source.family == core::Family::IPv4) {
            const auto& ip = std::get<core::Ipv4>(source.ip).octets;
            for (std::size_t i = 0; i < ip.size(); ++i) out[9 + i] = std::byte(ip[i]);
        } else {
            const auto& ip = std::get<core::Ipv6>(source.ip).octets;
            for (std::size_t i = 0; i < ip.size(); ++i) out[9 + i] = std::byte(ip[i]);
        }
        out[25] = std::byte(source.port >> 8);
        out[26] = std::byte(source.port & 255);
    }
    std::array<std::byte, 32> secret_{};  // HMAC-SHA256 key
};
}  // namespace byoio::stun
