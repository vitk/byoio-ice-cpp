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
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/stun/txn_id.hpp"

namespace byoio::stun {
namespace detail {
// Unpadded base64url (RFC 4648 §5, '-_' alphabet). The nonce body is 72 to 84
// bytes -- expiry, source, a count, the offered password algorithms, a salt
// and a 32-byte MAC -- which is 96 to 112 characters here; with the
// 13-character nonce cookie in front (RFC 8489 §9.2) a token is 109 to 125
// characters, inside NONCE's "MUST be fewer than 128 characters" budget
// (RFC 8489 §14.10).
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
    // A nonce for `source` that expires an hour after `now`, remembering the
    // password algorithms the server offers in `offered`: a request under it
    // has to carry that list back (RFC 8489 §9.2.4). The nonce cookie in
    // front announces the feature when there is a list (§9.2), and announces
    // nothing when there is none. A token an earlier release issued ("byoio1:"
    // and no cookie) is not one of these, and so is stale.
    std::string issue(const core::TransportAddress& source, TimePoint now, const CP& crypto,
                      const std::vector<std::uint16_t>& offered = {}) const {
        const std::size_t count = std::min(offered.size(), kMaxOfferedPasswordAlgorithms);
        core::Bytes body(39 + 1 + 2 * count);
        const auto expires =
            std::chrono::floor<std::chrono::seconds>(now.time_since_epoch()).count() + 3600;
        for (std::size_t i = 0; i < 8; ++i)
            body[i] = std::byte(static_cast<std::uint64_t>(expires) >> (56 - i * 8));
        write_source(body, source);
        body[27] = std::byte(count);
        for (std::size_t i = 0; i < count; ++i) {
            body[28 + 2 * i] = std::byte(offered[i] >> 8);
            body[29 + 2 * i] = std::byte(offered[i] & 255);
        }
        const auto salt = random_txn_id(crypto);
        std::copy(salt.begin(), salt.end(), body.begin() + 28 + 2 * count);
        // The cookie says what the body holds, so it is under the MAC too.
        const std::string cookie = nonce_cookie(features_of(count));
        core::Bytes signed_part;
        const auto cookie_bytes = detail::to_span(cookie);
        signed_part.assign(cookie_bytes.begin(), cookie_bytes.end());
        signed_part.insert(signed_part.end(), body.begin(), body.end());
        const auto mac = crypto.hmac_sha256(core::ByteSpan{secret_}, core::to_span(signed_part));
        body.insert(body.end(), mac.begin(), mac.end());
        return cookie + detail::base64url_encode(core::to_span(body));
    }
    // The password algorithms a token was issued with, when it is one of this
    // server's: whoever it was issued for, and whether or not it has expired.
    [[nodiscard]] std::optional<std::vector<std::uint16_t>> issued_with(std::string_view token,
                                                                        const CP& crypto) const {
        core::Bytes bytes;
        if (!parse(token, crypto, bytes)) return std::nullopt;
        std::vector<std::uint16_t> offered;
        read_offered(bytes, offered);
        return offered;
    }
    // Whether `token` is one of this server's nonces for `source`, still
    // valid at `now`; and then which password algorithms it was issued with,
    // in `offered`.
    bool valid(std::string_view token, const core::TransportAddress& source, TimePoint now,
               const CP& crypto, std::vector<std::uint16_t>& offered) const {
        offered.clear();
        core::Bytes bytes;
        if (!parse(token, crypto, bytes)) return false;
        core::Bytes expected(39);
        write_source(expected, source);
        if (!std::equal(bytes.begin() + 8, bytes.begin() + 27, expected.begin() + 8)) return false;
        std::uint64_t expires = 0;
        for (std::size_t i = 0; i < 8; ++i)
            expires = (expires << 8) | std::to_integer<unsigned>(bytes[i]);
        const auto seconds =
            std::chrono::floor<std::chrono::seconds>(now.time_since_epoch()).count();
        if (std::bit_cast<std::int64_t>(expires) <= seconds) return false;
        read_offered(bytes, offered);
        return true;
    }
    bool valid(std::string_view token, const core::TransportAddress& source, TimePoint now,
               const CP& crypto) const {
        std::vector<std::uint16_t> offered;
        return valid(token, source, now, crypto, offered);
    }

private:
    // Whether `token` is one of this server's, by its shape and its MAC. Says
    // nothing about which source it was issued for or whether it has expired.
    bool parse(std::string_view token, const CP& crypto, core::Bytes& bytes) const {
        if (!token.starts_with(kNonceCookie)) return false;
        const auto features = detail::unbase64_3(token.substr(kNonceCookie.size(), 4));
        if (!features) return false;
        if (!detail::base64url_decode(token.substr(kNonceCookie.size() + 4), bytes) ||
            bytes.size() < 39 + 1 + 32)
            return false;
        const std::size_t count = std::to_integer<unsigned>(bytes[27]);
        if (count > kMaxOfferedPasswordAlgorithms || bytes.size() != 39 + 1 + 2 * count + 32)
            return false;
        // The cookie says what the body holds, so it is under the MAC too.
        core::Bytes signed_part;
        const auto cookie = detail::to_span(token.substr(0, kNonceCookie.size() + 4));
        signed_part.assign(cookie.begin(), cookie.end());
        signed_part.insert(signed_part.end(), bytes.begin(), bytes.end() - 32);
        const auto mac = crypto.hmac_sha256(core::ByteSpan{secret_}, core::to_span(signed_part));
        // The token's MAC is an auth tag: compare in constant time (shared
        // helper -- this was the one site that already did, by hand).
        if (!fixed_time_equal(mac.data(), bytes.data() + bytes.size() - 32, mac.size()))
            return false;
        // The cookie announces password algorithms exactly when there is a list.
        return (((*features)[0] & kSecurityFeaturePasswordAlgorithms) ==
                kSecurityFeaturePasswordAlgorithms) == (count != 0);
    }
    // The algorithms the body of a parsed token was issued with.
    static void read_offered(const core::Bytes& bytes, std::vector<std::uint16_t>& offered) {
        const std::size_t count = std::to_integer<unsigned>(bytes[27]);
        for (std::size_t i = 0; i < count; ++i) {
            // Said in a cast: MSVC's /W4 makes this narrowing a C4244 error, and
            // the Linux flags (-Wall -Wextra -Wpedantic) say nothing of it.
            offered.push_back(
                static_cast<std::uint16_t>((std::to_integer<unsigned>(bytes[28 + 2 * i]) << 8) |
                                           std::to_integer<unsigned>(bytes[29 + 2 * i])));
        }
    }
    // The STUN Security Features of a nonce issued with `count` password
    // algorithms (RFC 8489 §18.1): Password algorithms when there are any.
    static std::array<std::byte, 3> features_of(std::size_t count) noexcept {
        return {count == 0 ? std::byte{0} : kSecurityFeaturePasswordAlgorithms, std::byte{0},
                std::byte{0}};
    }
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
