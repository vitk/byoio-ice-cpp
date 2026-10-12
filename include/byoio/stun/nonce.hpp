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
#include "byoio/stun/retx.hpp"
#include "byoio/stun/txn_id.hpp"

namespace byoio::stun {
template <class CP>
class ServerNonces {
public:
    ServerNonces() {
        const auto a = random_txn_id(), b = random_txn_id();
        std::copy(a.begin(), a.end(), secret_.begin());
        std::copy(b.begin(), b.end(), secret_.begin() + a.size());
    }
    std::string issue(const core::TransportAddress& source, TimePoint now, CP& crypto) const {
        core::Bytes body(39);
        const auto expires =
            std::chrono::floor<std::chrono::seconds>(now.time_since_epoch()).count() + 3600;
        for (std::size_t i = 0; i < 8; ++i)
            body[i] = std::byte(static_cast<std::uint64_t>(expires) >> (56 - i * 8));
        write_source(body, source);
        const auto salt = random_txn_id();
        std::copy(salt.begin(), salt.end(), body.begin() + 27);
        const auto mac = crypto.hmac_sha256(core::ByteSpan{secret_}, core::to_span(body));
        body.insert(body.end(), mac.begin(), mac.end());
        std::string out = "byoio1:";
        for (const auto byte : body) {
            const auto value = std::to_integer<unsigned>(byte);
            out += "0123456789abcdef"[value >> 4];
            out += "0123456789abcdef"[value & 15];
        }
        return out;
    }
    bool valid(std::string_view token, const core::TransportAddress& source, TimePoint now,
               CP& crypto) const {
        if (!token.starts_with("byoio1:") || token.size() != 149) return false;
        core::Bytes bytes(71);
        auto digit = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        };
        for (std::size_t i = 0; i < bytes.size(); ++i) {
            const auto hi = digit(token[7 + 2 * i]), lo = digit(token[8 + 2 * i]);
            if (hi < 0 || lo < 0) return false;
            bytes[i] = std::byte((hi << 4) | lo);
        }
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
        unsigned difference = 0;
        for (std::size_t i = 0; i < mac.size(); ++i)
            difference |= std::to_integer<unsigned>(mac[i] ^ bytes[39 + i]);
        return difference == 0;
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
    std::array<std::byte, 24> secret_{};
};
}  // namespace byoio::stun
