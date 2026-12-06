// byoio::stun — authentication key derivation (RFC 8489 §9).
//
// Short-term (§9.1.1): key = OpaqueString(password).
// Long-term (§9.2.2): key = MD5(username ":" OpaqueString(realm) ":"
//   OpaqueString(password)), or the same with SHA-256 when a
//   PASSWORD-ALGORITHM asks for it (§18.5.1: 0x0001 is MD5, 0x0002 SHA-256).
// USERHASH (§14.4): SHA-256(username ":" realm), 32 bytes — used in place of
//   USERNAME for username anonymity.
//
// Nothing here applies OpaqueString (RFC 8265): these functions hash the bytes
// they are given, so username, realm and password must already be normalised
// by the caller, as §9.1.1 and §9.2.2 define them.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "byoio/core/bytes.hpp"
#include "byoio/crypto/crypto_provider.hpp"

namespace byoio::stun {

// Bound each operation while permitting an initial challenge and nonce renewals.
inline constexpr std::size_t kMaxAuthenticationChallenges = 3;

[[nodiscard]] inline bool retry_authentication_challenge(std::uint16_t code,
                                                         std::string_view old_realm,
                                                         std::string_view realm,
                                                         std::string_view nonce,
                                                         std::size_t rounds) noexcept {
    if (realm.empty() || nonce.empty() || rounds >= kMaxAuthenticationChallenges) return false;
    if (code == 401) return realm != old_realm;
    if (code == 438) return realm == old_realm;
    return false;
}

// IANA password algorithm values (RFC 8489 §18.5.1).
inline constexpr std::uint16_t kPwdAlgMd5 = 0x0001;
inline constexpr std::uint16_t kPwdAlgSha256 = 0x0002;

namespace detail {

inline byoio::core::ByteSpan to_span(std::string_view s) noexcept {
    return byoio::core::ByteSpan{
        byoio::core::as_byte(reinterpret_cast<const std::uint8_t*>(s.data())), s.size()};
}

// Concatenate a ':' - separated "username:realm:password" into a buffer.
inline byoio::core::Bytes concat_user_realm_pass(std::string_view username, std::string_view realm,
                                                 std::string_view password) {
    byoio::core::Bytes out;
    out.reserve(username.size() + realm.size() + password.size() + 2);
    auto append = [&](std::string_view s) {
        const auto sp = to_span(s);
        out.insert(out.end(), sp.begin(), sp.end());
    };
    append(username);
    out.push_back(std::byte{':'});  // NOLINT(modernize-use-emplace)
    append(realm);
    out.push_back(std::byte{':'});
    append(password);
    return out;
}

}  // namespace detail

// Short-term credential HMAC key: the password bytes.
inline byoio::core::Bytes short_term_key(std::string_view password) {
    const auto sp = detail::to_span(password);
    return byoio::core::Bytes{sp.begin(), sp.end()};
}

// Long-term HMAC key using MD5 (ha1), 16 bytes.
inline byoio::core::Bytes long_term_key_md5(std::string_view username, std::string_view realm,
                                            std::string_view password,
                                            const crypto::CryptoProvider auto& crypto) {
    const auto input = detail::concat_user_realm_pass(username, realm, password);
    const auto digest = crypto.md5(byoio::core::ByteSpan{input.data(), input.size()});
    return byoio::core::Bytes{digest.begin(), digest.end()};
}

// Long-term HMAC key using SHA-256, 32 bytes.
inline byoio::core::Bytes long_term_key_sha256(std::string_view username, std::string_view realm,
                                               std::string_view password,
                                               const crypto::CryptoProvider auto& crypto) {
    const auto input = detail::concat_user_realm_pass(username, realm, password);
    const auto digest = crypto.sha256(byoio::core::ByteSpan{input.data(), input.size()});
    return byoio::core::Bytes{digest.begin(), digest.end()};
}

// USERHASH = SHA-256(username ":" realm).
inline std::array<std::byte, 32> userhash(std::string_view username, std::string_view realm,
                                          const crypto::CryptoProvider auto& crypto) {
    byoio::core::Bytes in;
    in.reserve(username.size() + realm.size() + 1);
    const auto us = detail::to_span(username);
    const auto rs = detail::to_span(realm);
    in.insert(in.end(), us.begin(), us.end());
    in.push_back(std::byte{':'});
    in.insert(in.end(), rs.begin(), rs.end());
    return crypto.sha256(byoio::core::ByteSpan{in.data(), in.size()});
}

}  // namespace byoio::stun
