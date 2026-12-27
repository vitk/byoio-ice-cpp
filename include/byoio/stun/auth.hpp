// byoio::stun — authentication key derivation (RFC 8489 §9).
//
// Short-term (§9.1.1): key = OpaqueString(password).
// Long-term (§9.2.2): key = MD5(username ":" OpaqueString(realm) ":"
//   OpaqueString(password)), or the same with SHA-256 when a
//   PASSWORD-ALGORITHM asks for it (§18.5.1: 0x0001 is MD5, 0x0002 SHA-256).
// USERHASH (§14.4): SHA-256(username ":" realm), 32 bytes — used in place of
//   USERNAME for username anonymity.
// Password algorithms (§9.2.1, §9.2.4, §9.2.5): the nonce cookie a server
//   prepends to its NONCE values, the reading of PASSWORD-ALGORITHMS and
//   PASSWORD-ALGORITHM from a request or a response of either kind, the
//   server's check of them, and what a challenge tells a client. The two
//   servers and the two clients call these, so the negotiation is written once.
//
// Nothing here applies OpaqueString (RFC 8265): these functions hash the bytes
// they are given, so username, realm and password must already be normalised
// by the caller, as §9.1.1 and §9.2.2 define them.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/crypto_provider.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/retx.hpp"

namespace byoio::stun {

// Bound each operation while permitting an initial challenge and nonce renewals.
inline constexpr std::size_t kMaxAuthenticationChallenges = 3;

// Whether a client may retry its request under a 401 or a 438 (RFC 8489
// §9.2.5). A challenge with no realm or no nonce cannot be answered, and the
// rounds are bounded. Of a 401: "The client MUST NOT perform this retry if
// it is not changing the USERNAME, USERHASH, REALM, or its associated
// password from the previous attempt" -- so it is retried when its realm is
// not the one the request was signed with. Of a 438: "If the response is an
// error response with an error code of 438 (Stale Nonce), the client MUST
// retry the request, using the new NONCE attribute supplied in the 438 (Stale
// Nonce) response" -- retried whatever realm it carries. Section 9.2.4 has
// the response carry REALM, and nothing has it be the realm the request had:
// the caller takes the realm of the response and derives the key under it.
// Retried only with the same realm, a server whose realm had changed was
// refused as a repeated challenge, and the transaction failed.
[[nodiscard]] inline bool retry_authentication_challenge(std::uint16_t code,
                                                         std::string_view old_realm,
                                                         std::string_view realm,
                                                         std::string_view nonce,
                                                         std::size_t rounds) noexcept {
    if (realm.empty() || nonce.empty() || rounds >= kMaxAuthenticationChallenges) return false;
    if (code == 401) return realm != old_realm;
    if (code == 438) return true;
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

// ---- Password algorithms (RFC 8489 §9.2.1, §9.2.4, §9.2.5, §18.5.1) ----

// RFC 8489 §14.10 lets a NONCE value be fewer than 128 characters. A server
// nonce spends 13 on the nonce cookie and 112 at most on the rest, and the
// rest holds the offered password algorithms: six of them at most.
inline constexpr std::size_t kMaxOfferedPasswordAlgorithms = 6;

// Whether a key can be derived for `algorithm`: MD5 and SHA-256 (§18.5.1),
// and no other.
[[nodiscard]] constexpr bool password_algorithm_supported(std::uint16_t algorithm) noexcept {
    return algorithm == kPwdAlgMd5 || algorithm == kPwdAlgSha256;
}

// The long-term key of `algorithm` (§18.5.1): §9.2.2's for MD5, and the same
// three fields under SHA-256. Nothing for another algorithm.
[[nodiscard]] inline std::optional<byoio::core::Bytes> long_term_key_for(
    std::string_view username, std::string_view realm, std::string_view password,
    std::uint16_t algorithm, const crypto::CryptoProvider auto& crypto) {
    if (algorithm == kPwdAlgMd5) return long_term_key_md5(username, realm, password, crypto);
    if (algorithm == kPwdAlgSha256) return long_term_key_sha256(username, realm, password, crypto);
    return std::nullopt;
}

namespace detail {

// The STUN attribute value inside an attribute of either message type:
// StunMessage's Attr holds one, TurnMessage's TurnAttr holds it in its variant.
// Told apart by the member's type and not by whether std::get_if compiles: on
// an Attr's value, which is a variant itself, std::get_if is well-formed and
// looks for a nested variant.
template <class A>
const AttrValue* stun_payload(const A& a) noexcept {
    if constexpr (std::is_same_v<decltype(a.value), AttrValue>) {
        return &a.value;
    } else {
        return std::get_if<AttrValue>(&a.value);
    }
}

// base64 (RFC 4648 §4) of three bytes: four characters, and so no padding.
inline std::array<char, 4> base64_3(const std::array<std::byte, 3>& in) noexcept {
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const auto b = [&in](std::size_t i) { return std::to_integer<unsigned>(in[i]); };
    const std::uint32_t v = (b(0) << 16) | (b(1) << 8) | b(2);
    return {alphabet[(v >> 18) & 63], alphabet[(v >> 12) & 63], alphabet[(v >> 6) & 63],
            alphabet[v & 63]};
}

inline std::optional<std::array<std::byte, 3>> unbase64_3(std::string_view in) noexcept {
    if (in.size() != 4) return std::nullopt;
    std::uint32_t v = 0;
    for (const char c : in) {
        int digit;
        if (c >= 'A' && c <= 'Z')
            digit = c - 'A';
        else if (c >= 'a' && c <= 'z')
            digit = c - 'a' + 26;
        else if (c >= '0' && c <= '9')
            digit = c - '0' + 52;
        else if (c == '+')
            digit = 62;
        else if (c == '/')
            digit = 63;
        else
            return std::nullopt;
        v = (v << 6) | static_cast<std::uint32_t>(digit);
    }
    return std::array<std::byte, 3>{std::byte((v >> 16) & 255), std::byte((v >> 8) & 255),
                                    std::byte(v & 255)};
}

}  // namespace detail

// ---- The nonce cookie (RFC 8489 §9.2, §18.1) ----

// A server that supports RFC 8489 prepends its NONCE values with a "nonce
// cookie": "obMatJos2" and the base64 of its 24 STUN Security Features, "with
// bit 0 as the most significant bit of the first byte". Bit 0 is Password
// algorithms. The cookie is what a client checks before it trusts a challenge
// (§9.2.1): an attacker cannot take the feature out of a nonce without
// changing the nonce, and so the request that echoes it.
inline constexpr std::string_view kNonceCookie = "obMatJos2";
inline constexpr std::byte kSecurityFeaturePasswordAlgorithms{0x80};

// The STUN Security Features a NONCE value announces, when it starts with the
// nonce cookie.
[[nodiscard]] inline std::optional<std::array<std::byte, 3>> nonce_security_features(
    std::string_view nonce) noexcept {
    if (!nonce.starts_with(kNonceCookie)) return std::nullopt;
    return detail::unbase64_3(nonce.substr(kNonceCookie.size(), 4));
}

[[nodiscard]] inline bool nonce_announces_password_algorithms(std::string_view nonce) noexcept {
    const auto features = nonce_security_features(nonce);
    return features && ((*features)[0] & kSecurityFeaturePasswordAlgorithms) ==
                           kSecurityFeaturePasswordAlgorithms;
}

// The nonce cookie of the given STUN Security Features: thirteen characters.
[[nodiscard]] inline std::string nonce_cookie(const std::array<std::byte, 3>& features) {
    const auto four = detail::base64_3(features);
    return std::string{kNonceCookie} + std::string{four.data(), four.size()};
}

// ---- Reading the attributes, from a StunMessage or a TurnMessage ----

template <class Msg>
[[nodiscard]] bool has_stun_attr(const Msg& m, std::uint16_t type) noexcept {
    for (const auto& a : m.attrs) {
        if (a.type == type) return true;
    }
    return false;
}

// PASSWORD-ALGORITHMS as `m` carries it, parameters and all. Nothing when the
// attribute is absent.
template <class Msg>
[[nodiscard]] std::optional<PwdAlgorithms> password_algorithms_of(const Msg& m) {
    for (const auto& a : m.attrs) {
        if (a.type != kAttrPasswordAlgorithms) continue;
        if (const auto* value = detail::stun_payload(a)) {
            if (const auto* list = std::get_if<PwdAlgorithms>(value)) return *list;
        }
    }
    return std::nullopt;
}

// PASSWORD-ALGORITHM as `m` carries it. Nothing when the attribute is absent.
template <class Msg>
[[nodiscard]] std::optional<std::uint16_t> password_algorithm_of(const Msg& m) {
    for (const auto& a : m.attrs) {
        if (a.type != kAttrPasswordAlgorithm) continue;
        if (const auto* value = detail::stun_payload(a)) {
            if (const auto* algorithm = std::get_if<PwdAlgorithm>(value)) {
                return algorithm->algorithm;
            }
        }
    }
    return std::nullopt;
}

// The algorithms alone, in the order of the list.
[[nodiscard]] inline std::vector<std::uint16_t> algorithms_of(const PwdAlgorithms& list) {
    std::vector<std::uint16_t> out;
    out.reserve(list.algs.size());
    for (const auto& entry : list.algs) out.push_back(entry.algorithm);
    return out;
}

// ---- The server's side (§9.2.4) ----

// Whether a request named its password algorithm.
template <class Msg>
[[nodiscard]] bool request_names_password_algorithm(const Msg& req) {
    return password_algorithms_of(req).has_value() || password_algorithm_of(req).has_value();
}

// The algorithm a request's key is derived with: the one it names, or MD5.
template <class Msg>
[[nodiscard]] std::uint16_t request_password_algorithm(const Msg& req) {
    return password_algorithm_of(req).value_or(kPwdAlgMd5);
}

// §9.2.4's third bullet, of a request that names an algorithm:
// PASSWORD-ALGORITHMS and PASSWORD-ALGORITHM are both present, the list is
// `issued` -- "the value sent in the response that sent this NONCE" -- and the
// algorithm is one of its entries.
template <class Msg>
[[nodiscard]] bool password_algorithms_agree(const Msg& req,
                                             const std::vector<std::uint16_t>& issued) {
    const auto list = password_algorithms_of(req);
    const auto algorithm = password_algorithm_of(req);
    if (!list || !algorithm || list->algs.size() != issued.size()) return false;
    for (std::size_t i = 0; i < issued.size(); ++i) {
        if (list->algs[i].algorithm != issued[i] || !list->algs[i].parameters.empty()) return false;
    }
    return std::find(issued.begin(), issued.end(), *algorithm) != issued.end();
}

// The password algorithms a server offers in its challenges: those of
// `creds.password_algorithms()` that a key can be derived for, each once,
// first ones first, and at most kMaxOfferedPasswordAlgorithms of them.
template <class Policy>
[[nodiscard]] std::vector<std::uint16_t> offered_password_algorithms(const Policy& creds) {
    std::vector<std::uint16_t> out;
    for (const auto algorithm : creds.password_algorithms()) {
        if (out.size() == kMaxOfferedPasswordAlgorithms) break;
        if (password_algorithm_supported(algorithm) &&
            std::find(out.begin(), out.end(), algorithm) == out.end()) {
            out.push_back(algorithm);
        }
    }
    return out;
}

// A server's key for `username` in `realm` under `algorithm` (§9.2.4,
// §18.5.1): what the policy's stored_long_term_key() keeps -- the key a
// system that stores H(A1) has (§9.2.2), or one derived and kept under
// SHA-256; when it keeps none, a key derived from the policy's
// long_term_password(). Nothing when the policy has neither, and for an
// algorithm no key can be derived under, which the policy is not asked about.
template <class Policy>
[[nodiscard]] std::optional<byoio::core::Bytes> long_term_key_of(
    const Policy& creds, std::string_view username, std::string_view realm, std::uint16_t algorithm,
    const crypto::CryptoProvider auto& crypto) {
    if (!password_algorithm_supported(algorithm)) return std::nullopt;
    if (auto key = creds.stored_long_term_key(username, realm, algorithm)) return key;
    if (auto password = creds.long_term_password(username, realm)) {
        return long_term_key_for(username, realm, *password, algorithm, crypto);
    }
    return std::nullopt;
}

// What RFC 8489 §9.2.4 makes of a request: the error to answer with, or --
// once it is authenticated -- the key its response is signed with and the
// attribute that signs it.
struct LongTermRequest {
    std::uint16_t error = 0;  // 400, 401 or 438; 0 once authenticated
    std::string_view reason;
    std::optional<byoio::core::Bytes> key = std::nullopt;
    // §9.2.4's last paragraph: the response carries MESSAGE-INTEGRITY-SHA256
    // unless the request was processed as though PASSWORD-ALGORITHM was MD5,
    // "because the request contained neither PASSWORD-ALGORITHMS nor
    // PASSWORD-ALGORITHM".
    bool response_sha256 = false;
};

// RFC 8489 §9.2.4 from the third bullet to the last, for a request that
// carries integrity and USERNAME, REALM and NONCE: `username` in the server's
// `realm` under `nonce`. Both servers call this, so they cannot negotiate
// differently. `creds` is a CredentialPolicy (byoio/stun/server.hpp) and
// `nonces` a ServerNonces (byoio/stun/nonce.hpp); both are template
// parameters, so this header includes neither.
template <class Msg, class Policy, class CP, class Nonces>
[[nodiscard]] LongTermRequest authenticate_long_term_request(
    const Policy& creds, std::string_view username, std::string_view realm, std::string_view nonce,
    const Msg& req, byoio::core::ByteSpan raw, const core::TransportAddress& src, TimePoint now,
    const CP& crypto, Nonces& nonces) {
    // Third bullet. Under a nonce cookie that announces password algorithms, a
    // request that names neither attribute "is processed as though
    // PASSWORD-ALGORITHM were MD5"; one that names them has to pass
    // password_algorithms_agree(), which is a 400. A nonce that is not this
    // server's has no list to compare with yet: it is stale, and the last
    // bullet answers it further down.
    std::uint16_t algorithm = kPwdAlgMd5;
    if (request_names_password_algorithm(req)) {
        if (nonce_announces_password_algorithms(nonce)) {
            const auto issued = nonces.issued_with(nonce, crypto);
            if (issued && !password_algorithms_agree(req, *issued)) {
                return {400, "Bad Request"};
            }
        }
        algorithm = request_password_algorithm(req);
    }
    auto key = long_term_key_of(creds, username, realm, algorithm, crypto);
    if (!key) return {401, "Unauthenticated"};
    // RFC 8489 §14.5/§14.6: verify with whichever attribute the request used
    // -- MESSAGE-INTEGRITY-SHA256 when it is present, else MESSAGE-INTEGRITY.
    // (This used to call the SHA-1 verifier alone, so a SHA256-only request
    // with a valid MAC was rejected with 401.)
    const bool sha256 = has_stun_attr(req, kAttrMessageIntegritySha256);
    auto verified = sha256 ? verify_message_integrity_sha256(raw, core::to_span(*key), crypto)
                           : verify_message_integrity(raw, core::to_span(*key), crypto);
    if (!verified || !verified.value()) return {401, "Unauthenticated"};
    std::vector<std::uint16_t> offered;
    if (!nonces.valid(nonce, src, now, crypto, offered)) return {438, "Stale Nonce"};
    return {0, {}, std::move(key), request_names_password_algorithm(req)};
}

// What a 401 or a 438 carries besides ERROR-CODE (§9.2.4): REALM, a NONCE
// that remembers `offered`, and PASSWORD-ALGORITHMS when there are any.
template <class Msg, class CP, class Nonces>
inline void add_challenge_attributes(Msg& resp, std::string_view realm,
                                     const core::TransportAddress& src, TimePoint now,
                                     const std::vector<std::uint16_t>& offered, Nonces& nonces,
                                     const CP& crypto) {
    resp.attrs.push_back({kAttrRealm, TextAttr{std::string{realm}}});
    resp.attrs.push_back({kAttrNonce, TextAttr{nonces.issue(src, now, crypto, offered)}});
    if (!offered.empty()) {
        PwdAlgorithms list;
        for (const auto algorithm : offered) list.algs.push_back(PwdAlg{algorithm, {}});
        resp.attrs.push_back({kAttrPasswordAlgorithms, std::move(list)});
    }
}

// ---- The client's side (§9.2.5) ----

// Why a client refused a challenge, as both clients report it.
inline constexpr std::string_view kRefusalDroppedAlgorithms =
    "authentication challenge announces password algorithms but lists none";
inline constexpr std::string_view kRefusalUnsupportedAlgorithms =
    "authentication challenge lists no password algorithm a key can be derived for";

// What a 401 or a 438 with long-term credentials tells a client.
struct ChallengeAlgorithms {
    // The response's PASSWORD-ALGORITHMS, to go back to the server as it came.
    std::optional<PwdAlgorithms> listed;
    // "the first algorithm supported on the list"
    std::optional<std::uint16_t> algorithm;
    // The client "MUST NOT retry the request with a new transaction", and
    // `refusal` says which of the two rules that forbid it was met.
    bool refuse = false;
    std::string_view refusal;
};

// `nonce` is the NONCE of the response. A nonce cookie that announces
// password algorithms with no list beside it had the list taken away on the
// way (§9.2.1); a list with nothing a key can be derived for cannot be
// answered. Either way the client must not retry.
template <class Msg>
[[nodiscard]] ChallengeAlgorithms read_challenge_algorithms(const Msg& response,
                                                            std::string_view nonce) {
    ChallengeAlgorithms out;
    if (auto list = password_algorithms_of(response)) {
        out.listed = std::move(list);
        for (const auto algorithm : algorithms_of(*out.listed)) {
            if (!out.algorithm && password_algorithm_supported(algorithm))
                out.algorithm = algorithm;
        }
    }
    if (nonce_announces_password_algorithms(nonce) && !out.listed) {
        out.refuse = true;
        out.refusal = kRefusalDroppedAlgorithms;
    } else if (out.listed && !out.algorithm) {
        out.refuse = true;
        out.refusal = kRefusalUnsupportedAlgorithms;
    }
    return out;
}

// A request's PASSWORD-ALGORITHMS and PASSWORD-ALGORITHM after a challenge
// that listed algorithms (§9.2.5): the list "with the same content", and the
// algorithm chosen from it.
template <class Msg>
inline void add_password_algorithm_attributes(Msg& msg, PwdAlgorithms listed,
                                              std::uint16_t algorithm) {
    msg.attrs.push_back({kAttrPasswordAlgorithms, std::move(listed)});
    msg.attrs.push_back({kAttrPasswordAlgorithm, PwdAlgorithm{algorithm}});
}

// As add_password_algorithm_attributes(), once an earlier pair is taken out of
// `msg`.
template <class Msg>
inline void replace_password_algorithm_attributes(Msg& msg, const PwdAlgorithms& listed,
                                                  std::uint16_t algorithm) {
    std::erase_if(msg.attrs, [](const auto& a) {
        return a.type == kAttrPasswordAlgorithms || a.type == kAttrPasswordAlgorithm;
    });
    add_password_algorithm_attributes(msg, listed, algorithm);
}

// Take both integrity attributes out of `msg`: one computed over an earlier
// transaction id or nonce must not go on the wire again.
template <class Msg>
inline void erase_integrity(Msg& msg) {
    std::erase_if(msg.attrs, [](const auto& a) {
        return a.type == kAttrMessageIntegrity || a.type == kAttrMessageIntegritySha256;
    });
}

// The integrity attribute of a long-term response (§9.2.4, last paragraph):
// MESSAGE-INTEGRITY-SHA256 when the request named a password algorithm, and
// MESSAGE-INTEGRITY when it named neither.
[[nodiscard]] inline result<void, Error> add_long_term_response_integrity(
    byoio::core::Bytes& msg, byoio::core::ByteSpan key, bool request_named_algorithm,
    const crypto::CryptoProvider auto& crypto) {
    if (request_named_algorithm) return add_message_integrity_sha256(msg, key, crypto);
    return add_message_integrity(msg, key, crypto);
}

// USERHASH = SHA-256(username ":" realm").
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
