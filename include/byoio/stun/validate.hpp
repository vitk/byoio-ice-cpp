// byoio::stun — the shared client-side response-validation pipeline
// (RFC 8489 §6.3 response processing + §9.2.5 response re-authentication).
//
// StunClientTransaction, TurnClient and ice::CheckClientTransaction all
// receive responses the same way: classify, decode, match the transaction,
// then decide whether the response may conclude it. That decision logic
// used to exist as three hand-maintained copies and had already drifted
// (§9.2.5's distinct integrity-violation outcome existed only in TurnClient;
// FINGERPRINT verification and the long-term unsigned-success discard each
// existed in a different subset). Everything after the transaction-id match
// lives here now; the callers decode with their own codec (STUN vs TURN
// attribute variants) and precompute the challenge-error bit with their own
// ERROR-CODE peek. The password-algorithm rules of RFC 8489 §9.2.5 that are
// about a response's shape (not about retrying, which is the callers') live
// here too.
#pragma once

#include <optional>
#include <string_view>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/result.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"

namespace byoio::stun {

// Outcome of validating one candidate response datagram.
enum class ResponseVerdict {
    Accept,             // trustworthy: conclude the transaction with it
    Discard,            // silently drop; the transaction stays pending
    IntegrityViolated,  // §9.2.5: a signed request got an unverifiable
                        // response -- distinct from a dead server
};

// Inputs to the shared pipeline. Defaults describe an unsigned Binding
// transaction.
struct ResponseCheck {
    std::uint16_t request_method = kMethodBinding;   // method we asked about
    std::uint16_t response_method = kMethodBinding;  // method of this response
    MsgClass response_cls = MsgClass::Success;
    // cls==Error && ERROR-CODE is 401/438 (the caller peeks with its own
    // attr types): unsigned challenge responses are exempt from §9.2.5
    // re-authentication (RFC 8489 §9.2.4).
    bool is_challenge_error = false;
    // Our request carried FINGERPRINT: per §6.3 the response must carry a
    // correct one or be silently discarded.
    bool require_fingerprint = false;
    // Our request carried MESSAGE-INTEGRITY(-SHA256): per §9.2.5 the
    // response must verify with the same key.
    bool signed_request = false;
    // Long-term credentials in play: accept either integrity attribute
    // (§9.2.5), never trust an unsigned Success (before the 401 dance
    // completes there is no key to verify one with), and discard an unsigned
    // 400 whatever the request was.
    bool long_term = false;
    // Our request named a password algorithm (RFC 8489 §9.2.4): the response
    // is then signed with MESSAGE-INTEGRITY-SHA256, and one signed with
    // MESSAGE-INTEGRITY instead counts as unverifiable.
    bool require_sha256 = false;
};

namespace detail {
inline bool raw_has_attr(ByteSpan msg, std::uint16_t type) {
    return byoio::stun::detail::find_attr_value_offset(msg, type).has_value();
}

// The ERROR-CODE of a raw message: its class of three bits, then its number
// (RFC 8489 §14.8). None when there is no such attribute or fewer than four
// bytes of one.
inline std::optional<std::uint16_t> raw_error_code(ByteSpan msg) {
    auto off = find_attr_value_offset(msg, kAttrErrorCode);
    if (!off) return std::nullopt;
    const std::size_t at = off.value();
    if (at + 4 > msg.size()) return std::nullopt;
    const auto* p = byoio::core::as_u8(msg.data()) + at;
    return static_cast<std::uint16_t>((p[2] & 0x07u) * 100u + p[3]);
}

// The family byte of the first attribute of `type` in a raw message that the
// decoders read, or none when there is no such attribute of two bytes or more.
// The walk is the decoders' (for_each_attr()), so an attribute that follows
// MESSAGE-INTEGRITY is not looked at, as they do not look at it.
inline std::optional<std::uint8_t> raw_address_family(ByteSpan msg, std::uint16_t type) {
    auto h = decode_header(msg);
    if (!h) return std::nullopt;
    std::optional<std::uint8_t> family;
    (void)for_each_attr(
        msg.subspan(kStunHeaderLen, h.value().body_len), h.value().txn_id,
        [&](std::uint16_t atype, ByteSpan val, const TxnId&) -> result<void, Error> {
            if (!family && atype == type && val.size() >= 2) {
                family = byoio::core::as_u8(val.data())[1];
            }
            return {};
        });
    return family;
}

// Whether a raw message's NONCE value is a nonce cookie announcing password
// algorithms (RFC 8489 §9.2, §18.1).
inline bool nonce_announces_algorithms(ByteSpan msg) {
    auto off = find_attr_value_offset(msg, kAttrNonce);
    if (!off) return false;
    const std::size_t value_off = off.value();
    if (value_off > msg.size()) return false;
    const auto* p = byoio::core::as_u8(msg.data());
    const std::size_t len = byoio::core::load_be16(p + value_off - 2);
    if (len > msg.size() - value_off) return false;
    return nonce_announces_password_algorithms(
        std::string_view{reinterpret_cast<const char*>(p + value_off), len});
}
}  // namespace detail

// The unknown comprehension-required attributes of a raw message (RFC 8489
// §6.3: 'Unknown comprehension-required attributes cause processing that
// depends on the message class'), in the order the message has them, each as
// often as it appears. What is unknown is is_understood_attr()'s to say. The
// walk is the decoders' (for_each_attr()), so an attribute they ignore is not
// reported either: one that follows MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256,
// which §9 has an agent ignore. A body that stops mid-attribute gives what
// preceded the fault; such a message does not decode, and nothing reads it.
[[nodiscard]] inline std::vector<std::uint16_t> unknown_comprehension_required(ByteSpan raw) {
    std::vector<std::uint16_t> out;
    auto h = decode_header(raw);
    if (!h) return out;
    (void)for_each_attr(raw.subspan(kStunHeaderLen, h.value().body_len), h.value().txn_id,
                        [&](std::uint16_t type, ByteSpan, const TxnId&) -> result<void, Error> {
                            if (!is_understood_attr(type)) out.push_back(type);
                            return {};
                        });
    return out;
}

// Run the shared pipeline over one raw response datagram. `request_key` is
// the key the request was signed with (empty when unsigned); it is only
// consulted when check.signed_request is set. Never returns an error for a
// merely-malformed datagram -- those are plain Discards.
template <class CP>
[[nodiscard]] result<ResponseVerdict, Error> check_response(ByteSpan raw,
                                                            const ResponseCheck& check,
                                                            ByteSpan request_key,
                                                            const CP& crypto) {
    // RFC 8489 §6.3: only Success/Error responses can conclude a client
    // transaction; a Request/Indication echoing our transaction id (forged,
    // or a broken peer) must never cancel retransmission.
    if (check.response_cls != MsgClass::Success && check.response_cls != MsgClass::Error) {
        return ResponseVerdict::Discard;
    }
    // The response must answer the method we actually asked about, not
    // whatever method the (possibly forged) datagram claims.
    if (check.response_method != check.request_method) {
        return ResponseVerdict::Discard;
    }
    // RFC 8489 §9.2.5, of every response but a 401 or a 438: one whose NONCE
    // starts with the nonce cookie announcing 'Password algorithms' "but
    // PASSWORD-ALGORITHMS is not present, the response MUST be ignored". (For
    // a 401 or a 438 the same condition forbids a retry; the callers decide
    // that, in read_challenge_algorithms().)
    if (check.long_term && !check.is_challenge_error && detail::nonce_announces_algorithms(raw) &&
        !detail::raw_has_attr(raw, kAttrPasswordAlgorithms)) {
        return ResponseVerdict::Discard;
    }
    // RFC 8489 §6.3: "If the FINGERPRINT extension is being used, the agent
    // checks that the FINGERPRINT attribute is present and contains the
    // correct value. If any errors are detected, the message is silently
    // discarded."
    if (check.require_fingerprint) {
        auto fp = verify_fingerprint(raw, crypto);
        if (!fp || !fp.value()) return ResponseVerdict::Discard;
    }
    // RFC 8489 §9.2.5: "If the response is an error response with an error
    // code of 400 (Bad Request) and does not contain either the
    // MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 attribute, then the
    // response MUST be discarded, as if it were never received." The
    // section's note has the 400 "will never reach the application,
    // resulting in a timeout". The clause stands in the section before its
    // integrity check, and is not about whether the request was signed: so
    // it is judged here before that check, for a signed request and an
    // unsigned one alike. Taken as a response that failed its integrity
    // check instead, every long-term client latched a violated integrity
    // for it and reported that at give-up, on a reliable transport too,
    // where only the immediate failure had been excepted.
    if (check.long_term && check.response_cls == MsgClass::Error &&
        detail::raw_error_code(raw) == std::optional<std::uint16_t>{400} &&
        !detail::raw_has_attr(raw, kAttrMessageIntegrity) &&
        !detail::raw_has_attr(raw, kAttrMessageIntegritySha256)) {
        return ResponseVerdict::Discard;
    }
    if (check.signed_request) {
        // RFC 8489 §9.2.4: 401/438 challenges may be unsigned.
        const bool exempt_challenge = check.is_challenge_error &&
                                      !detail::raw_has_attr(raw, kAttrMessageIntegrity) &&
                                      !detail::raw_has_attr(raw, kAttrMessageIntegritySha256);
        if (!exempt_challenge) {
            // RFC 8489 §9.2.5: the response must be re-authenticated with
            // the same key. Long-term (STUN/TURN) responses may carry either
            // integrity attribute regardless of which the request used; the
            // HMAC function and the password-derivation algorithm are
            // independent axes (§9.2.2). Short-term (ICE) responses must
            // use MESSAGE-INTEGRITY exactly. And once the request named a
            // password algorithm (§9.2.4), only MESSAGE-INTEGRITY-SHA256
            // counts: a response signed with MESSAGE-INTEGRITY instead is
            // left unverified.
            const bool has_sha256 = detail::raw_has_attr(raw, kAttrMessageIntegritySha256);
            bool verified = false;
            if (check.long_term && has_sha256) {
                auto v = verify_message_integrity_sha256(raw, request_key, crypto);
                verified = v && v.value();
            } else if (!check.require_sha256) {
                auto v = verify_message_integrity(raw, request_key, crypto);
                verified = v && v.value();
            }
            if (!verified) return ResponseVerdict::IntegrityViolated;
        }
    } else if (check.long_term && check.response_cls == MsgClass::Success) {
        // Long-term Success responses are only trustworthy once the request
        // could be signed: before the 401 challenge there is no realm, hence
        // no key, so a (possibly spoofed) unsigned Allocate/Binding success
        // is discarded. StunClientTransaction enforced this; unifying it here
        // extends the same protection to TurnClient's first Allocate.
        return ResponseVerdict::Discard;
    }
    // RFC 8489 §6.3 has the agent check for unknown attributes once the
    // authentication checks are done. §6.3.3: "If the success response contains
    // unknown comprehension-required attributes, the response is discarded and
    // the transaction is considered to have failed." §6.3.4: "If the error
    // response contains unknown comprehension-required attributes, or if the
    // error response does not contain an ERROR-CODE attribute, then the
    // transaction is simply considered to have failed."
    //
    // Discarded, the response concludes nothing. The request is retransmitted
    // as after any response that cannot be used, and if nothing better comes
    // the transaction fails where one with no usable response fails, at its
    // give-up; the timeout reported there is a plain one, the response's
    // integrity having been fine. (After the integrity check, not before it: a
    // response that failed that is still reported as the violation it is.)
    // Until here a success that carried such an attribute was taken as a
    // success, and an error as its error code.
    if (!unknown_comprehension_required(raw).empty()) {
        return ResponseVerdict::Discard;
    }
    return ResponseVerdict::Accept;
}

}  // namespace byoio::stun
