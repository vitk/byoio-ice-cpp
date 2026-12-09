// byoio::turn::detail — TurnServerAgent's response building.
//
// Definitions of the private TurnServerAgent members declared in
// byoio/turn/server.hpp that turn a TurnMessage into the bytes the server sends:
// integrity, the error response for a failed request, and the realm a username
// belongs to. server.hpp includes this header after the class definition;
// include that one, not this one.
#pragma once

#include "byoio/turn/server.hpp"

namespace byoio::turn {

// ---- Response building ----

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::send_response(const TurnMessage& req,
                                                              TransportAddress src,
                                                              const TurnMessage& resp, bool sign) {
    return finish_response(src, req.txn_id, sign && req_had_integrity(req),
                           text_attr(req, kAttrUsername), text_attr(req, kAttrRealm), resp,
                           std::nullopt, req_had_fingerprint(req),
                           byoio::stun::request_password_algorithm(req),
                           byoio::stun::request_names_password_algorithm(req));
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::finish_response(
    TransportAddress to, const TxnId& txn, bool had_integrity,
    const std::optional<std::string>& username, const std::optional<std::string>& realm,
    const TurnMessage& resp, const std::optional<Bytes>& request_key, bool had_fingerprint,
    std::uint16_t request_algorithm, bool response_sha256) {
    auto enc_r = byoio::turn::encode(resp);
    if (!enc_r) return enc_r.error();
    Bytes enc = std::move(enc_r.value());
    // RFC 8489 §9.2.4's final paragraph (inherited via RFC 8656 §5): a
    // response carries MESSAGE-INTEGRITY-SHA256 unless the request was
    // processed as though PASSWORD-ALGORITHM was MD5 (because it named
    // neither PASSWORD-ALGORITHMS nor PASSWORD-ALGORITHM) -- then
    // MESSAGE-INTEGRITY is used instead. The key is the one the request
    // authenticated with: `request_key` when the caller kept it (a deferred
    // Allocate), else the long-term key for the request's username, derived
    // under the algorithm it named. For short-term or unauthenticated
    // requests (no creds) there is none, and nothing is signed.
    if (had_integrity && (request_key || creds_ != nullptr) && username && realm &&
        *realm == default_realm_) {
        auto key = request_key ? request_key
                               : byoio::stun::long_term_key_of(*creds_, *username, default_realm_,
                                                               request_algorithm, crypto_);
        if (key) {
            // A client that authenticated its request discards an unsigned
            // response, so one that cannot be signed must not go out -- nor
            // be cached as if it were the answer to this request.
            if (auto r = byoio::stun::add_long_term_response_integrity(enc, to_span(*key),
                                                                       response_sha256, crypto_);
                !r) {
                return r.error();
            }
        }
    }
    // RFC 8489 §7 (inherited via RFC 8656 §5): echo FINGERPRINT on the
    // response when the request used the extension, so fingerprinting
    // clients can verify responses per §6.3. Same rule as above: a response
    // that cannot carry it is not sent.
    if (had_fingerprint) {
        if (auto r = add_fingerprint(enc, crypto_); !r) return r.error();
    }
    // RFC 8489 §6.3.1 (inherited via RFC 8656 §5): retransmission
    // caching "is inappropriate for any requests that are not
    // authenticated" -- but a *success* response reflects committed
    // server state and MUST replay for a retransmission (reprocessing
    // an Allocate retransmission would wrongly 437). So: success
    // responses always cache; error responses cache only when the
    // request was authenticated (an unsigned 401 challenge is cheap to
    // rebuild and is the spoof-flood vector). The cache is capped so a
    // flood of unique (source, txn) pairs cannot grow it without bound.
    if (had_integrity || resp.cls == MsgClass::Success) {
        cache_response({to, txn}, {enc, now() + cache_ttl_});
    }
    outbound_.push_back({to, std::move(enc)});
    return {};
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::send_error(const TurnMessage& req,
                                                           TransportAddress src, std::uint16_t code,
                                                           std::string_view reason) {
    TurnMessage resp;
    resp.method = req.method;
    resp.cls = MsgClass::Error;
    resp.txn_id = req.txn_id;
    resp.attrs.push_back(make_error_code(code, std::string{reason}));
    if (code == 401 || code == 438) {
        // RFC 8489 §9.2.4: a challenge carries REALM, a NONCE and the
        // password algorithms -- the list the request under that nonce has to
        // carry back.
        byoio::stun::add_challenge_attributes(resp, default_realm_, src, now(),
                                              offered_algorithms(), nonces_, crypto_);
    }
    if (code == 420) {
        // RFC 8489 §6.3.1: the 420 "includes an UNKNOWN-ATTRIBUTES attribute
        // in the response that lists the unknown comprehension-required
        // attributes"; RFC 8656 §7.4 has the client read the list to learn
        // which attribute the server lacks.
        std::vector<std::uint16_t> types;
        for (const auto& a : req.attrs) {
            if (attr_unsupported(a.type)) types.push_back(a.type);
        }
        resp.attrs.push_back(make_unknown_attributes(std::move(types)));
    }
    return send_response(req, src, resp, code != 401);
}

template <class CP>
inline std::string TurnServerAgent<CP>::realm_of(const TurnMessage& req) const {
    if (auto r = text_attr(req, kAttrRealm)) return *r;
    return default_realm_;
}

}  // namespace byoio::turn
