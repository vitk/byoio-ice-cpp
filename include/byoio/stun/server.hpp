// byoio::stun — STUN server agent state machine (RFC 8489).
//
// StunServerAgent is a sans-IO Protocol that processes incoming Binding requests
// and produces success or error responses.  It tracks recent transaction IDs
// (last 40s) for retransmission-idempotent replies (RFC 8489 §6.3.1), builds
// a success response with XOR-MAPPED-ADDRESS = the request's source transport
// address, and error responses (400/401/420/500/etc.) with appropriate attrs.
// Authentication is delegated to an injected CredentialPolicy.  A MethodHandler
// concept lets the TURN server (and custom usages) register handlers for
// extra methods, so the STUN server is the base the TURN server builds on.
//
// No sockets: the adapter reads datagrams, calls handle_read(), drains
// poll_write() for response bytes, and poll_event() for server-side signals.
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/concepts.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/crypto_provider.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/stun/nonce.hpp"
#include "byoio/stun/retx.hpp"

namespace byoio::stun {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::result;
using byoio::core::to_span;
using byoio::core::TransportAddress;

// ---- Types pushed in by the adapter ----

// A datagram received from the wire (from a client).
struct ServerDatagram {
    TransportAddress from;
    Bytes data;
};

// ---- Types pulled out by the adapter ----

// Outbound response bytes to send to a client.
struct ServerOutbound {
    TransportAddress to;
    Bytes bytes;
};

// A signal surfaced via poll_event() (e.g. a transaction-id cache eviction).
struct ServerSignal {
    enum class Kind { None } kind;
};

// ---- Credential policy (injected; authenticates requests) ----
// Returns the long-term key for the given username+realm, or nullopt to reject.
// The default policy rejects all long-term requests (short-term has no auth).
class CredentialPolicy {
public:
    virtual ~CredentialPolicy() = default;
    // The key a SIP system keeps (RFC 8489 §9.2.2): MD5 of the username, the
    // realm and the password (§18.5.1), which serves MD5 alone.
    [[nodiscard]] virtual std::optional<Bytes> long_term_key(std::string_view /*username*/,
                                                             std::string_view /*realm*/) const {
        return std::nullopt;
    }
    // The key kept for `username` in `realm` under `algorithm` (§18.5.1): 16
    // bytes under MD5, 32 under SHA-256, each a hash of the same three
    // fields, which a server can store in place of the password. Both
    // servers take the key a request is authenticated with, and its response
    // is signed with, from here before they derive one from
    // long_term_password(). The default is long_term_key() for MD5 and
    // nothing otherwise, so a policy that overrides long_term_key() alone
    // serves what it did. One that keeps derived keys overrides this, and
    // lists the algorithms it keeps them for in password_algorithms().
    [[nodiscard]] virtual std::optional<Bytes> stored_long_term_key(std::string_view username,
                                                                    std::string_view realm,
                                                                    std::uint16_t algorithm) const {
        if (algorithm != kPwdAlgMd5) return std::nullopt;
        return long_term_key(username, realm);
    }
    // The password algorithms this server has keys for (RFC 8489 §9.2.4,
    // §18.5.1), most preferred first. Every 401 and 438 lists them as
    // PASSWORD-ALGORITHMS, and the nonce cookie announces the feature (§9.2).
    // MD5 alone by default: it is the only algorithm a key from
    // long_term_key() serves. A policy that keeps a key under another
    // algorithm -- through stored_long_term_key() or long_term_password() --
    // lists it here.
    [[nodiscard]] virtual std::vector<std::uint16_t> password_algorithms() const {
        return {kPwdAlgMd5};
    }
    // The user's password in `realm`, for when stored_long_term_key() has no
    // key for the user: the key is derived from it (§18.5.1). A policy that
    // keeps H(A1) alone (§9.2.2) has none.
    [[nodiscard]] virtual std::optional<std::string> long_term_password(
        std::string_view /*username*/, std::string_view /*realm*/) const {
        return std::nullopt;
    }
};

// ---- Method handler concept (lets TURN register extra methods) ----
// A handler receives the decoded request + source and emits a response message
// (success or error).  The agent adds MESSAGE-INTEGRITY/FINGERPRINT if needed.
template <class H>
concept MethodHandler = requires(H& h, const StunMessage& req, TransportAddress src) {
    { h.handle(req, src) } -> std::same_as<std::optional<StunMessage>>;
};

// ---- The sans-IO server agent ----
//
// Protocol<Rin=ServerDatagram, Win=std::monostate, Ein=std::monostate,
//   Rout=ServerSignal, Wout=ServerOutbound, Error=Error, Time=TimePoint>.
template <class CP = byoio::crypto::OpenSSLCrypto>
class StunServerAgent {
public:
    using rin_type = ServerDatagram;
    using win_type = std::monostate;
    using ein_type = std::monostate;
    using rout_type = ServerSignal;
    using wout_type = ServerOutbound;
    using eout_type = ServerSignal;
    using error_type = Error;
    using time_type = TimePoint;

    StunServerAgent() = default;
    explicit StunServerAgent(CredentialPolicy* creds, std::string realm = "example.org")
        : creds_(creds), default_realm_(std::move(realm)) {
        if (default_realm_.empty()) throw std::invalid_argument("empty authentication realm");
    }

    result<void, Error> handle_read(ServerDatagram dg) {
        if (!is_stun(to_span(dg.data))) return {};
        auto r = decode(to_span(dg.data));
        if (!r) return {};  // malformed -> silently discard
        const auto& req = r.value();
        // Only Request class is processed by a server.
        if (req.cls != MsgClass::Request) return {};
        // Retransmission idempotency: if we've seen this (source, txn id) pair
        // recently, re-send the cached response (RFC 8489 §6.3.1). Keying by
        // txn id *and* source -- not txn id alone -- matters: two different
        // clients whose transaction ids happen to collide must never receive
        // each other's cached response (which could leak the first client's
        // XOR-MAPPED-ADDRESS, among other things).
        auto cached = txn_cache_.find({dg.from, req.txn_id});
        if (cached != txn_cache_.end()) {
            outbound_.push_back(ServerOutbound{dg.from, cached->second.response});
            return {};
        }
        return dispatch(req, dg.from, to_span(dg.data));
    }

    result<void, Error> handle_write(std::monostate) { return {}; }
    result<void, Error> handle_event(std::monostate) { return {}; }

    result<void, Error> handle_timeout(TimePoint now) {
        now_ = now;
        // Evict expired (source, txn id) cache entries (older than 40s).
        for (auto it = txn_cache_.begin(); it != txn_cache_.end();) {
            if (now >= it->second.expiry) {
                it = txn_cache_.erase(it);
            } else {
                ++it;
            }
        }
        return {};
    }

    std::optional<ServerOutbound> poll_write() {
        if (!outbound_.empty()) {
            auto o = std::move(outbound_.front());
            outbound_.pop_front();
            return o;
        }
        return std::nullopt;
    }
    std::optional<ServerSignal> poll_read() { return std::nullopt; }
    std::optional<ServerSignal> poll_event() { return std::nullopt; }

    std::optional<TimePoint> poll_timeout() {
        if (txn_cache_.empty()) return std::nullopt;
        // Next cache expiry.
        std::optional<TimePoint> best;
        for (const auto& [id, entry] : txn_cache_) {
            if (!best || entry.expiry < *best) best = entry.expiry;
        }
        return best;
    }

    result<void, Error> close() { return {}; }

    // Clock model (v0.6): each instance owns its time *by value*. The
    // constructor seeds it from Clock::now() (no frozen epoch); every
    // handle_timeout(t) advances it; set_now() is the explicit hook for
    // tests and adapters that deliver inputs without a timeout drive.
    // There are no pointers to owner members (moving the owner is safe)
    // and no reads of process-wide state after construction.
    static TimePoint seed_now() { return Clock::now(); }
    void set_now(TimePoint t) noexcept { now_ = t; }
    [[nodiscard]] TimePoint now() const noexcept { return now_; }

    // Register a handler for a method (replaces default Binding handler).
    void set_method_handler(
        std::uint16_t method,
        std::function<std::optional<StunMessage>(const StunMessage&, TransportAddress)> handler) {
        handlers_[method] = std::move(handler);
    }

private:
    void enqueue(TransportAddress to, Bytes b) {
        outbound_.push_back(ServerOutbound{to, std::move(b)});
    }

    result<void, Error> dispatch(const StunMessage& req, TransportAddress src, ByteSpan raw) {
        // RFC 8489 §9.2.4: when a CredentialPolicy is configured, every request
        // must be authenticated before being dispatched. An agent with no
        // policy remains an intentionally unauthenticated responder (e.g. a
        // public Binding service) — that mode is unchanged.
        if (creds_ != nullptr) {
            if (auto rejected = authenticate(req, src, raw)) return *rejected;
        }
        // RFC 8489 §6.3: "Once the authentication checks are done, the STUN
        // agent checks for unknown attributes" -- the 420 scan runs after
        // authentication, so an unsigned request with unknown attributes is
        // challenged with 401 first, not given a free 420 oracle.
        for (const auto& a : req.attrs) {
            if (attr_comprehension_required(a.type) && !is_known_attr(a.type)) {
                return send_error(req, src, 420, "Unknown Attribute");
            }
        }
        // Find a handler for this method.
        auto hit = handlers_.find(req.method);
        if (hit != handlers_.end()) {
            auto resp = hit->second(req, src);
            if (resp) return send_response(req, src, *resp);
            return {};
        }
        // Default: Binding.
        if (req.method == kMethodBinding) return handle_binding(req, src);
        // Unknown method -> 400.
        return send_error(req, src, 400, "Bad Request");
    }

    // Authenticate `req` per RFC 8489 §9.2.4 (long-term credential mechanism).
    // Returns a short-circuiting error result if authentication fails/is
    // incomplete, or nullopt if `req` is authenticated and dispatch should
    // proceed.
    std::optional<result<void, Error>> authenticate(const StunMessage& req, TransportAddress src,
                                                    ByteSpan raw) {
        // RFC 8489 §9.2.4, first bullet: a request with no integrity attribute
        // is answered with 401. A request may carry MESSAGE-INTEGRITY,
        // MESSAGE-INTEGRITY-SHA256 or, during migration, both; which one
        // authenticated it is decided in authenticate_long_term_request().
        if (!has_attr(req, kAttrMessageIntegritySha256) && !has_attr(req, kAttrMessageIntegrity)) {
            return send_error(req, src, 401, "Unauthenticated");
        }
        auto username = text_attr(req, kAttrUsername);
        if (!username || !has_attr(req, kAttrRealm) || !has_attr(req, kAttrNonce)) {
            return send_error(req, src, 400, "Bad Request");
        }
        if (realm_of(req) != default_realm_) return send_error(req, src, 401, "Unauthenticated");
        // RFC 8489 §9.2.4 from the third bullet to the last: the password
        // algorithm check, the key, the integrity, the nonce. Written once for
        // both servers (byoio/stun/auth.hpp).
        const auto auth = authenticate_long_term_request(*creds_, *username, default_realm_,
                                                         *text_attr(req, kAttrNonce), req, raw, src,
                                                         now(), crypto_, nonces_);
        if (auth.error) return send_error(req, src, auth.error, auth.reason);
        return std::nullopt;
    }

    // Binding success: XOR-MAPPED-ADDRESS = request source.
    result<void, Error> handle_binding(const StunMessage& req, TransportAddress src) {
        StunMessage resp;
        resp.method = kMethodBinding;
        resp.cls = MsgClass::Success;
        resp.txn_id = req.txn_id;
        resp.attrs.push_back({kAttrXorMappedAddress, XorMappedAddr{src}});
        return send_response(req, src, resp);
    }

    result<void, Error> send_response(const StunMessage& req, TransportAddress src,
                                      const StunMessage& resp, bool sign = true) {
        auto enc_r = encode(resp);
        if (!enc_r) return enc_r.error();
        Bytes enc = std::move(enc_r.value());
        // RFC 8489 §9.2.4's final paragraph: a response carries
        // MESSAGE-INTEGRITY-SHA256 unless the request was processed as though
        // PASSWORD-ALGORITHM was MD5 (because it contained neither
        // PASSWORD-ALGORITHMS nor PASSWORD-ALGORITHM) -- then MESSAGE-INTEGRITY
        // is used instead. The key is the one the request authenticated with:
        // the long-term key for its username, derived under the algorithm the
        // request names, or MD5.
        const bool has_integrity =
            has_attr(req, kAttrMessageIntegritySha256) || has_attr(req, kAttrMessageIntegrity);
        if (sign && has_integrity && creds_ && realm_of(req) == default_realm_) {
            // Long-term: the key for the username that authenticated the
            // request. Sign exactly once (authenticate() already rejected
            // malformed/multi-USERNAME requests, but a duplicated USERNAME
            // here used to append a second -- malformed -- integrity attribute
            // to the response), and propagate a signing failure instead of
            // sending the response unsigned.
            for (const auto& a : req.attrs) {
                if (a.type != kAttrUsername) continue;
                if (const auto* t = std::get_if<TextAttr>(&a.value)) {
                    auto key = long_term_key_of(*creds_, t->s, default_realm_,
                                                request_password_algorithm(req), crypto_);
                    if (key) {
                        auto r = add_long_term_response_integrity(
                            enc, to_span(*key), request_names_password_algorithm(req), crypto_);
                        if (!r) return r.error();
                    }
                    break;
                }
            }
        }
        // RFC 8489 §7: when the request used the FINGERPRINT extension, echo
        // it on the response so fingerprinting clients can keep verifying
        // responses per §6.3 (such a client discards a response without it).
        if (has_attr(req, kAttrFingerprint)) {
            if (auto r = add_fingerprint(enc, crypto_); !r) return r.error();
        }
        // Cache for retransmission idempotency (40s, RFC 8489 §6.3.1), keyed
        // by (source, txn id) -- see the lookup in handle_read() for why.
        // RFC 8489 §6.3.1: retransmission caching "is inappropriate for any
        // requests that are not authenticated" -- but a *success* response
        // reflects committed state and must replay for a retransmission, so
        // only error responses skip the cache when the request was
        // unauthenticated (an unsigned 401/420 is cheap to rebuild and is
        // the spoof-flood vector). The cache is capped against unbounded
        // growth either way.
        const bool authenticated =
            has_attr(req, kAttrMessageIntegrity) || has_attr(req, kAttrMessageIntegritySha256);
        if (authenticated || resp.cls == MsgClass::Success) {
            cache_response({src, req.txn_id}, {enc, now() + std::chrono::seconds(40)});
        }
        enqueue(src, std::move(enc));
        return {};
    }

    result<void, Error> send_error(const StunMessage& req, TransportAddress src, std::uint16_t code,
                                   std::string_view reason) {
        StunMessage resp;
        resp.method = req.method;
        resp.cls = MsgClass::Error;
        resp.txn_id = req.txn_id;
        resp.attrs.push_back({kAttrErrorCode, ErrorCode{code, std::string{reason}}});
        if (code == 401 || code == 438) {
            // RFC 8489 §9.2.4: a challenge carries REALM, a NONCE and the
            // password algorithms -- the list the request under that nonce has
            // to carry back.
            add_challenge_attributes(resp, default_realm_, src, now(), offered_algorithms(),
                                     nonces_, crypto_);
        }
        if (code == 420) {
            // Unknown Attribute: list the unknown comprehension-required attrs.
            UnknownAttrs ua;
            for (const auto& a : req.attrs) {
                if (attr_comprehension_required(a.type) && !is_known_attr(a.type)) {
                    ua.types.push_back(a.type);
                }
            }
            resp.attrs.push_back({kAttrUnknownAttributes, std::move(ua)});
        }
        return send_response(req, src, resp, code != 401);
    }

    // The password algorithms a challenge lists (RFC 8489 §9.2.4); an agent
    // with no policy offers none.
    [[nodiscard]] std::vector<std::uint16_t> offered_algorithms() const {
        return creds_ ? offered_password_algorithms(*creds_) : std::vector<std::uint16_t>{};
    }

    // Extract the REALM from a request (or use the server's default).
    std::string realm_of(const StunMessage& req) const {
        for (const auto& a : req.attrs) {
            if (a.type == kAttrRealm) {
                if (const auto* t = std::get_if<TextAttr>(&a.value)) return t->s;
            }
        }
        return default_realm_;
    }

    static std::optional<std::string> text_attr(const StunMessage& req, std::uint16_t type) {
        for (const auto& a : req.attrs) {
            if (a.type == type) {
                if (const auto* t = std::get_if<TextAttr>(&a.value)) return t->s;
            }
        }
        return std::nullopt;
    }

    static bool has_attr(const StunMessage& req, std::uint16_t type) noexcept {
        for (const auto& a : req.attrs) {
            if (a.type == type) return true;
        }
        return false;
    }

    static bool attr_comprehension_required(std::uint16_t type) noexcept { return type < 0x8000; }
    // Shared with TurnServerAgent via attr.hpp so the 420 decisions cannot
    // drift (this list previously omitted RFC 8445's PRIORITY/USE-CANDIDATE,
    // making the server 420 every ICE connectivity check).
    static bool is_known_attr(std::uint16_t type) noexcept {
        return byoio::stun::is_known_stun_attr(type);
    }

    struct CacheEntry {
        Bytes response;
        TimePoint expiry;
    };

    // Insert into the retransmission cache with a size cap: first drop
    // already-expired entries, then the soonest-expiring one, so a flood of
    // unique authenticated (source, txn) pairs cannot grow it without bound.
    void cache_response(const std::pair<TransportAddress, TxnId>& key, CacheEntry entry) {
        if (txn_cache_.size() >= cache_capacity_) {
            for (auto it = txn_cache_.begin(); it != txn_cache_.end();) {
                it = now() >= it->second.expiry ? txn_cache_.erase(it) : std::next(it);
            }
            while (txn_cache_.size() >= cache_capacity_) {
                auto victim = txn_cache_.begin();
                for (auto it = txn_cache_.begin(); it != txn_cache_.end(); ++it) {
                    if (it->second.expiry < victim->second.expiry) victim = it;
                }
                txn_cache_.erase(victim);
            }
        }
        txn_cache_[key] = std::move(entry);
    }
    static constexpr std::size_t cache_capacity_ = 1024;

    CredentialPolicy* creds_ = nullptr;
    std::string default_realm_{"example.org"};
    // Declared BEFORE nonces_: the nonce validator seeds its secret from
    // this object in the member-init list, and members initialize in
    // declaration order.
    CP crypto_{};
    ServerNonces<CP> nonces_{crypto_};  // default member init: always valid, never mis-ordered
    // Keyed by (source, txn id), not txn id alone -- see send_response()/
    // handle_read() for why.
    std::map<std::pair<TransportAddress, TxnId>, CacheEntry> txn_cache_;
    std::map<std::uint16_t,
             std::function<std::optional<StunMessage>(const StunMessage&, TransportAddress)>>
        handlers_;
    std::deque<ServerOutbound> outbound_;
    TimePoint now_{seed_now()};  // last-seen time (handle_timeout advances)
};

// Compile-time check that the default instantiation satisfies the sans-IO Protocol
// concept.  Outside the class body (Clang needs a complete type).
static_assert(byoio::core::Protocol<StunServerAgent<byoio::crypto::OpenSSLCrypto>, ServerDatagram,
                                    std::monostate, std::monostate>);

}  // namespace byoio::stun
