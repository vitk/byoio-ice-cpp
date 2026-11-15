// byoio::stun — STUN client transaction state machine (RFC 8489).
//
// StunClientTransaction is a sans-IO Protocol that owns one STUN transaction
// (typically a Binding request): it encodes the request with short- or long-term
// credentials + optional FINGERPRINT, retransmits over UDP per RetxPolicy,
// correlates the response by transaction id, and emits Success (with the
// server-reflexive address from XOR-MAPPED-ADDRESS), Error (with code),
// AlternateServer (from a 300 response), or Timeout.  No sockets.
//
// For long-term auth, the caller supplies credentials; on a 401/438 challenge
// the transaction learns the realm+nonce, recomputes ha1, and re-issues the
// request with a fresh transaction id (transparent to the caller).
#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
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
#include "byoio/stun/retx.hpp"
#include "byoio/stun/txn_id.hpp"

namespace byoio::stun {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::result;
using byoio::core::to_span;
using byoio::core::TransportAddress;
using byoio::stun::kDefaultRetxPolicy;
using byoio::stun::RetxPolicy;
using byoio::stun::RetxState;

// ---- Types pushed in by the adapter / application ----

// A datagram received from the wire.
struct RawDatagram {
    TransportAddress from;
    Bytes data;
};

// Application command: start a Binding transaction (with optional credentials
// and a flag to add FINGERPRINT).
struct StunClientCmd {
    TransportAddress server;
    std::optional<std::string> username;  // short-term or long-term
    std::optional<std::string> password;  // short-term key / long-term pw
    std::string realm;                    // learned from 401 challenge
    std::string nonce;                    // learned from 401/438 challenge
    bool fingerprint = false;
    bool long_term = false;  // Start with an anonymous challenge probe when nonce is unknown.
};

// ---- Types pulled out by the adapter ----

struct StunClientEvent {
    enum class Kind { Success, Error, AlternateServer, Timeout } kind;
    TransportAddress srflx;      // Success: server-reflexive address from XOR-MAPPED-ADDRESS
    TransportAddress alternate;  // AlternateServer: from a 300 response
    std::uint16_t error_code = 0;
    Error error;  // Error/Timeout detail
};

struct Outbound {
    Bytes bytes;
};

// ---- The sans-IO state machine ----
//
// Protocol<Rin=RawDatagram, Win=StunClientCmd, Ein=std::monostate,
//   Rout=StunClientEvent, Wout=Outbound, Error=Error, Time=TimePoint>.
template <class CP = byoio::crypto::OpenSSLCrypto>
class StunClientTransaction {
public:
    using rin_type = RawDatagram;
    using win_type = StunClientCmd;
    using ein_type = std::monostate;
    using rout_type = StunClientEvent;
    using wout_type = Outbound;
    using eout_type = StunClientEvent;
    using error_type = Error;
    using time_type = TimePoint;

    StunClientTransaction() = default;
    explicit StunClientTransaction(StunClientCmd cmd, RetxPolicy rp = kDefaultRetxPolicy)
        : cmd_(std::move(cmd)), retx_policy_(rp) {}

    result<void, Error> handle_read(RawDatagram dg) {
        if (done_) return {};
        if (dg.from != cmd_.server) return {};
        if (!is_stun(to_span(dg.data))) return {};
        auto r = decode(to_span(dg.data));
        if (!r) return {};
        const auto& msg = r.value();
        if (msg.txn_id != txn_id_) return {};  // not our transaction
        // RFC 8489 §6.3: only Success/Error responses can conclude a client
        // transaction; a Request/Indication echoing our transaction id (e.g.
        // forged, or a mischievous/broken peer) must never cancel
        // retransmission or finalize us.
        if (msg.cls != MsgClass::Success && msg.cls != MsgClass::Error) return {};
        // The response method must match the request's (always Binding, since
        // send_request() never issues anything else): a Success/Error response
        // for a different method that happens to echo our transaction id (e.g.
        // a TURN Allocate success reusing a colliding txn id) must not be
        // mistaken for the outcome of this Binding transaction.
        if (msg.method != kMethodBinding) return {};
        // RFC 8489 §6.3: "If the FINGERPRINT extension is being used, the
        // agent checks that the FINGERPRINT attribute is present and contains
        // the correct value. If any errors are detected, the message is
        // silently discarded." Being used = our request carried it.
        if (cmd_.fingerprint) {
            auto fp = verify_fingerprint(to_span(dg.data), crypto_);
            if (!fp || !fp.value()) return {};
        }
        // RFC 8489 §9.1.4 / §9.2.5: once a request carried credentials, the
        // response (success or error) must be re-authenticated with the same
        // key before being trusted; on mismatch/absence it is discarded as if
        // never received (retransmission continues). The 401/438 challenge
        // responses may be unsigned (RFC 8489 §9.2.4). If integrity is
        // supplied after a signed request, it must verify.
        if ((cmd_.long_term || !cmd_.realm.empty()) && cmd_.nonce.empty() &&
            msg.cls == MsgClass::Success)
            return {};
        if (!request_key_.empty()) {
            const bool exempt_challenge = msg.cls == MsgClass::Error &&
                                          is_challenge_code(peek_error_code(msg)) &&
                                          !has_attr(msg, kAttrMessageIntegrity) &&
                                          !has_attr(msg, kAttrMessageIntegritySha256);
            if (!exempt_challenge) {
                bool verified = false;
                if (!cmd_.realm.empty() && has_attr(msg, kAttrMessageIntegritySha256)) {
                    // RFC 8489 §9.2.5 (long-term): the response may carry either
                    // MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 regardless of
                    // which the request used. The HMAC function (SHA1 vs SHA256)
                    // and the password-key-derivation algorithm are independent
                    // axes (§9.2.2): absent PASSWORD-ALGORITHM negotiation (not
                    // implemented here), the key stays request_key_ -- the MD5
                    // ha1 already used to sign the request -- regardless of
                    // which integrity attribute authenticates the response.
                    auto v = verify_message_integrity_sha256(to_span(dg.data),
                                                             to_span(request_key_), crypto_);
                    verified = v && v.value();
                } else {
                    // RFC 8489 §9.1.4 (short-term): the response's algorithm MUST
                    // match what the request used. We only ever send
                    // MESSAGE-INTEGRITY for short-term requests, so looking only
                    // for it here and discarding anything else (e.g. a response
                    // that switched to MESSAGE-INTEGRITY-SHA256) is correct.
                    auto v =
                        verify_message_integrity(to_span(dg.data), to_span(request_key_), crypto_);
                    verified = v && v.value();
                }
                if (!verified) return {};  // discard: leave the transaction pending
            }
        }
        retx_.cancel();
        done_ = true;
        if (msg.cls == MsgClass::Success) {
            return handle_success(msg);
        }
        return handle_error(msg);
    }

    result<void, Error> handle_write(StunClientCmd cmd) {
        if ((cmd.long_term || !cmd.realm.empty()) && (!cmd.username || !cmd.password))
            return Error{ErrorCategory::Invalid, 0,
                         "long-term authentication requires credentials"};
        if (cmd.long_term && !cmd.nonce.empty() && cmd.realm.empty())
            return Error{ErrorCategory::Invalid, 0, "a long-term nonce requires a realm"};
        cmd_ = std::move(cmd);
        auth_rounds_ = 0;
        done_ = false;
        return send_request();
    }

    result<void, Error> handle_event(std::monostate) { return {}; }

    result<void, Error> handle_timeout(TimePoint now) {
        if (done_) return {};
        if (!done_ && retx_.on_timeout(now)) {
            // Retransmit: re-enqueue the original encoded request.
            outbound_.push_back(Outbound{encoded_});
        }
        if (retx_.given_up()) {
            done_ = true;
            results_.push_back({.kind = StunClientEvent::Kind::Timeout,
                                .srflx = {},
                                .alternate = {},
                                .error_code = 0,
                                .error = Error{ErrorCategory::Transaction, 0, "timeout"}});
        }
        return {};
    }

    std::optional<StunClientEvent> poll_read() {
        if (!results_.empty()) {
            auto e = std::move(results_.front());
            results_.pop_front();
            return e;
        }
        return std::nullopt;
    }
    std::optional<Outbound> poll_write() {
        if (!outbound_.empty()) {
            auto o = std::move(outbound_.front());
            outbound_.pop_front();
            return o;
        }
        return std::nullopt;
    }
    std::optional<StunClientEvent> poll_event() { return poll_read(); }

    std::optional<TimePoint> poll_timeout() {
        if (done_) return std::nullopt;
        return retx_.next_deadline();
    }

    result<void, Error> close() {
        retx_.cancel();
        done_ = true;
        return {};
    }

    [[nodiscard]] bool done() const noexcept { return done_; }
    [[nodiscard]] TxnId txn_id() const noexcept { return txn_id_; }

    // Injectable clock for deterministic tests; defaults to steady_clock::now.
    // Public so tests in another TU can set it without friendship gymnastics.
    static TimePoint& now() {
        static TimePoint t = Clock::now();
        return t;
    }

private:
    void emit(StunClientEvent e) { results_.push_back(std::move(e)); }
    void enqueue(Bytes b) { outbound_.push_back(Outbound{std::move(b)}); }

    // 401 (Unauthenticated) / 438 (Stale Nonce) are the long-term-auth
    // challenge codes; per RFC 8489 §9.2.5 the response to the first,
    // credential-less request is not itself integrity-protected.
    [[nodiscard]] static bool is_challenge_code(std::uint16_t code) noexcept {
        return code == 401 || code == 438;
    }

    // Peek the ERROR-CODE of an error response without the rest of handle_error()'s
    // side effects (alternate-server extraction, event emission).
    [[nodiscard]] static std::uint16_t peek_error_code(const StunMessage& msg) noexcept {
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrErrorCode) {
                if (const auto* e = std::get_if<ErrorCode>(&a.value)) return e->code;
            }
        }
        return 0;
    }

    [[nodiscard]] static bool has_attr(const StunMessage& msg, std::uint16_t type) noexcept {
        for (const auto& a : msg.attrs) {
            if (a.type == type) return true;
        }
        return false;
    }

    // Encode the Binding request with credentials + integrity + optional fingerprint.
    result<void, Error> send_request() {
        const bool probe = (cmd_.long_term || !cmd_.realm.empty()) && cmd_.nonce.empty();
        request_realm_ = probe ? "" : cmd_.realm;
        StunMessage m;
        m.method = kMethodBinding;
        m.txn_id = txn_id_ = random_txn_id();
        if (cmd_.username && !probe) {
            // RFC 5389 §15.4: USERNAME is the bare username; the realm is
            // carried separately in REALM (learned from the 401 challenge).
            AttrValue av{TextAttr{*cmd_.username}};
            m.attrs.push_back({kAttrUsername, std::move(av)});
        }
        // After a 401 challenge, cmd_.realm and cmd_.nonce are populated;
        // add them to the re-issued request so the server can validate.
        if (!cmd_.realm.empty() && !probe) {
            m.attrs.push_back({kAttrRealm, TextAttr{cmd_.realm}});
        }
        if (!cmd_.nonce.empty()) {
            m.attrs.push_back({kAttrNonce, TextAttr{cmd_.nonce}});
        }
        Bytes key;
        if (cmd_.username && cmd_.password && !probe) {
            if (cmd_.realm.empty()) {
                // Short-term: key = password bytes.
                const auto& pw = *cmd_.password;
                key.assign(reinterpret_cast<const std::byte*>(pw.data()),
                           reinterpret_cast<const std::byte*>(pw.data()) + pw.size());
            } else {
                // Long-term: key = ha1 = MD5(user:realm:password).
                key = long_term_key_md5(*cmd_.username, cmd_.realm, *cmd_.password, crypto_);
            }
        }
        Bytes enc = encode(m);
        if (!key.empty()) {
            if (auto r = add_message_integrity(enc, to_span(key), crypto_); !r) return r.error();
        }
        if (cmd_.fingerprint) {
            if (auto r = add_fingerprint(enc, crypto_); !r) return r.error();
        }
        encoded_ = enc;
        request_key_ = std::move(key);
        retx_.arm(now());
        enqueue(enc);
        return {};
    }

    result<void, Error> handle_success(const StunMessage& msg) {
        StunClientEvent ev{StunClientEvent::Kind::Success, {}, {}, 0, Error{}};
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrXorMappedAddress) {
                if (const auto* x = std::get_if<XorMappedAddr>(&a.value)) ev.srflx = x->addr;
            }
        }
        emit(ev);
        return {};
    }

    result<void, Error> handle_error(const StunMessage& msg) {
        std::uint16_t code = 0;
        std::optional<TransportAddress> alt;
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrErrorCode) {
                if (const auto* e = std::get_if<ErrorCode>(&a.value)) code = e->code;
            } else if (a.type == kAttrAlternateServer) {
                if (const auto* ma = std::get_if<MappedAddr>(&a.value)) alt = ma->addr;
            }
        }
        if (code == 401 || code == 438) {
            auto realm = cmd_.realm;
            std::string nonce;
            bool has_realm = false;
            for (const auto& a : msg.attrs) {
                if (a.type == kAttrRealm) {
                    if (const auto* value = std::get_if<TextAttr>(&a.value)) {
                        realm = value->s;
                        has_realm = true;
                    }
                } else if (a.type == kAttrNonce) {
                    if (const auto* value = std::get_if<TextAttr>(&a.value)) nonce = value->s;
                }
            }
            // RFC 8489 §9.2.5: changing only the nonce does not authorize
            // another 401 retry. A 438 renews the nonce independently.
            if (!cmd_.username || !cmd_.password || !has_realm ||
                !retry_authentication_challenge(code, request_realm_, realm, nonce, auth_rounds_)) {
                done_ = true;
                retx_.cancel();
                emit(StunClientEvent{StunClientEvent::Kind::Error,
                                     {},
                                     {},
                                     code,
                                     Error{ErrorCategory::Auth, code,
                                           "invalid or repeated authentication challenge"}});
                return {};
            }
            ++auth_rounds_;
            cmd_.realm = std::move(realm);
            cmd_.nonce = std::move(nonce);
            done_ = false;
            return send_request();
        }

        if (code == 300 && alt) {
            emit(StunClientEvent{StunClientEvent::Kind::AlternateServer, {}, *alt, 300, Error{}});
            return {};
        }
        emit(StunClientEvent{StunClientEvent::Kind::Error,
                             {},
                             {},
                             code,
                             Error{ErrorCategory::Transaction, code, "STUN error"}});
        return {};
    }

    StunClientCmd cmd_;
    RetxPolicy retx_policy_;
    TxnId txn_id_{};
    Bytes encoded_;
    std::string request_realm_;
    std::size_t auth_rounds_ = 0;
    Bytes request_key_;  // key used to sign the outstanding request, if any
    RetxState retx_{retx_policy_};
    std::deque<Outbound> outbound_;
    std::deque<StunClientEvent> results_;
    bool done_ = false;
    CP crypto_{};
};

static_assert(byoio::core::Protocol<StunClientTransaction<byoio::crypto::OpenSSLCrypto>,
                                    RawDatagram, StunClientCmd, std::monostate>);

}  // namespace byoio::stun
