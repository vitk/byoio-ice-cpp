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
#include "byoio/stun/validate.hpp"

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
    // `server` has no default member initializer, and that is on purpose: a
    // command is sent somewhere, so a braced command which leaves the server
    // out is warned of under -Wextra, where one which leaves out the rest
    // compiles, since the credentials and the flags all have defaults:
    // `StunClientCmd{.server = a}` is the whole command (IceAgentConfig says
    // when a field gets a default and when it does not).
    TransportAddress server;
    std::optional<std::string> username{};  // short-term or long-term
    std::optional<std::string> password{};  // short-term key / long-term pw
    std::string realm{};                    // learned from 401 challenge
    std::string nonce{};                    // learned from 401/438 challenge
    bool fingerprint = false;
    bool long_term = false;  // Start with an anonymous challenge probe when nonce is unknown.
    // The password algorithms of the challenge that was answered, and the
    // algorithm chosen from its list (RFC 8489 §9.2.5), as
    // read_challenge_algorithms() reports them. Both empty for a first request
    // (§9.2.3.1) and for one answered by a challenge that listed none. With
    // them the request carries both attributes and MESSAGE-INTEGRITY-SHA256.
    // (Given initialisers so that a shorter braced `StunClientCmd{...}`
    // compiles under -Wextra.)
    std::optional<PwdAlgorithms> password_algorithms = std::nullopt;
    std::optional<std::uint16_t> password_algorithm = std::nullopt;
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
    explicit StunClientTransaction(StunClientCmd cmd, RetxPolicy rp, TimePoint now)
        : cmd_(std::move(cmd)), retx_policy_(rp) {
        now_ = now;
    }

    result<void, Error> handle_read(RawDatagram dg) {
        if (done_) return {};
        if (dg.from != cmd_.server) return {};
        if (!is_stun(to_span(dg.data))) return {};
        auto r = decode(to_span(dg.data));
        if (!r) return {};
        const auto& msg = r.value();
        if (msg.txn_id != txn_id_) return {};  // not our transaction
        // Everything past the transaction-id match is the shared pipeline
        // (RFC 8489 §6.3 + §9.2.5) -- see stun/validate.hpp for why this
        // lives in one place.
        ResponseCheck check;
        check.request_method = kMethodBinding;  // send_request() never issues more
        check.response_method = msg.method;
        check.response_cls = msg.cls;
        check.is_challenge_error =
            msg.cls == MsgClass::Error && is_challenge_code(peek_error_code(msg));
        check.require_fingerprint = cmd_.fingerprint;
        check.signed_request = !request_key_.empty();
        check.long_term = cmd_.long_term || !cmd_.realm.empty();
        check.require_sha256 = !request_key_.empty() && cmd_.password_algorithm.has_value();
        auto verdict = check_response(to_span(dg.data), check, to_span(request_key_), crypto_);
        if (!verdict) return {};  // defensive: malformed counts as a discard
        if (verdict.value() == ResponseVerdict::Discard) return {};
        if (verdict.value() == ResponseVerdict::IntegrityViolated) {
            // RFC 8489 §9.2.5: the response is discarded as if never received
            // (retransmission continues), but if every response is discarded
            // the eventual timeout must report the violation instead of a
            // plain timeout.
            saw_integrity_violation_ = true;
            return {};
        }
        retx_.cancel();
        done_ = true;
        if (msg.cls == MsgClass::Success) {
            return handle_success(msg, to_span(dg.data));
        }
        return handle_error(msg);
    }

    result<void, Error> handle_write(StunClientCmd cmd) {
        if ((cmd.long_term || !cmd.realm.empty()) && (!cmd.username || !cmd.password))
            return Error{ErrorCategory::Invalid, 0,
                         "long-term authentication requires credentials"};
        if (cmd.long_term && !cmd.nonce.empty() && cmd.realm.empty())
            return Error{ErrorCategory::Invalid, 0, "a long-term nonce requires a realm"};
        if (cmd.password_algorithm && !cmd.long_term && cmd.realm.empty())
            return Error{ErrorCategory::Invalid, 0,
                         "a password algorithm requires long-term authentication"};
        if (cmd.password_algorithm && !cmd.password_algorithms)
            return Error{ErrorCategory::Invalid, 0,
                         "a password algorithm requires the list it was chosen from"};
        if (cmd.password_algorithm && !password_algorithm_supported(*cmd.password_algorithm))
            return Error{ErrorCategory::Invalid, 0, "unsupported password algorithm"};
        cmd_ = std::move(cmd);
        auth_rounds_ = 0;
        done_ = false;
        return send_request();
    }

    result<void, Error> handle_event(std::monostate) { return {}; }

    result<void, Error> handle_timeout(TimePoint now) {
        now_ = now;
        if (done_) return {};
        if (!done_ && retx_.on_timeout(now)) {
            // Retransmit: re-enqueue the original encoded request.
            outbound_.push_back(Outbound{encoded_});
        }
        if (retx_.given_up()) {
            done_ = true;
            // RFC 8489 §9.2.5: "If all the responses received are discarded,
            // then instead of signaling a timeout after ending the
            // transaction, the layer MUST signal that the integrity
            // protection was violated."
            results_.push_back(
                {.kind = StunClientEvent::Kind::Timeout,
                 .srflx = {},
                 .alternate = {},
                 .error_code = 0,
                 .error = saw_integrity_violation_
                              ? Error{ErrorCategory::Auth, 0, "response integrity violated"}
                              : Error{ErrorCategory::Transaction, 0, "timeout"}});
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

    // Clock model (v0.6): each instance owns its time *by value*. The
    // constructor seeds it from Clock::now() (no frozen epoch); every
    // handle_timeout(t) advances it; set_now() is the explicit hook for
    // tests and adapters that deliver inputs without a timeout drive.
    // There are no pointers to owner members (moving the owner is safe)
    // and no reads of process-wide state after construction.
    static TimePoint seed_now() { return Clock::now(); }
    void set_now(TimePoint t) noexcept { now_ = t; }
    [[nodiscard]] TimePoint now() const noexcept { return now_; }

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
        m.txn_id = txn_id_ = random_txn_id(crypto_);
        if (cmd_.username && !probe) {
            // RFC 8489 §9.2.2 takes the key's username "as taken from the
            // USERNAME attribute": USERNAME is the bare username, and the realm
            // is carried separately in REALM (learned from the 401 challenge).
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
        // After a challenge that listed password algorithms the request
        // carries the list back and names the algorithm chosen from it (RFC
        // 8489 §9.2.5); a first request (§9.2.3.1), and one answered by a
        // challenge that listed none, does not.
        const bool names_algorithm =
            cmd_.password_algorithm.has_value() && !probe && !cmd_.realm.empty();
        if (names_algorithm) {
            replace_password_algorithm_attributes(m, *cmd_.password_algorithms,
                                                  *cmd_.password_algorithm);
        }
        Bytes key;
        if (cmd_.username && cmd_.password && !probe) {
            if (cmd_.realm.empty()) {
                // Short-term: key = password bytes.
                const auto& pw = *cmd_.password;
                key.assign(reinterpret_cast<const std::byte*>(pw.data()),
                           reinterpret_cast<const std::byte*>(pw.data()) + pw.size());
            } else if (cmd_.password_algorithm) {
                // Long-term, negotiated: the key of the algorithm the request
                // names (RFC 8489 §18.5.1).
                auto derived = long_term_key_for(*cmd_.username, cmd_.realm, *cmd_.password,
                                                 *cmd_.password_algorithm, crypto_);
                if (!derived) {
                    return Error{ErrorCategory::Invalid, 0, "unsupported password algorithm"};
                }
                key = std::move(derived.value());
            } else {
                // Long-term: key = ha1 = MD5(user:realm:password).
                key = long_term_key_md5(*cmd_.username, cmd_.realm, *cmd_.password, crypto_);
            }
        }
        auto enc_r = encode(m);
        if (!enc_r) return enc_r.error();
        Bytes enc = std::move(enc_r.value());
        if (!key.empty()) {
            // RFC 8489 §9.2.5: a request that names a password algorithm is
            // authenticated with MESSAGE-INTEGRITY-SHA256; any other with
            // MESSAGE-INTEGRITY.
            auto r = names_algorithm ? add_message_integrity_sha256(enc, to_span(key), crypto_)
                                     : add_message_integrity(enc, to_span(key), crypto_);
            if (!r) return r.error();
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

    result<void, Error> handle_success(const StunMessage& msg, ByteSpan raw) {
        // RFC 8489 §6.3.3: "For the Binding method, the client checks that
        // the XOR-MAPPED-ADDRESS attribute is present in the response."
        // Without one there is no mapped address to report, so the
        // transaction fails. Reporting Success with a default address
        // (0.0.0.0:0) made the ICE gatherer emit a server-reflexive
        // candidate at it.
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrXorMappedAddress) {
                if (const auto* x = std::get_if<XorMappedAddr>(&a.value)) {
                    emit(StunClientEvent{StunClientEvent::Kind::Success, x->addr, {}, 0, Error{}});
                    return {};
                }
            }
        }
        // RFC 8489 §6.3.3: of the mapped address, "If it is an unsupported
        // address family, the attribute SHOULD be ignored." decode() leaves one
        // of a family no reader reads out of the response, so it is a success
        // without a mapped address; said here by its cause, where the attribute
        // was there and could not be read.
        if (const auto family = detail::raw_address_family(raw, kAttrXorMappedAddress);
            family && !byoio::core::is_supported_family_byte(*family)) {
            emit(StunClientEvent{
                StunClientEvent::Kind::Error,
                {},
                {},
                0,
                Error{ErrorCategory::Parse, 0,
                      "Binding success whose XOR-MAPPED-ADDRESS names an unsupported address "
                      "family"}});
            return {};
        }
        emit(StunClientEvent{
            StunClientEvent::Kind::Error,
            {},
            {},
            0,
            Error{ErrorCategory::Parse, 0, "Binding success without XOR-MAPPED-ADDRESS"}});
        return {};
    }

    // End the transaction on a challenge that will not be answered.
    result<void, Error> fail_challenge(std::uint16_t code, std::string_view why) {
        done_ = true;
        retx_.cancel();
        emit(StunClientEvent{StunClientEvent::Kind::Error,
                             {},
                             {},
                             code,
                             Error{ErrorCategory::Auth, code, std::string{why}}});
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
            // RFC 8489 §9.2.5 has the nonce cookie tested first. A challenge
            // whose nonce announces password algorithms but lists none had the
            // list taken away on the road (§9.2.1), and one listing nothing a
            // key can be derived for cannot be answered: the client "MUST NOT
            // retry the request with a new transaction".
            auto algorithms = read_challenge_algorithms(msg, nonce);
            if (algorithms.refuse) return fail_challenge(code, algorithms.refusal);
            // RFC 8489 §9.2.5: changing only the nonce does not authorize
            // another 401 retry. A 438 renews the nonce independently.
            if (!cmd_.username || !cmd_.password || !has_realm ||
                !retry_authentication_challenge(code, request_realm_, realm, nonce, auth_rounds_)) {
                return fail_challenge(code, "invalid or repeated authentication challenge");
            }
            ++auth_rounds_;
            cmd_.realm = std::move(realm);
            cmd_.nonce = std::move(nonce);
            // A challenge that lists password algorithms is negotiated with.
            // One that lists none leaves what an earlier one negotiated in
            // place: §9.2.5 has every request after a listed challenge signed
            // with MESSAGE-INTEGRITY-SHA256 only.
            if (algorithms.listed) {
                cmd_.password_algorithms = std::move(algorithms.listed);
                cmd_.password_algorithm = algorithms.algorithm;
            }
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
    TimePoint now_{seed_now()};  // last-seen time (handle_timeout advances)
    TxnId txn_id_{};
    Bytes encoded_;
    std::string request_realm_;
    std::size_t auth_rounds_ = 0;
    Bytes request_key_;  // key used to sign the outstanding request, if any
    RetxState retx_{retx_policy_};
    std::deque<Outbound> outbound_;
    std::deque<StunClientEvent> results_;
    bool done_ = false;
    // RFC 8489 §9.2.5: set when a response failed integrity verification
    // (all responses discarded); the terminal timeout reports the violation
    // instead of a plain timeout.
    bool saw_integrity_violation_ = false;
    CP crypto_{};
};

static_assert(byoio::core::Protocol<StunClientTransaction<byoio::crypto::OpenSSLCrypto>,
                                    RawDatagram, StunClientCmd, std::monostate>);

}  // namespace byoio::stun
