// byoio::ice — stateful per-pair connectivity check transaction (client
// side), RFC 8445 §7.2.
//
// Sends one Binding request with retransmission (reusing
// byoio::stun::RetxPolicy/RetxState, the same machinery StunClientTransaction
// and TurnClient use), correlates the response by transaction id, and emits
// a terminal Success/Error/RoleConflict/Timeout event.
//
// This drives exactly one check. Running many of these concurrently across
// a checklist with Ta pacing (RFC 8445 §14.2), and deciding what a
// RoleConflict event means for the *whole* session (switching role,
// regenerating the tiebreaker, re-issuing on every affected pair), is the
// IceAgent's job (a later milestone) — a role conflict is session-wide, not
// pair-local, so it cannot be resolved inside a single pair's transaction.
// This class only detects and reports it.
//
// The server side of a connectivity check has no equivalent state machine:
// RFC 8445 §7.3 processing is stateless per request (validate, respond) —
// see byoio::ice::parse_inbound_check / build_check_success_response /
// build_role_conflict_response in check.hpp.
#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <variant>

#include "byoio/core/bytes.hpp"
#include "byoio/core/concepts.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/candidate_pair.hpp"
#include "byoio/ice/check.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/stun/txn_id.hpp"
#include "byoio/stun/validate.hpp"

namespace byoio::ice {

using byoio::core::Bytes;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::result;
using byoio::core::to_span;
using byoio::core::TransportAddress;
using byoio::stun::Clock;
using byoio::stun::kDefaultRetxPolicy;
using byoio::stun::RawDatagram;
using byoio::stun::RetxPolicy;
using byoio::stun::RetxState;
using byoio::stun::TimePoint;
using byoio::stun::TxnId;

// Command to start (or restart, e.g. for a nominating re-check) one
// connectivity check transaction.
struct CheckCmd {
    TransportAddress target;  // remote candidate address to check
    std::string local_ufrag;
    IceCredentials peer;  // peer's ufrag + password
    std::uint32_t priority = 0;
    IceRole role = IceRole::Controlling;
    std::uint64_t tiebreaker = 0;
    bool use_candidate = false;  // regular nomination: set on the nominating check
};

struct CheckEvent {
    enum class Kind { Success, Error, RoleConflict, Timeout } kind;
    TransportAddress mapped;       // Success: XOR-MAPPED-ADDRESS (peer-reflexive candidate input)
    std::uint16_t error_code = 0;  // Error/RoleConflict
    Error error{};
    // Success: whether the response carried XOR-MAPPED-ADDRESS. RFC 8445
    // §7.2.5.3.1 has the requester take its mapped address from that
    // attribute; a response without one gives no mapping, and `mapped` is
    // then a default-constructed address rather than one that was learned.
    // Last, so that aggregate initialization in terms of the earlier
    // fields keeps working.
    bool has_mapped = false;
};

// Unlike stun::Outbound/turn::Outbound (which target one fixed server known
// to the whole transaction), each check transaction's outbound datagram
// carries its own destination since a caller may run many of these
// concurrently against different candidate pairs; named distinctly so it
// doesn't collide with those when both namespaces are opened at once.
struct CheckOutbound {
    Bytes bytes;
    TransportAddress to;
};

// Protocol<Rin=RawDatagram, Win=CheckCmd, Ein=std::monostate,
//   Rout=CheckEvent, Wout=CheckOutbound, Eout=CheckEvent, Error=Error, Time=TimePoint>.
template <class CP = byoio::crypto::OpenSSLCrypto>
class CheckClientTransaction {
public:
    using rin_type = RawDatagram;
    using win_type = CheckCmd;
    using ein_type = std::monostate;
    using rout_type = CheckEvent;
    using wout_type = CheckOutbound;
    using eout_type = CheckEvent;
    using error_type = Error;
    using time_type = TimePoint;

    CheckClientTransaction() = default;
    explicit CheckClientTransaction(RetxPolicy rp) : retx_policy_(rp), retx_(retx_policy_) {}
    explicit CheckClientTransaction(RetxPolicy rp, TimePoint now)
        : retx_policy_(rp), retx_(retx_policy_), now_(now) {}

    result<void, Error> handle_write(CheckCmd cmd) {
        cmd_ = std::move(cmd);
        done_ = false;
        return send_request();
    }

    result<void, Error> handle_read(RawDatagram dg) {
        if (done_) return {};
        // RFC 8445 §7.2.5.2.1 has a non-symmetric response -- one whose source
        // address is not the address the request was sent to -- set the
        // candidate pair state to Failed. This library discards the response
        // instead, deliberately: the discard happens before the response is
        // integrity-checked, and failing a pair there would let any datagram
        // from another address fail it. A pair whose responses are all
        // non-symmetric still fails, when the transaction times out; a
        // symmetric response that arrives later is still accepted.
        if (dg.from != cmd_.target) return {};
        if (!byoio::stun::is_stun(to_span(dg.data))) return {};
        auto r = byoio::stun::decode(to_span(dg.data));
        if (!r) return {};
        const auto& msg = r.value();
        if (msg.txn_id != txn_id_) return {};
        // RFC 8445 §7.3/§7.3.1: every connectivity-check response MUST carry
        // MESSAGE-INTEGRITY (and FINGERPRINT); unlike STUN/TURN's long-term
        // auth bootstrap there is no unauthenticated first contact here, since
        // both sides' credentials are already known from signaling. The rest
        // is the shared pipeline (stun/validate.hpp).
        byoio::stun::ResponseCheck check;
        check.request_method = byoio::stun::kMethodBinding;
        check.response_method = msg.method;
        check.response_cls = msg.cls;
        check.is_challenge_error = false;  // ICE has no challenge flow
        check.require_fingerprint = true;  // §7.2.4: every check uses FINGERPRINT
        check.signed_request = true;       // short-term credentials, always signed
        check.long_term = false;           // short-term: MESSAGE-INTEGRITY exactly
        auto verdict = byoio::stun::check_response(
            to_span(dg.data), check, to_span(byoio::stun::short_term_key(cmd_.peer.pwd)), crypto_);
        if (!verdict) return {};  // defensive: malformed counts as a discard
        if (verdict.value() == byoio::stun::ResponseVerdict::Discard) return {};
        if (verdict.value() == byoio::stun::ResponseVerdict::IntegrityViolated) {
            // RFC 8489 §9.2.5 (inherited): retransmission continues; if every
            // response is discarded the timeout reports the violation.
            saw_integrity_violation_ = true;
            return {};
        }
        retx_.cancel();
        done_ = true;
        if (msg.cls == byoio::stun::MsgClass::Success) return handle_success(msg);
        return handle_error(msg);
    }

    result<void, Error> handle_event(std::monostate) { return {}; }

    result<void, Error> handle_timeout(TimePoint t) {
        now_ = t;
        if (done_) return {};
        if (retx_.on_timeout(t)) {
            outbound_.push_back(CheckOutbound{encoded_, cmd_.target});
        }
        if (retx_.given_up()) {
            done_ = true;
            // RFC 8489 §9.2.5: report the integrity violation instead of a
            // plain timeout when every received response was discarded.
            emit(CheckEvent{CheckEvent::Kind::Timeout,
                            {},
                            0,
                            saw_integrity_violation_
                                ? Error{ErrorCategory::Auth, 0, "response integrity violated"}
                                : Error{ErrorCategory::Transaction, 0, "timeout"}});
        }
        return {};
    }

    std::optional<CheckEvent> poll_read() {
        if (results_.empty()) return std::nullopt;
        auto e = std::move(results_.front());
        results_.pop_front();
        return e;
    }
    std::optional<CheckOutbound> poll_write() {
        if (outbound_.empty()) return std::nullopt;
        auto o = std::move(outbound_.front());
        outbound_.pop_front();
        return o;
    }
    std::optional<CheckEvent> poll_event() { return poll_read(); }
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
    [[nodiscard]] const TxnId& txn_id() const noexcept { return txn_id_; }
    // Whether this transaction's request carried USE-CANDIDATE (a
    // nomination, §7.2.5.3.4) -- lets a retired transaction's success be
    // attributed correctly.
    [[nodiscard]] bool nominating() const noexcept { return cmd_.use_candidate; }
    // The role attribute this transaction's request carried (ICE-CONTROLLING
    // vs ICE-CONTROLLED) -- §7.2.5.1 role-conflict repair switches to the
    // opposite of what the *request* claimed, not a toggle of current role.
    [[nodiscard]] byoio::ice::IceRole request_role() const noexcept { return cmd_.role; }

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
    void emit(CheckEvent e) { results_.push_back(std::move(e)); }

    result<void, Error> send_request() {
        txn_id_ = byoio::stun::random_txn_id(crypto_);
        auto built = build_check_request(txn_id_, cmd_.local_ufrag, cmd_.peer, cmd_.priority,
                                         cmd_.role, cmd_.tiebreaker, cmd_.use_candidate, crypto_);
        if (!built) return built.error();
        encoded_ = std::move(built.value());
        retx_.arm(now());
        outbound_.push_back(CheckOutbound{encoded_, cmd_.target});
        return {};
    }

    result<void, Error> handle_success(const byoio::stun::StunMessage& msg) {
        CheckEvent ev{CheckEvent::Kind::Success, {}, 0, Error{}};
        for (const auto& a : msg.attrs) {
            if (a.type == byoio::stun::kAttrXorMappedAddress) {
                if (const auto* x = std::get_if<byoio::stun::XorMappedAddr>(&a.value)) {
                    ev.mapped = x->addr;
                    ev.has_mapped = true;
                }
            }
        }
        emit(ev);
        return {};
    }

    result<void, Error> handle_error(const byoio::stun::StunMessage& msg) {
        std::uint16_t code = 0;
        std::optional<std::string> reason;
        for (const auto& a : msg.attrs) {
            if (a.type == byoio::stun::kAttrErrorCode) {
                if (const auto* e = std::get_if<byoio::stun::ErrorCode>(&a.value)) {
                    code = e->code;
                    if (!e->reason.empty()) reason = e->reason;
                }
            }
        }
        if (code == byoio::stun::kErrRoleConflict) {
            emit(CheckEvent{
                CheckEvent::Kind::RoleConflict,
                {},
                code,
                Error{ErrorCategory::Transaction, code, reason.value_or("Role Conflict")}});
            return {};
        }
        emit(CheckEvent{
            CheckEvent::Kind::Error,
            {},
            code,
            Error{ErrorCategory::Transaction, code, reason.value_or("ICE check error")}});
        return {};
    }

    CheckCmd cmd_;
    RetxPolicy retx_policy_ = kDefaultRetxPolicy;
    TxnId txn_id_{};
    Bytes encoded_;
    RetxState retx_{retx_policy_};
    TimePoint now_{seed_now()};  // last-seen time (handle_timeout advances)
    std::deque<CheckOutbound> outbound_;
    std::deque<CheckEvent> results_;
    bool done_ = false;
    // RFC 8489 §9.2.5: set when a response failed integrity verification;
    // the terminal timeout reports the violation instead of a plain timeout.
    bool saw_integrity_violation_ = false;
    CP crypto_{};
};

static_assert(byoio::core::Protocol<CheckClientTransaction<byoio::crypto::OpenSSLCrypto>,
                                    RawDatagram, CheckCmd, std::monostate>);

}  // namespace byoio::ice
