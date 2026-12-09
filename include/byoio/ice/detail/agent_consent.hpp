// byoio::ice::detail — IceAgent consent freshness (RFC 7675).
//
// Definitions of the private IceAgent members declared in byoio/ice/agent.hpp
// that keep a consent check running on every nominated pair and report
// ConsentLost when the peer stops answering. agent.hpp includes this header
// after the class definition; include that one, not this one.
#pragma once

#include "byoio/ice/agent.hpp"

namespace byoio::ice {

// ---- Consent freshness (RFC 7675) ----

// RFC 7675 §5.1 says an implementation "MUST NOT set the period between
// checks to less than 4 seconds", and each interval is 0.8 to 1.2 times the
// basic period, so the period keeps that rule from 5 seconds up. The same
// section has consent expire "after 30 seconds". Both are numbers of a clock
// that runs as a wall clock does: IceAgentConfig::accelerated_clock says
// this one does not, and the two are not asked. What is asked of every
// agent: a timer that is positive, since a period of zero schedules every
// check for the present time and a clock that moves only on its timeouts
// then never reaches the deadline; and a timer the clock can count, since
// both are added to a time of day, which one past half the clock's range
// would overflow.
template <class CP>
inline result<void, Error> IceAgent<CP>::check_consent_timers() const {
    if (cfg_.consent_period <= Duration::zero()) {
        return Error{ErrorCategory::Invalid, 0,
                     "consent_period must be positive: a zero period schedules every consent "
                     "check for the present time"};
    }
    if (cfg_.consent_timeout <= Duration::zero()) {
        return Error{ErrorCategory::Invalid, 0, "consent_timeout must be positive"};
    }
    const Duration longest = Duration::max() / 2;
    if (cfg_.consent_period > longest) {
        return Error{ErrorCategory::Invalid, 0,
                     "consent_period is longer than half the clock's range"};
    }
    if (cfg_.consent_timeout > longest) {
        return Error{ErrorCategory::Invalid, 0,
                     "consent_timeout is longer than half the clock's range"};
    }
    if (!cfg_.accelerated_clock) {
        if (cfg_.consent_period < std::chrono::seconds(5)) {
            return Error{ErrorCategory::Invalid, 0,
                         "consent_period must be at least 5s, so that no two consent checks "
                         "come less than 4s apart; set accelerated_clock for a clock that is "
                         "advanced by hand"};
        }
        if (cfg_.consent_timeout > std::chrono::seconds(30)) {
            return Error{ErrorCategory::Invalid, 0,
                         "consent_timeout must be at most 30s; set accelerated_clock for a clock "
                         "that is advanced by hand"};
        }
    }
    return {};
}

template <class CP>
inline void IceAgent<CP>::run_consent(TimePoint now_time) {
    for (auto it = consent_checks_.begin(); it != consent_checks_.end();) {
        const std::uint16_t component = it->first;
        (void)it->second.handle_timeout(now_time);
        drain_consent_transaction(component);
        it = consent_checks_.find(component);
        if (it != consent_checks_.end() && it->second.done()) {
            it = consent_checks_.erase(it);
        } else if (it != consent_checks_.end()) {
            ++it;
        }
    }
    for (auto& [component, target] : consent_target_) {
        // RFC 7675 §5.1: the probe period is "independent of the consent
        // expiry timeout". A probe that is due goes out only on a pair whose
        // consent is still good: consent_expired() has just judged the
        // deadline, and poll_timeout() reports it, so an adapter that follows
        // the documented loop wakes on it.
        if (consent_expired(component, now_time)) continue;
        auto& next_send = consent_next_send_[component];
        if (now_time >= next_send) {
            next_send = now_time + next_consent_interval();
            begin_consent_check(component);
        }
    }
}

// RFC 7675 §5.1: when consent runs out, "all outstanding STUN consent
// transactions for a candidate pair MUST be discarded when consent expires",
// and after consent is lost "the same ICE credentials MUST NOT be used on the
// affected 5-tuple again": the probing stops with the consent. Latched. What
// gets consent back is a new session or an ICE restart.
template <class CP>
inline void IceAgent<CP>::lose_consent(std::uint16_t component) {
    consent_lost_reported_.insert(component);
    if (auto it = consent_checks_.find(component); it != consent_checks_.end()) {
        (void)it->second.close();
        consent_checks_.erase(it);
    }
    consent_next_send_.erase(component);
    // The pair is named when it is known: an adapter serving several local
    // candidates learns which one to stop sending on.
    const auto target = consent_target_.find(component);
    const bool known = target != consent_target_.end();
    events_.push_back(IceAgentEvent{IceAgentEvent::Kind::ConsentLost, component,
                                    known ? target->second.local_base : TransportAddress{},
                                    known ? target->second.remote : TransportAddress{}});
}

// RFC 7675 §5.1: "STUN consent responses received after consent expiry do
// not re-establish consent". Expiry is a moment on the agent's clock, and
// the adapter may reach that moment from either callback: the timer that
// was due, or a read of a response that has been waiting. Both ask here
// before they do anything else to the pair, so the order of the two cannot
// decide whether consent was refreshed. True when the component's consent
// had already run out at `now_time`, which this then reports.
template <class CP>
inline bool IceAgent<CP>::consent_expired(std::uint16_t component, TimePoint now_time) {
    if (consent_lost_reported_.count(component) != 0) return true;
    const auto ok_it = consent_last_ok_.find(component);
    if (ok_it == consent_last_ok_.end()) return false;
    if (now_time - ok_it->second < cfg_.consent_timeout) return false;
    lose_consent(component);
    return true;
}

template <class CP>
inline void IceAgent<CP>::begin_consent_check(std::uint16_t component) {
    const auto target = consent_target_.find(component);
    if (target == consent_target_.end()) return;
    CheckCmd cmd;
    cmd.target = target->second.remote;
    // The credentials of the session the pair was nominated under: during an
    // ICE restart, the previous session's.
    cmd.local_ufrag = target->second.local.ufrag;
    cmd.peer = target->second.peer;
    cmd.priority = target->second.priority;
    cmd.role = role_;
    cmd.tiebreaker = cfg_.tiebreaker;
    cmd.use_candidate = false;

    CheckTxn txn{RetxPolicy{.max_retrans = 0, .final_wait_multiplier = 1.0}, agent_now_};
    // Same rule as begin_check(): a check that cannot be built is not filed.
    // The transaction would sit unarmed and never time out. With no answer
    // coming, consent then runs out on schedule in run_consent().
    if (!txn.handle_write(cmd)) return;
    consent_checks_[component] = std::move(txn);
    drain_consent_transaction(component);
}

template <class CP>
inline void IceAgent<CP>::drain_consent_transaction(std::uint16_t component) {
    auto it = consent_checks_.find(component);
    if (it == consent_checks_.end()) return;
    const auto target = consent_target_.find(component);
    while (auto out = it->second.poll_write()) {
        const TransportAddress local_addr =
            target != consent_target_.end() ? target->second.local_base : TransportAddress{};
        outbound_.push_back(IceOutboundDatagram{out->bytes, local_addr, out->to});
    }
    while (auto ev = it->second.poll_event()) {
        // A response that reaches the agent after the deadline is the one
        // §5.1 says not to re-establish consent with, whether or not the
        // adapter has run the timer that reports the expiry yet. Expiry
        // discards the transaction this loop is draining (lose_consent()
        // erases `it`), so there is nothing left to poll: the response is
        // dropped with it.
        if (consent_expired(component, agent_now_)) return;
        // RFC 7675 §5.2: consent "is immediately revoked" by "receipt of a
        // valid and authenticated STUN response with error code Forbidden
        // (403)". Only validator-passed responses ever surface as Error
        // events (unverifiable ones are discarded inside the transaction),
        // so this 403 was authenticated; a spoofed one never gets here.
        if (ev->kind == CheckEvent::Kind::Error && ev->error_code == 403) {
            // Consent is gone from this response on, so what its expiry does
            // to the pair's check and schedule applies here as well.
            lose_consent(component);
            return;
        }
        // RFC 7675 §5.1: a valid response that was in time refreshes
        // consent. consent_expired() has just said this one was. Other
        // errors and timeouts need no handling here: expiry is judged by
        // elapsed time since the last success, in consent_expired().
        if (ev->kind == CheckEvent::Kind::Success) {
            consent_last_ok_[component] = agent_now_;
        }
    }
}

// The jitter comes from a small xorshift PRNG seeded from the session
// tiebreaker, not from the CryptoProvider: §5.1's goal is to spread consent
// checks across many sessions, not to keep the interval secret, and a
// deterministic interval keeps the tests reproducible (README, "Consent
// freshness").
template <class CP>
inline Duration IceAgent<CP>::next_consent_interval() {
    consent_prng_ ^= consent_prng_ << 13;
    consent_prng_ ^= consent_prng_ >> 7;
    consent_prng_ ^= consent_prng_ << 17;
    const double frac = static_cast<double>(consent_prng_ % 1000) / 1000.0;  // [0, 1)
    const double factor = 0.8 + frac * 0.4;                                  // [0.8, 1.2)
    // Never shorter than one tick of the clock: with a period of a few ticks
    // the product would truncate to nothing now and then, and schedule the
    // next check for the present time.
    return std::max(std::chrono::duration_cast<Duration>(cfg_.consent_period * factor),
                    Duration{1});
}

}  // namespace byoio::ice
