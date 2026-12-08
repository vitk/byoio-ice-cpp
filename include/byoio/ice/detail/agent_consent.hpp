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
        if (consent_lost_reported_.count(component) != 0) continue;
        const auto ok_it = consent_last_ok_.find(component);
        const TimePoint baseline = ok_it != consent_last_ok_.end() ? ok_it->second : now_time;
        // RFC 7675 §5.1: consent "expires after 30 seconds", and the probe
        // period is "independent of the consent expiry timeout". The deadline
        // is judged before any probe that is due, so that none leaves on a
        // pair whose consent has just run out. poll_timeout() reports it, so
        // an adapter that follows the documented loop wakes on it.
        if (now_time - baseline >= cfg_.consent_timeout) {
            lose_consent(component);
            continue;
        }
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
    events_.push_back(IceAgentEvent{IceAgentEvent::Kind::ConsentLost, component, {}, {}});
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
        if (consent_lost_reported_.count(component) != 0) continue;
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
        // RFC 7675 §5.1: a valid response before expiry refreshes
        // consent; once ConsentLost has latched, a late response does
        // NOT re-establish it. Other errors and timeouts need no
        // handling here -- expiry is judged purely by elapsed time
        // since the last success, checked in run_consent().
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
    return std::chrono::duration_cast<Duration>(cfg_.consent_period * factor);
}

}  // namespace byoio::ice
