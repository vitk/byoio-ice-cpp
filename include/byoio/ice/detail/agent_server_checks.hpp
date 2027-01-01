// byoio::ice::detail — IceAgent's server side: inbound checks (RFC 8445 §7.3).
//
// Definitions of the private IceAgent members declared in byoio/ice/agent.hpp
// that answer inbound check requests: peer-reflexive candidate learning
// (§7.3.1.3) and role-conflict handling (§7.3.1.1). agent.hpp includes this
// header after the class definition; include that one, not this one.
#pragma once

#include "byoio/ice/agent.hpp"

namespace byoio::ice {

// ---- Server side: inbound checks (RFC 8445 §7.3) ----

template <class CP>
inline result<void, Error> IceAgent<CP>::handle_inbound_request(const IceInboundDatagram& dg) {
    auto parsed = parse_inbound_check(to_span(dg.data), cfg_.local, cfg_.remote.ufrag, crypto_);
    if (!parsed) {
        // Not this session's. It may be the previous session's: answered if
        // so, dropped if not.
        answer_previous_session(dg);
        return {};  // malformed/unauthenticated: drop silently (see file comment)
    }
    const InboundCheck& check = parsed.value();
    // RFC 8489 §6.3.1: "If the request contains one or more unknown
    // comprehension-required attributes, the server replies with an error
    // response with an error code of 420 (Unknown Attribute) and includes an
    // UNKNOWN-ATTRIBUTES attribute in the response that lists the unknown
    // comprehension-required attributes." Asked here, once the request is
    // authenticated (§6.3: after the authentication checks) and before the
    // usage's own processing, so neither a role conflict nor a candidate to
    // learn is acted on. Until here such a check was answered Success.
    if (answer_unknown_attributes(dg, check.txn_id, cfg_.local.pwd)) return {};

    auto conflict = resolve_role_conflict(role_, cfg_.tiebreaker, check);
    // RFC 8445 §6.2: a lite agent takes the Controlling role only when
    // its peer is lite too -- by configuration, never by a glare -- so it
    // does not honor an instruction to switch to Controlling: reply 487
    // instead (a well-behaved peer won't send ICE-CONTROLLED to a lite agent
    // in the first place, since role is normally settled out of band).
    if (cfg_.lite && conflict == RoleConflictOutcome::SwitchToControlling) {
        conflict = RoleConflictOutcome::Reply487;
    }
    if (conflict == RoleConflictOutcome::Reply487) {
        send_role_conflict_response(dg, check.txn_id);
        return {};
    }
    if (conflict == RoleConflictOutcome::SwitchToControlled) {
        role_ = IceRole::Controlled;
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            checklist_.pair(i).update_priority(role_);
        }
    } else if (conflict == RoleConflictOutcome::SwitchToControlling) {
        role_ = IceRole::Controlling;
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            checklist_.pair(i).update_priority(role_);
        }
        // Same reasoning as flip_role(): already-valid pairs will never
        // generate a new check event, so nomination must be kicked here.
        nominate_all_components();
    }

    // RFC 8445 §7.3.1.3: a peer-reflexive remote candidate's "priority is
    // the value of the PRIORITY attribute in the Binding request". A
    // request without one, from a source that is not a remote candidate,
    // would teach a candidate of priority 0: it is refused with 400 and
    // nothing is learned. From a known remote candidate there is
    // nothing to learn, and the request is simply answered. (§7.1.1 has the
    // sender include PRIORITY, so a compliant peer never sends this;
    // libwebrtc answers 400 here too.)
    const bool known_source = std::any_of(remote_candidates_.begin(), remote_candidates_.end(),
                                          [&](const Candidate& c) { return c.address == dg.from; });
    if (!check.has_priority && !known_source) {
        send_check_error_response(dg, check.txn_id, 400, "Bad Request");
        return {};
    }

    const auto admitted = find_or_learn_pair(dg.local, dg.from, check.priority);
    send_success_response(dg, check.txn_id, cfg_.local.pwd);
    if (!admitted) return {};
    const auto idx = *admitted;
    checklist_.trigger(idx);

    if (check.use_candidate && cfg_.lite) {
        // RFC 8445 §7.3.2 (lite): an accepted USE-CANDIDATE request
        // constructs the valid, nominated pair directly -- local = the
        // address the request arrived on, remote = its source, "an
        // arbitrary priority" -- with no checks of our own (§2.5: lite
        // agents do not generate connectivity checks).
        CandidatePair& p = checklist_.pair(idx);
        p.state = CandidatePairState::Succeeded;
        if (!p.nominated) {
            p.nominated = true;
            on_nominated(p.local.component, idx);
            maybe_conclude();
        }
        return {};
    }
    if (check.use_candidate) {
        // RFC 8445 §7.3.1.5 "Updating the Nominated Flag": the
        // controlled side learns nomination from the peer's request,
        // not from a check it sends itself.
        CandidatePair& p = checklist_.pair(idx);
        if (p.state == CandidatePairState::Succeeded && !p.nominated) {
            // Idempotent: a repeat USE-CANDIDATE for an already-
            // nominated pair neither re-emits Nominated nor refreshes
            // consent (RFC 7675 §5.1 -- only a matched response
            // refreshes).
            p.nominated = true;
            on_nominated(p.local.component, idx);
            // Conclude now, not on some later timer drive: without
            // this, a Controlled session nominated by its peer kept
            // reporting its (dead) pacing deadline until the next
            // handle_timeout happened to run maybe_conclude -- the
            // stale-deadline spin v0.6.0/v0.7.0 shipped.
            maybe_conclude();
        } else if (p.state != CandidatePairState::Succeeded) {
            pending_nomination_.insert(idx);
        }
    }
    return {};
}

template <class CP>
inline std::optional<std::size_t> IceAgent<CP>::find_pair_index(
    const TransportAddress& local_base, const TransportAddress& remote_addr,
    std::optional<std::uint16_t> component) const {
    for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
        const CandidatePair& p = checklist_.pair(i);
        if (p.local.base == local_base && p.remote.address == remote_addr &&
            (!component || p.local.component == *component))
            return i;
    }
    return std::nullopt;
}

template <class CP>
inline std::optional<std::size_t> IceAgent<CP>::find_or_learn_pair(
    const TransportAddress& local_addr, const TransportAddress& remote_addr,
    std::uint32_t priority) {
    if (auto idx = find_pair_index(local_addr, remote_addr)) return idx;

    const Candidate* local_cand = nullptr;
    for (const auto& c : local_candidates_) {
        if (c.base == local_addr) {
            local_cand = &c;
            break;
        }
    }

    Candidate remote_c;
    remote_c.type = CandidateType::PeerReflexive;
    remote_c.address = remote_addr;
    remote_c.base = remote_addr;
    remote_c.component = local_cand != nullptr ? local_cand->component : kComponentRtp;
    remote_c.priority = priority;

    CandidatePair p;
    p.local = local_cand != nullptr ? *local_cand : synthetic_local(local_addr);
    p.remote = remote_c;
    p.state = CandidatePairState::Waiting;
    p.update_priority(role_);
    auto idx = admit_pair(std::move(p));
    if (idx) {
        remote_c.foundation =
            remote_foundations_.assign(CandidateType::PeerReflexive, remote_addr, std::nullopt);
        checklist_.pair(*idx).remote.foundation = remote_c.foundation;
        (void)admit_remote_candidate(std::move(remote_c));
    }
    return idx;
}

template <class CP>
inline Candidate IceAgent<CP>::synthetic_local(const TransportAddress& addr) {
    // Defensive fallback if the adapter reports a `local` address that
    // doesn't match any known local candidate's base -- should not
    // happen in correct usage, but avoids fabricating an invalid pair.
    Candidate c;
    c.type = CandidateType::Host;
    c.address = addr;
    c.base = addr;
    c.component = kComponentRtp;
    c.foundation = "0";
    return c;
}

// RFC 8445 §9 lets data keep flowing on the previous selected pair while a
// restart runs, and RFC 7675 §5.1 has the peer's consent freshness continue
// on it. The peer signs those checks with the credentials of the session it
// is still sending on. One that authenticates as such gets a success
// response, signed with that session's password, and nothing else: it
// teaches no candidate, triggers no check and nominates nothing.
//
// Only a path still in service gets that. With consent freshness on, the
// consent targets are those paths: the request is answered if it arrived on
// a target's pair (its local base and its remote address) and the pair's
// consent has not run out on the agent's clock. RFC 7675 §5.1: "After
// consent is lost, the same ICE credentials MUST NOT be used on the affected
// 5-tuple again." A pair whose consent ran out before or during the restart
// is therefore not answered, and neither is a pair a new nomination has
// replaced; a request from anywhere else is dropped. Without consent
// freshness, and for an ICE-lite agent, nothing records which pairs are in
// service, so the credentials of the session before the last restart answer
// on any path, until the restart concludes (retire_previous_session()).
template <class CP>
inline void IceAgent<CP>::answer_previous_session(const IceInboundDatagram& dg) {
    if (prev_local_ && prev_remote_) {
        if (auto previous =
                parse_inbound_check(to_span(dg.data), *prev_local_, prev_remote_->ufrag, crypto_)) {
            // The 420 such a request is answered (RFC 8489 §6.3.1), signed
            // with the session it authenticated as.
            if (answer_unknown_attributes(dg, previous.value().txn_id, prev_local_->pwd)) return;
            send_success_response(dg, previous.value().txn_id, prev_local_->pwd);
        }
        return;
    }
    for (const auto& [component, target] : consent_target_) {
        if (target.local_base != dg.local || target.remote != dg.from) continue;
        // The one judge of expiry: a pair whose consent ran out on the
        // agent's clock is not answered, whether or not a timer has reported
        // that yet. This reports it.
        if (consent_expired(component, agent_now_)) continue;
        if (auto previous =
                parse_inbound_check(to_span(dg.data), target.local, target.peer.ufrag, crypto_)) {
            if (answer_unknown_attributes(dg, previous.value().txn_id, target.local.pwd)) return;
            send_success_response(dg, previous.value().txn_id, target.local.pwd);
            return;
        }
    }
}

template <class CP>
inline void IceAgent<CP>::send_success_response(const IceInboundDatagram& dg, const TxnId& txn_id,
                                                const std::string& pwd) {
    auto resp = build_check_success_response(txn_id, dg.from, pwd, crypto_);
    if (!resp) return;
    outbound_.push_back(IceOutboundDatagram{resp.value(), dg.local, dg.from});
}

template <class CP>
inline void IceAgent<CP>::send_check_error_response(const IceInboundDatagram& dg,
                                                    const TxnId& txn_id, std::uint16_t code,
                                                    std::string_view reason) {
    auto resp = build_check_error_response(txn_id, code, reason, cfg_.local.pwd, crypto_);
    if (!resp) return;
    outbound_.push_back(IceOutboundDatagram{resp.value(), dg.local, dg.from});
}

template <class CP>
inline void IceAgent<CP>::send_role_conflict_response(const IceInboundDatagram& dg,
                                                      const TxnId& txn_id) {
    send_check_error_response(dg, txn_id, byoio::stun::kErrRoleConflict, "Role Conflict");
}

// The 420 of RFC 8489 §6.3.1, to a check that authenticated. The walk is the
// decoders' (unknown_comprehension_required()), so an attribute after
// MESSAGE-INTEGRITY is ignored, as RFC 8489 §9 has an agent do; what counts
// as understood is the STUN layer's table (is_understood_attr()). The answer
// is signed with the password the request was verified with, as every answer
// to an authenticated request is.
template <class CP>
inline bool IceAgent<CP>::answer_unknown_attributes(const IceInboundDatagram& dg,
                                                    const TxnId& txn_id, const std::string& pwd) {
    const auto unknown = byoio::stun::unknown_comprehension_required(to_span(dg.data));
    if (unknown.empty()) return false;
    auto resp = build_check_unknown_attributes_response(txn_id, unknown, pwd, crypto_);
    if (resp) outbound_.push_back(IceOutboundDatagram{resp.value(), dg.local, dg.from});
    return true;
}

}  // namespace byoio::ice
