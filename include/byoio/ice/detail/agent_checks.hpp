// byoio::ice::detail — IceAgent's client side: the per-pair check transactions.
//
// Definitions of the private IceAgent members declared in byoio/ice/agent.hpp
// that send checks for the checklist's candidate pairs, read their results,
// track checks retired by a peer-reflexive rematch, and nominate and conclude.
// agent.hpp includes this header after the class definition; include that one.
#pragma once

#include "byoio/ice/agent.hpp"

namespace byoio::ice {

// ---- Client side: driving per-pair check transactions (RFC 8445 §7.2) ----

template <class CP>
inline void IceAgent<CP>::begin_check(std::size_t idx, bool use_candidate) {
    checked_pairs_.insert(idx);
    const CandidatePair& p = checklist_.pair(idx);
    CheckCmd cmd;
    cmd.target = p.remote.address;
    cmd.local_ufrag = cfg_.local.ufrag;
    cmd.peer = cfg_.remote;
    cmd.priority = check_priority(p.local);
    cmd.role = role_;
    cmd.tiebreaker = cfg_.tiebreaker;
    cmd.use_candidate = use_candidate;
    if (use_candidate) nominating_.insert(idx);

    if (auto prev = active_checks_.find(idx); prev != active_checks_.end()) {
        // RFC 8445 §7.3.1.4: a triggered check replaces an in-flight one
        // and cancels its transaction, which then "will not retransmit
        // the Binding requests" or fail for the missing response, "but
        // will wait the duration of the transaction timeout for a
        // response". Retire the old transaction (answerable, no longer
        // retransmitted) instead of discarding it: discarding made
        // repeated triggers on a slow path drop every in-flight response
        // and livelock the pair.
        retired_checks_.emplace(prev->second.txn_id(),
                                Retired{checklist_generation_, idx, p.local.base, p.remote.address,
                                        std::move(prev->second)});
    }
    CheckTxn txn{cfg_.retx_policy, agent_now_};
    if (auto started = txn.handle_write(cmd); !started) {
        // The request cannot be built: a peer ufrag long enough that
        // USERNAME leaves no room for it. The transaction then has nothing
        // armed and never times out, so filing it as active left the pair
        // In Progress for good and the session hung. A check that cannot be
        // sent has failed, and is processed like one that was answered with
        // an error.
        const bool for_pending_nomination = pending_nomination_.count(idx) != 0;
        handle_check_event(idx,
                           CheckEvent{CheckEvent::Kind::Error, {}, 0, std::move(started).error()},
                           cmd.role, txn.nominating(), for_pending_nomination);
        return;
    }
    if (pending_nomination_.count(idx) != 0) pending_nom_txn_[idx] = txn.txn_id();
    active_checks_[idx] = std::move(txn);
    const IceRole role = cmd.role;
    drain_check_transaction(idx, role);
}

template <class CP>
inline void IceAgent<CP>::drain_check_transaction(std::size_t idx, IceRole request_role) {
    auto it = active_checks_.find(idx);
    if (it == active_checks_.end()) return;
    while (auto out = it->second.poll_write()) {
        outbound_.push_back(
            IceOutboundDatagram{out->bytes, checklist_.pair(idx).local.base, out->to});
    }
    while (auto ev = it->second.poll_event()) {
        handle_check_event(idx, *ev, request_role, it->second.nominating(),
                           is_txn(pending_nom_txn_, idx, it->second.txn_id()));
        it = active_checks_.find(idx);
        if (it == active_checks_.end()) break;
    }
    // Erase the finished transaction here rather than at the next
    // timeout sweep: a done-but-lingering entry keeps
    // maybe_conclude()'s active-checks gate closed, so a session
    // nominated by an inbound USE-CANDIDATE only concluded on some
    // later timer drive (one stale pacing wake-up).
    it = active_checks_.find(idx);
    if (it != active_checks_.end() && it->second.done()) active_checks_.erase(it);
}

template <class CP>
inline bool IceAgent<CP>::is_txn(const std::unordered_map<std::size_t, TxnId>& txns,
                                 std::size_t idx, const TxnId& id) {
    auto it = txns.find(idx);
    return it != txns.end() && it->second == id;
}

template <class CP>
inline bool IceAgent<CP>::retired_still_matches(const Retired& r) const {
    if (r.generation != checklist_generation_) return false;
    if (r.idx >= checklist_.pairs().size()) return false;
    const CandidatePair& p = checklist_.pair(r.idx);
    return p.local.base == r.local_base && p.remote.address == r.remote_address;
}

template <class CP>
inline void IceAgent<CP>::drain_retired(const TxnId& id) {
    auto it = retired_checks_.find(id);
    if (it == retired_checks_.end()) return;
    if (!retired_still_matches(it->second)) {
        // Stale generation (restart()/start() rebuilt the checklist) or
        // a replaced slot: the response belongs to a dead world.
        retired_checks_.erase(it);
        return;
    }
    const std::size_t idx = it->second.idx;
    auto& txn = it->second.txn;
    while (txn.poll_write()) {
    }
    while (auto ev = txn.poll_event()) {
        if (ev->kind != CheckEvent::Kind::Success && ev->kind != CheckEvent::Kind::RoleConflict) {
            continue;
        }
        const bool is_nomination = txn.nominating();
        const bool is_pending = is_txn(pending_nom_txn_, idx, id);
        const bool stash_nomination = !is_nomination && nominating_.erase(idx) != 0;
        const bool stash_pending = !is_pending && pending_nomination_.erase(idx) != 0;
        handle_check_event(idx, *ev, txn.request_role(), is_nomination, is_pending);
        if (stash_nomination) nominating_.insert(idx);
        if (stash_pending) pending_nomination_.insert(idx);
    }
    if (txn.done()) retired_checks_.erase(it);
}

template <class CP>
inline void IceAgent<CP>::handle_check_event(std::size_t idx, const CheckEvent& ev,
                                             IceRole request_role, bool txn_is_nomination,
                                             bool txn_is_pending) {
    CandidatePair& p = checklist_.pair(idx);
    switch (ev.kind) {
        case CheckEvent::Kind::Success: {
            const bool was_nominating = nominating_.erase(idx) != 0;
            const bool peer_wants_nomination = pending_nomination_.erase(idx) != 0;
            p.state = CandidatePairState::Succeeded;
            checklist_.unfreeze_same_foundation(idx);
            // RFC 8445 §7.2.5.3.1: the valid pair's local candidate is the
            // mapped address the response reports. A response without
            // XOR-MAPPED-ADDRESS reports none, and then there is nothing to
            // learn: the pair is valid from the candidate the check was sent
            // from. (Taking the event's default address for a mapping made a
            // peer-reflexive candidate at 0.0.0.0:0 the local candidate.)
            if (ev.has_mapped) {
                // The succeeded slot is also this agent's valid-list entry.
                // Preserve the send base while replacing the local candidate
                // by the mapping.
                auto known = std::find_if(
                    local_candidates_.begin(), local_candidates_.end(), [&](const auto& c) {
                        return c.component == p.local.component && c.address == ev.mapped;
                    });
                if (known != local_candidates_.end()) {
                    auto valid_local = *known;
                    valid_local.base = p.local.base;
                    p.local = std::move(valid_local);
                } else {
                    Candidate learned = p.local;
                    learned.type = CandidateType::PeerReflexive;
                    learned.address = ev.mapped;
                    learned.related_address = learned.base;
                    learned.priority = check_priority(p.local);
                    learned.mdns_name.reset();
                    learned.foundation = "prflx" + local_foundations_.assign(
                                                       learned.type, learned.base, std::nullopt);
                    while (std::any_of(local_candidates_.begin(), local_candidates_.end(),
                                       [&](const auto& c) {
                                           return c.foundation == learned.foundation &&
                                                  (c.type != learned.type ||
                                                   c.base.family != learned.base.family ||
                                                   c.base.ip != learned.base.ip);
                                       }))
                        learned.foundation.insert(0, "p");
                    if (local_candidates_.size() < max_candidates_) {
                        local_candidates_.push_back(learned);
                    }
                    p.local = std::move(learned);
                }
            }
            p.update_priority(role_);
            if (was_nominating || peer_wants_nomination) {
                p.nominated = true;
                on_nominated(p.local.component, idx);
            } else {
                maybe_nominate(p.local.component);
            }
            break;
        }
        case CheckEvent::Kind::RoleConflict: {
            // RFC 8445 §7.2.5.1: "if the ICE agent included an
            // ICE-CONTROLLED attribute in the request, the agent MUST
            // switch to the controlling role. If the agent included an
            // ICE-CONTROLLING attribute, ... to the controlled role."
            // The *request's* attribute decides -- not a toggle of the
            // current role, which mis-switched when a delayed 487
            // arrived after a glare-driven role change. "The agent MUST
            // change the tiebreaker value" while switching.
            nominating_.erase(idx);
            const IceRole target =
                (request_role == IceRole::Controlling) ? IceRole::Controlled : IceRole::Controlling;
            if (role_ != target) {
                role_ = target;
                cfg_.tiebreaker = random_tiebreaker();
                for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
                    checklist_.pair(i).update_priority(role_);
                }
                if (role_ == IceRole::Controlling) nominate_all_components();
            }
            p.state = CandidatePairState::Waiting;
            checklist_.trigger(idx);
            break;
        }
        case CheckEvent::Kind::Error:
        case CheckEvent::Kind::Timeout: {
            // Attribute by transaction identity: a nomination flag can
            // outlive its transaction (a triggered check superseded the
            // nomination), and the replacement's timeout must not be
            // mistaken for the nomination's failure -- that spuriously
            // latched the checklist Failed and stopped consent.
            const bool nomination_failed = txn_is_nomination && nominating_.erase(idx) != 0;
            const bool peer_nomination_failed =
                txn_is_pending && pending_nomination_.erase(idx) != 0;
            pending_nom_txn_.erase(idx);
            if (nomination_failed || peer_nomination_failed) {
                p.state = CandidatePairState::Failed;
                // RFC 8445 §7.2.5.3.4, both paragraphs: "If the request
                // fails (Section 7.2.5.2), the agent MUST remove the
                // candidate pair from the valid list, set the candidate
                // pair state to Failed, and set the checklist state to
                // Failed" -- for a nomination we sent (controlling) and
                // for one the peer's USE-CANDIDATE triggered (controlled)
                // alike.
                // No fallback nomination, no retry: consent freshness
                // cannot rescue a nomination that never completed.
                checklist_.fail();
                maybe_conclude();
            } else if (p.state != CandidatePairState::Succeeded) {
                p.state = CandidatePairState::Failed;
            }
            // else: a retired transaction's success already proved this
            // pair (§7.2.5.3.2 -- validity never regresses); the live
            // replacement's failure doesn't undo it.
            break;
        }
    }
}

// ---- Regular nomination and concluding (RFC 8445 §8) ----

template <class CP>
inline void IceAgent<CP>::nominate_all_components() {
    std::vector<std::uint16_t> components;
    for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
        const auto c = checklist_.pair(i).local.component;
        if (std::find(components.begin(), components.end(), c) == components.end()) {
            components.push_back(c);
        }
    }
    for (const auto c : components) maybe_nominate(c);
}

template <class CP>
inline void IceAgent<CP>::maybe_nominate(std::uint16_t component) {
    if (concluded_) return;  // terminal: no nominations after Failed
    if (role_ != IceRole::Controlling) return;
    if (nominated_pair_.count(component) != 0) return;
    // Pending nomination is separate from a successfully selected pair.
    // Never dispatch two nominations for the same component concurrently.
    for (const auto idx : nominating_) {
        if (checklist_.pair(idx).local.component == component) return;
    }
    auto idx = checklist_.best_valid_pair(component);
    if (!idx) return;
    begin_check(*idx, /*use_candidate=*/true);
}

template <class CP>
inline void IceAgent<CP>::on_nominated(std::uint16_t component, std::size_t idx, bool emit_event) {
    if (nominated_pair_.count(component) != 0 && nominated_pair_[component] == idx &&
        checklist_.pair(idx).nominated) {
        return;  // already selected: no re-emission, no consent reset
    }
    const CandidatePair& p = checklist_.pair(idx);
    // RFC 8445 §8.1.2 "Updating Checklist and ICE States": pairs of the same component
    // that never got a chance to run no longer matter once one is
    // selected. In-flight (InProgress) checks are left to finish on
    // their own; their outcome is simply ignored for scheduling.
    for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
        if (i == idx) continue;
        CandidatePair& other = checklist_.pair(i);
        if (other.local.component != component) continue;
        if (other.state == CandidatePairState::Waiting ||
            other.state == CandidatePairState::Frozen) {
            other.state = CandidatePairState::Failed;
        }
    }
    if (emit_event) {
        events_.push_back(IceAgentEvent{IceAgentEvent::Kind::Nominated, component, p.local.base,
                                        p.remote.address});
    }

    nominated_pair_[component] = idx;
    if (cfg_.consent && !cfg_.lite) {
        // RFC 7675 §5.1: consent is gained the moment a pair succeeds;
        // nomination implies a successful check, so start the clock now.
        const auto now = agent_now_;
        // The pair consent is checked on, under the credentials it was
        // nominated with. A new nomination replaces the previous target:
        // after an ICE restart that is the previous session's pair, whose
        // consent ends here, its in-flight check included.
        if (auto old = consent_checks_.find(component); old != consent_checks_.end()) {
            (void)old->second.close();
            consent_checks_.erase(old);
        }
        consent_target_[component] = ConsentTarget{
            p.local.base, p.remote.address, check_priority(p.local), cfg_.local, cfg_.remote};
        consent_lost_reported_.erase(component);
        consent_last_ok_[component] = now;
        consent_next_send_[component] = now + next_consent_interval();
    }
}

// RFC 8445 §9 has an ICE restart flush all previous states of the data
// streams, the roles excepted, and keep the previous data path in service
// only while the restart runs; RFC 7675 §5.1 asks for consent freshness on
// the previous pair for exactly that time. The credentials of the session
// before the restart answered the peer's checks until here. Kept past it,
// they answered for good: the peer's consent on a pair this endpoint has
// left never ran out, and it went on sending there. This is for an agent
// without consent freshness, an ICE-lite agent included; one with it answers
// by consent target, which a new nomination replaces and a failure clears.
template <class CP>
inline void IceAgent<CP>::retire_previous_session() {
    prev_local_.reset();
    prev_remote_.reset();
}

template <class CP>
inline void IceAgent<CP>::maybe_conclude() {
    if (concluded_) return;
    // RFC 8445 §8.2: "ICE processing is complete after and only after the
    // updated candidate exchange is complete." The Controlling side of a
    // both-lite session with several pairs in a component has selected, and
    // its application is carrying its list to the peer. Until that
    // application reports how the exchange went, nothing here is final:
    // neither Completed nor Failed, and the previous session stays in
    // service as it does while a restart runs.
    if (awaiting_updated_exchange_) return;
    // A nomination check in flight doesn't change the pair's
    // CandidatePairState (it's already Succeeded), so Checklist::state()
    // can't tell "waiting on a nomination response" apart from "nothing
    // left to try". Don't judge completion/failure while anything --
    // ordinary or nominating -- is still active.
    if (!active_checks_.empty()) return;
    const auto st = checklist_.state(cfg_.components);
    if (st == ChecklistState::Completed) {
        concluded_ = true;
        // The restart has succeeded: the new pair is nominated, and the
        // previous session is over.
        retire_previous_session();
        events_.push_back(IceAgentEvent{IceAgentEvent::Kind::Completed, 0, {}, {}});
        return;
    }
    // RFC 8838: more candidates -- and therefore more pairs -- might
    // still trickle in from either side, so Failed can't be declared
    // until both sides have signaled their candidate generation is
    // complete. (Non-trickle Start() sets both flags immediately, so
    // this is a no-op restriction for M8-style one-shot usage.)
    if (!(local_done_ && remote_done_)) return;
    // Failure cannot be inferred before checks have started: signalling
    // end-of-candidates before Start (trickle) leaves the checklist
    // unformed, which is "not yet", not "nothing worked" -- latching
    // agent_failed_ there disabled consent for a session that Start()
    // then completes.
    if (!started_) return;
    // An empty checklist is peer-reflexive WAITING, never failure:
    // inbound checks can still teach remote candidates (the responder
    // flow -- a peer that knows our address needs no signaling on our
    // side). This is the same policy Start() applies, centralized here
    // so the outcome cannot depend on whether the peer's first check
    // or our own timer lands first (the v0.12.0 ordering finding);
    // latching Failed on empty+done made the receiver terminal before
    // the peer packet arrived. Failure requires a NON-EMPTY exhausted
    // checklist. An application wanting a hard deadline on a silent
    // peer owns that deadline itself.
    if (st == ChecklistState::Failed) {
        concluded_ = true;
        agent_failed_ = true;
        // RFC 8445 §12.1 keeps the previous selected pair in service while a
        // restart runs. When the restart fails, that is over: no new pair is
        // coming, so the caller has to stop sending on the previous one.
        // Consent is gated on !agent_failed_, so nothing would service it
        // again. It is ended the way running out ends it, with a
        // ConsentLost for each component: silently dropping it left the
        // caller sending on a pair whose consent freshness had stopped.
        // A component whose consent ran out earlier was reported then;
        // it is not reported again.
        std::vector<std::uint16_t> components;
        components.reserve(consent_target_.size());
        for (const auto& [component, target] : consent_target_) {
            if (consent_lost_reported_.count(component) == 0) components.push_back(component);
        }
        for (const auto component : components) lose_consent(component);
        for (auto& [component, txn] : consent_checks_) (void)txn.close();
        consent_checks_.clear();
        consent_target_.clear();
        consent_last_ok_.clear();
        consent_next_send_.clear();
        // The restart has failed: the previous session is over with its
        // consent.
        retire_previous_session();
        events_.push_back(IceAgentEvent{IceAgentEvent::Kind::Failed, 0, {}, {}});
    }
}

}  // namespace byoio::ice
