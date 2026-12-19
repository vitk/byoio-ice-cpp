// byoio::ice::detail — IceAgent start, restart and pair admission.
//
// Definitions of the private IceAgent members declared in byoio/ice/agent.hpp
// that decide which candidate pairs enter the checklist, and what start()
// and restart() set in motion. agent.hpp includes this header after the
// class definition; include that one, not this one.
#pragma once

#include "byoio/ice/agent.hpp"

namespace byoio::ice {

// ---- Pair admission (RFC 8445 §6.1.2) ----

template <class CP>
inline std::vector<CandidatePair> IceAgent<CP>::bounded_pairs(
    const std::vector<Candidate>& locals, const std::vector<Candidate>& remotes) const {
    // The exported §6.1.2.2/.4/.5 pipeline without materializing the full
    // candidate cross-product.
    return form_capped_pairs(locals, remotes, role_, cfg_.max_candidate_pairs);
}

template <class CP>
inline bool IceAgent<CP>::admit_remote_candidate(Candidate candidate) {
    const auto capped = [](std::uint32_t p) noexcept {
        return p < kMaxCandidatePriority ? p : kMaxCandidatePriority;
    };
    // Deduplicate by (component, address): two remote candidates at the same
    // address collapse in pruning anyway, keeping the higher priority. Updating
    // in place prevents duplicates from consuming the intake budget.
    for (auto& existing : remote_candidates_) {
        if (existing.component == candidate.component && existing.address == candidate.address) {
            if (capped(candidate.priority) > capped(existing.priority)) {
                existing = std::move(candidate);
                return true;
            }
            return false;
        }
    }
    if (remote_candidates_.size() < max_candidates_) {
        remote_candidates_.push_back(std::move(candidate));
        return true;
    }
    // At the intake bound: never evict a remote candidate backing a pre-Start
    // nomination, keep components balanced (rebalance unconditionally when
    // `candidate.component` is behind the largest component by at least 2 or
    // has none while another has >= 2), and otherwise replace only a
    // lower-priority candidate without unbalancing other components.
    const auto is_protected = [&](const Candidate& r) {
        for (const auto idx : pending_nomination_) {
            const auto& p = checklist_.pair(idx);
            if (p.local.component == r.component && p.remote.address == r.address) return true;
        }
        for (const auto& [comp, idx] : nominated_pair_) {
            const auto& p = checklist_.pair(idx);
            if (comp == r.component && p.remote.address == r.address) return true;
        }
        return false;
    };
    std::map<std::uint16_t, std::size_t> counts;
    for (const auto& r : remote_candidates_) ++counts[r.component];
    const std::size_t my_count = counts[candidate.component];
    std::size_t max_count = 0;
    for (const auto& [comp, cnt] : counts) max_count = std::max(max_count, cnt);

    const bool under_represented = max_count >= 2 && (my_count == 0 || my_count + 1 < max_count);
    std::optional<std::size_t> victim;
    for (std::size_t i = 0; i < remote_candidates_.size(); ++i) {
        const auto& r = remote_candidates_[i];
        if (is_protected(r)) continue;
        const std::size_t rc = counts[r.component];
        if (under_represented) {
            if (rc != max_count) continue;
        } else if (my_count > 0) {
            if (r.component != candidate.component && rc <= my_count) continue;
        }
        if (!victim || capped(r.priority) < capped(remote_candidates_[*victim].priority)) {
            victim = i;
        }
    }
    if (!victim) return false;
    if (!under_represented &&
        capped(candidate.priority) <= capped(remote_candidates_[*victim].priority)) {
        return false;
    }
    remote_candidates_[*victim] = std::move(candidate);
    return true;
}

template <class CP>
inline std::optional<std::size_t> IceAgent<CP>::admit_pair(CandidatePair pair) {
    if (checklist_.pairs().size() < cfg_.max_candidate_pairs)
        return checklist_.add_pair(std::move(pair));
    std::map<std::uint16_t, std::size_t> comp_counts;
    for (const auto& p : checklist_.pairs()) ++comp_counts[p.local.component];
    const std::size_t my_count = comp_counts[pair.local.component];
    std::size_t max_count = 0;
    for (const auto& [comp, cnt] : comp_counts) max_count = std::max(max_count, cnt);

    const auto evictable = [&](std::size_t i) {
        const auto& p = checklist_.pair(i);
        if (p.state != CandidatePairState::Waiting && p.state != CandidatePairState::Frozen)
            return false;
        // A pair holding a pending (deferred) nomination is as
        // protected as an in-flight one: admission used to evict it
        // and erase the pending nomination before Start() could
        // snapshot the identity (the v0.9.0 review's admission-path
        // finding). With no evictable slot the newcomer is rejected --
        // bounded, never a silent nomination loss.
        if (checked_pairs_.count(i) || active_checks_.count(i) || nominating_.count(i) ||
            pending_nomination_.count(i)) {
            return false;
        }
        return true;
    };

    // If `pair.local.component` currently has no pair in the checklist, take an
    // unchecked slot from an over-represented component (count >= 2) even when
    // the newcomer has lower priority -- otherwise a multi-component trickle
    // stream whose component-1 candidates arrive first starves component 2.
    if (my_count == 0 && max_count >= 2) {
        std::optional<std::size_t> victim;
        std::size_t victim_comp_count = 0;
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            if (!evictable(i)) continue;
            const auto& p = checklist_.pair(i);
            const std::size_t cnt = comp_counts[p.local.component];
            if (cnt < 2) continue;
            if (!victim || cnt > victim_comp_count ||
                (cnt == victim_comp_count && p.priority < checklist_.pair(*victim).priority)) {
                victim = i;
                victim_comp_count = cnt;
            }
        }
        if (victim) {
            pending_nomination_.erase(*victim);
            pending_nom_txn_.erase(*victim);
            checklist_.replace_pair(*victim, std::move(pair));
            return victim;
        }
    }

    // Standard priority eviction, without stripping another component of its
    // sole pair when `pair.local.component` already has at least one.
    std::optional<std::size_t> lowest;
    for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
        if (!evictable(i)) continue;
        const auto& p = checklist_.pair(i);
        if (my_count > 0 && p.local.component != pair.local.component &&
            comp_counts[p.local.component] <= 1) {
            continue;
        }
        if (!lowest || p.priority < checklist_.pair(*lowest).priority) lowest = i;
    }
    if (!lowest || checklist_.pair(*lowest).priority >= pair.priority) return std::nullopt;
    pending_nomination_.erase(*lowest);
    pending_nom_txn_.erase(*lowest);
    checklist_.replace_pair(*lowest, std::move(pair));
    return lowest;
}

template <class CP>
inline std::uint32_t IceAgent<CP>::check_priority(const Candidate& c) {
    return (c.priority & 0x00ffffffu) | (type_preference(CandidateType::PeerReflexive) << 24);
}

// ---- Both agents lite: the selection (RFC 8445 §6.2, §8.2) ----

// RFC 6724 Section 2.2 defines the common prefix length of two addresses as
// "the length of the longest prefix (looking at the most significant, or
// leftmost, bits) that the two addresses have in common", and counts it up to
// the length of the source address's prefix. A candidate says no prefix
// length, so the count here runs to the end of the addresses; and it is 0 for
// two addresses of different families, since Rule 9 of Section 6 compares
// within one family alone.
template <class CP>
inline unsigned IceAgent<CP>::common_prefix_bits(const TransportAddress& a,
                                                 const TransportAddress& b) noexcept {
    static_assert(std::countl_zero(std::uint8_t{2}) == 6);
    const auto count = [](const auto& x, const auto& y) noexcept {
        unsigned bits = 0;
        for (std::size_t i = 0; i < x.size(); ++i) {
            const auto diff = static_cast<std::uint8_t>(x[i] ^ y[i]);
            if (diff != 0) return bits + static_cast<unsigned>(std::countl_zero(diff));
            bits += 8;
        }
        return bits;
    };
    if (a.family != b.family) return 0;
    const auto* x = std::get_if<core::Ipv4>(&a.ip);
    const auto* y = std::get_if<core::Ipv4>(&b.ip);
    if (a.family == core::Family::IPv4 && x != nullptr && y != nullptr) {
        return count(x->octets, y->octets);
    }
    const auto* x6 = std::get_if<core::Ipv6>(&a.ip);
    const auto* y6 = std::get_if<core::Ipv6>(&b.ip);
    if (x6 != nullptr && y6 != nullptr) return count(x6->octets, y6->octets);
    return 0;
}

// Whether `a` is the pair to select before `b` when both agents are lite.
// RFC 8445 Section 8.2 recommends a lite agent with more than one pair for a
// component the procedures of RFC 6724, which is where the first term is
// from: Rule 8 of its Section 5 and Rule 9 of its Section 6, "Use longest
// matching prefix." An address shares every bit with itself, the largest
// value this rule gives: the case Rule 1 of Section 5, "Prefer same
// address.", makes a rule of its own. The local candidate is read by its
// base, which for a lite agent is its address: its candidates are host ones
// (RFC 8445 Section 2.5), and the peer's by the address it gave.
//
// The rules of RFC 6724 before those need a policy table and a routing
// table, which an agent here has not, and Rule 10, "Otherwise, leave the
// order unchanged.", is not followed on purpose: the two agents hold their
// candidate lists in different orders, and would each select another pair. A
// tie in the prefix goes to the pair of the higher priority, which is the
// same on both sides (RFC 8445 Section 6.1.2.3), and then to the pair whose
// two addresses, sorted, are the smaller: read the same from either end.
// That is what lets the Controlled side select the pair the Controlling
// side did.
//
// Nothing here may throw, and the comparison operators of TransportAddress
// are not all declared so: the last term orders the two addresses of a pair
// by the one that is, and copies none.
template <class CP>
inline bool IceAgent<CP>::lite_pair_outranks(const CandidatePair& a,
                                             const CandidatePair& b) noexcept {
    if (a.local.base.family == b.local.base.family) {
        const unsigned mine = common_prefix_bits(a.local.base, a.remote.address);
        const unsigned theirs = common_prefix_bits(b.local.base, b.remote.address);
        if (mine != theirs) return mine > theirs;
    }
    if (a.priority != b.priority) return a.priority > b.priority;
    const TransportAddress* low_a = &a.local.base;
    const TransportAddress* high_a = &a.remote.address;
    if (*high_a < *low_a) std::swap(low_a, high_a);
    const TransportAddress* low_b = &b.local.base;
    const TransportAddress* high_b = &b.remote.address;
    if (*high_b < *low_b) std::swap(low_b, high_b);
    if (*low_a < *low_b) return true;
    if (*low_b < *low_a) return false;
    return *high_a < *high_b;
}

// RFC 8445 §8.2 adds each selected pair to the valid list; with no check to
// run on it, its state is Succeeded at once. A pair dropped by a cap smaller
// than the number of configured components is absent here and left for
// maybe_conclude() to judge.
template <class CP>
inline void IceAgent<CP>::select_lite_pairs(const std::vector<PairKey>& keys) {
    for (const auto& key : keys) {
        const auto idx = find_pair_index(key.local_base, key.remote, key.component);
        if (!idx) continue;
        CandidatePair& p = checklist_.pair(*idx);
        p.state = CandidatePairState::Succeeded;
        p.nominated = true;
        on_nominated(key.component, *idx);
    }
}

// For each configured component, the pair both lite agents select and whether
// the component has at most one distinct pair -- taken over the pairs
// RFC 8445 §8.2 forms for it (every local candidate with every remote one of
// its component and address family) and not over the checklist, where a cap
// (§6.1.2.5, a full agent's bound on the checks it sends) has kept the pairs
// of the highest priority. Those are not always the pair the rule selects: a
// Controlling agent capped at one pair selected the pair the cap had kept,
// and a Controlled one whose cap had left it a single pair concluded at
// Start() with that one, taking several pairs for one, and refused the
// Controlling side's list.
//
// Within one address family lite_pair_outranks() is a total order, while
// across families it skips the prefix comparison (RFC 6724 Rule 9 compares
// prefixes within one family only); comparing across families inside a single
// scan would make the winner depend on scan order when two pairs of one
// family bracket a pair of the other in priority. Each family therefore picks
// its own winner first, and the two family winners are compared once by
// priority and sorted addresses. Start() and peer_updated_candidates() give
// the selected keys to form_capped_pairs() to keep, and then pass those same
// keys to select_lite_pairs() so a capped checklist cannot disturb the
// cross-family winner either. Of two candidates on one address, the pair of
// the higher priority is the one the checklist holds (§6.1.2.4) and the one
// the rule takes: a tie on the prefix goes to the priority.
//
// Nothing is formed but one pair at a time: the product is walked, not
// built, so a cap on the checklist bounds the memory here too.
template <class CP>
inline typename IceAgent<CP>::LiteSelection IceAgent<CP>::lite_selection() const {
    LiteSelection result;
    result.keys.reserve(cfg_.components.size());
    for (const auto component : cfg_.components) {
        std::optional<CandidatePair> best_v4;
        std::optional<CandidatePair> best_v6;
        std::optional<PairKey> first_key;
        CandidatePair pair;
        for (const auto& local : local_candidates_) {
            if (local.component != component) continue;
            pair.local = local;
            for (const auto& remote : remote_candidates_) {
                if (remote.component != component ||
                    remote.address.family != local.address.family) {
                    continue;
                }
                const PairKey key{component, local.base, remote.address};
                if (!first_key) {
                    first_key = key;
                } else if (key != *first_key) {
                    result.single_pair = false;
                }
                pair.remote = remote;
                pair.update_priority(role_);
                auto& best = local.address.family == core::Family::IPv4 ? best_v4 : best_v6;
                if (!best || lite_pair_outranks(pair, *best)) best = pair;
            }
        }
        const std::optional<CandidatePair>* winner = nullptr;
        if (best_v4 && best_v6) {
            winner = lite_pair_outranks(*best_v4, *best_v6) ? &best_v4 : &best_v6;
        } else if (best_v4) {
            winner = &best_v4;
        } else if (best_v6) {
            winner = &best_v6;
        }
        if (winner) {
            result.keys.push_back(
                PairKey{component, (*winner)->local.base, (*winner)->remote.address});
        }
    }
    return result;
}

// RFC 8445 §8.2: "the controlling agent MUST send an updated candidate list
// to reconcile different agents selecting different candidate pairs", and
// "ICE processing is complete after and only after the updated candidate
// exchange is complete." This is the Controlled agent's half of that
// exchange, done by the application: the list replaces the remote candidates,
// the pairs are formed again as Start() formed them, and each component
// selects by the rule the Controlling side selected by. Its pair is the
// mirror of the Controlling side's: the rule reads the same from either end,
// and a list that holds the selected candidate leaves one remote address to
// pair with.
//
// Refused before anything is touched, outside a Controlled both-lite session
// that has started and not concluded; the comment on
// peer_updated_candidates() names each refusal. A nomination an incoming
// check gave ends the session's claim to the list: no lite agent sends a
// check, so the peer is not what peer_is_lite says, and from there the
// session is a lite one against a full peer.
template <class CP>
inline result<void, Error> IceAgent<CP>::peer_updated_candidates(std::string_view remote_ufrag,
                                                                 std::vector<Candidate> updated) {
    if (!cfg_.lite || !cfg_.peer_is_lite) {
        return Error{ErrorCategory::Invalid, 0,
                     "peer_updated_candidates() is for a session where both agents are lite "
                     "(lite and peer_is_lite)"};
    }
    if (cfg_.trickle) {
        return Error{ErrorCategory::Invalid, 0,
                     "both-lite (lite + peer_is_lite) does not support trickle"};
    }
    if (role_ != IceRole::Controlled) {
        return Error{ErrorCategory::Invalid, 0,
                     "peer_updated_candidates() is for the Controlled agent: the Controlling one "
                     "selects at Start(), and its application sends the list"};
    }
    // The list is the peer's for the session whose ufrag it was signalled
    // under. A restart changes the peer's ufrag, and a list of the session
    // before that reaches this agent after the Start() of the new one would
    // select a pair of addresses the peer held before.
    if (remote_ufrag != cfg_.remote.ufrag) {
        return Error{ErrorCategory::Invalid, 0,
                     "the updated candidate list came under the ufrag '" +
                         std::string{remote_ufrag} + "', not this session's '" + cfg_.remote.ufrag +
                         "'"};
    }
    if (!started_) {
        return Error{ErrorCategory::Invalid, 0,
                     "ICE checks have not started: Start() comes before the peer's updated "
                     "candidate list"};
    }
    if (concluded_) {
        return Error{ErrorCategory::Invalid, 0,
                     "ICE has concluded; an updated candidate list needs a restart (RFC 8445 §9)"};
    }
    if (!nominated_pair_.empty()) {
        return Error{ErrorCategory::Invalid, 0,
                     "an incoming check has nominated a pair, so the peer is not lite; an updated "
                     "candidate list does not apply"};
    }
    remote_candidates_.clear();
    for (auto& candidate : updated) (void)admit_remote_candidate(std::move(candidate));
    // Each component's pair is selected before the cap, as at Start(), and
    // kept through it: with the list's candidate on several of our addresses,
    // the cap kept the pairs of the higher priority and not the mirror of
    // the Controlling side's pair.
    const auto selected = lite_selection();
    checklist_.initialize(form_capped_pairs(local_candidates_, remote_candidates_, role_,
                                            cfg_.max_candidate_pairs, selected.keys));
    ++checklist_generation_;
    select_lite_pairs(selected.keys);
    maybe_conclude();
    return {};
}

// The other half of the exchange, on the Controlling side: its application
// reports how sending the list went. A report applies exactly while the
// exchange it names is pending, and each refusal names why it does not. While
// one is pending the rest is known -- both agents lite, no trickle, started,
// not concluded -- except the role: a role conflict during the exchange may
// have made this agent Controlled (RFC 8445 §7.3.1.1), and the exchange is
// still its application's to report, so the role is asked of no pending
// exchange. An incoming check changes nothing here either: it names a pair the
// nomination of which stands, and whether the list reached the peer is still
// the application's to say.
template <class CP>
inline std::optional<Error> IceAgent<CP>::exchange_report_refused(std::uint64_t exchange) const {
    if (!cfg_.lite || !cfg_.peer_is_lite) {
        return Error{ErrorCategory::Invalid, 0,
                     "a report on the updated candidate exchange is for a session where both "
                     "agents are lite (lite and peer_is_lite)"};
    }
    if (cfg_.trickle) {
        return Error{ErrorCategory::Invalid, 0,
                     "both-lite (lite + peer_is_lite) does not support trickle"};
    }
    if (updated_exchange_) {
        // The report is for the pending exchange or for another: one reported
        // late, of a session a restart has flushed (RFC 8445 §9), or an id
        // this agent never gave. Another's is refused here, before anything is
        // asked of the session, and the pending exchange is left as it is.
        if (*updated_exchange_ == exchange) return std::nullopt;
        return Error{ErrorCategory::Invalid, 0,
                     "the report names updated candidate exchange " + std::to_string(exchange) +
                         "; the pending one is " + std::to_string(*updated_exchange_)};
    }
    if (role_ != IceRole::Controlling) {
        return Error{ErrorCategory::Invalid, 0,
                     "a report on the updated candidate exchange is for the Controlling agent: the "
                     "Controlled side completes on the Controlling side's list"};
    }
    if (!started_) {
        return Error{ErrorCategory::Invalid, 0,
                     "ICE checks have not started: Start() comes before a report on the updated "
                     "candidate exchange"};
    }
    if (concluded_) {
        return Error{
            ErrorCategory::Invalid, 0,
            "ICE has concluded; an updated candidate exchange needs a restart (RFC 8445 §9)"};
    }
    return Error{ErrorCategory::Invalid, 0, "no updated candidate exchange is pending"};
}

// RFC 8445 §8.2: the peer took the list, so the exchange is complete and
// "ICE processing is complete after and only after the updated candidate
// exchange is complete." What the selection nominated is final now, and
// maybe_conclude() says so.
template <class CP>
inline result<void, Error> IceAgent<CP>::updated_candidates_completed(std::uint64_t exchange) {
    if (auto refused = exchange_report_refused(exchange)) return *refused;
    updated_exchange_.reset();
    maybe_conclude();
    return {};
}

// The list did not reach the peer, or the peer would not take it: the two
// have not agreed on a pair, so the session is over the way a failed one is
// (the one path that ends a session with Failed, previous session retired),
// and a restart is what begins another.
template <class CP>
inline result<void, Error> IceAgent<CP>::updated_candidates_failed(std::uint64_t exchange) {
    if (auto refused = exchange_report_refused(exchange)) return *refused;
    updated_exchange_.reset();
    checklist_.fail();
    maybe_conclude();
    return {};
}

// ---- Start and restart (RFC 8445 §6, §9); trickle (RFC 8838) ----

template <class CP>
inline result<void, Error> IceAgent<CP>::start() {
    if (started_) {
        // A second start() would re-run checklist_.initialize(), which
        // replaces and re-sorts pairs_ while nominating_/
        // nominated_pair_/pending_nomination_/checked_pairs_ still hold
        // indices into the old ordering -- later Checklist::pair() calls
        // (pairs_.at) would throw std::out_of_range or act on the wrong
        // pair. Restart under fresh credentials is restart()'s job.
        return Error{ErrorCategory::Invalid, 0, "ICE checks already started"};
    }
    // Consent checks begin with Start, and a restart starts again, so this
    // is where the timers they run on are asked for, and before anything is
    // touched: a refused configuration leaves the agent as it was. An
    // ICE-lite agent sends no consent checks, so it is not asked.
    if (cfg_.consent && !cfg_.lite) {
        if (auto checked = check_consent_timers(); !checked) {
            return checked;
        }
    }
    // A USE-CANDIDATE accepted before Start() must survive the rebuild:
    // snapshot the affected pairs by identity (local base + remote
    // address + component -- the checklist's own redundancy key: two
    // components can share a local base and a remote address, so an
    // address-only identity aliases across components and can protect
    // or restore the wrong pair) and re-apply them to the re-sorted
    // checklist. Indices are meaningless across initialize(), and so is
    // any concluded/nominated state computed against the old ordering.
    // Deferred nominations (full agent, pair not yet Succeeded) and
    // accepted ones (lite §7.3.2, nominated directly) are handled
    // separately: the latter restore bookkeeping WITHOUT replaying
    // Nominated/Completed the consumer already saw.
    struct NomIdentity {
        TransportAddress local_base;
        TransportAddress remote;
        std::uint16_t component;
    };
    std::vector<NomIdentity> deferred_noms;
    std::vector<NomIdentity> accepted_noms;
    deferred_noms.reserve(pending_nomination_.size());
    accepted_noms.reserve(nominated_pair_.size());
    for (const auto idx : pending_nomination_) {
        deferred_noms.push_back({checklist_.pair(idx).local.base,
                                 checklist_.pair(idx).remote.address,
                                 checklist_.pair(idx).local.component});
    }
    for (const auto& [component, idx] : nominated_pair_) {
        accepted_noms.push_back({checklist_.pair(idx).local.base,
                                 checklist_.pair(idx).remote.address,
                                 checklist_.pair(idx).local.component});
    }
    const bool was_concluded = concluded_;  // pre-Start lite acceptance
    // Protection-aware bounded pairing: form_capped_pairs() pre-prunes locals
    // and remotes and extracts only the top pairs needed (evenly across
    // components per §6.1.2.5) without materializing the full cross-product.
    // Accepted (lite §7.3.2) and deferred (full agent, §7.3.1.5 pending)
    // nomination identities are retained first up to `max_candidate_pairs`,
    // and the configured bound always holds.
    std::vector<PairKey> protected_keys;
    protected_keys.reserve(accepted_noms.size() + deferred_noms.size());
    for (const auto& n : accepted_noms) {
        protected_keys.push_back(PairKey{n.component, n.local_base, n.remote});
    }
    for (const auto& n : deferred_noms) {
        protected_keys.push_back(PairKey{n.component, n.local_base, n.remote});
    }
    // Both lite: each component's pair is selected before the cap (RFC 8445
    // §8.2) and kept through it, for select_lite_pairs() to nominate below.
    // A pre-Start incoming USE-CANDIDATE has already shown the peer is not
    // lite, so leave its restored nominations undisturbed.
    std::optional<LiteSelection> lite_sel;
    if (cfg_.lite && cfg_.peer_is_lite && !cfg_.trickle && accepted_noms.empty()) {
        lite_sel = lite_selection();
        for (const auto& key : lite_sel->keys) protected_keys.push_back(key);
    }
    auto pairs = form_capped_pairs(local_candidates_, remote_candidates_, role_,
                                   cfg_.max_candidate_pairs, protected_keys);
    checklist_.initialize(std::move(pairs));
    ++checklist_generation_;
    // initialize() re-sorts and re-indexes the pairs (and clears the
    // triggered queue), so any index-tracking state captured against the
    // pre-Start checklist must go too. The learned candidates
    // themselves survive in local_candidates_/remote_candidates_.
    nominating_.clear();
    pending_nomination_.clear();
    pending_nom_txn_.clear();
    checked_pairs_.clear();
    nominated_pair_.clear();
    concluded_ = false;  // recomputed below from the re-applied nominations
    for (auto& [id, entry] : retired_checks_) (void)entry.txn.close();
    retired_checks_.clear();
    for (const auto& n : deferred_noms) {
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            const CandidatePair& p = checklist_.pair(i);
            if (p.local.component == n.component && p.local.base == n.local_base &&
                p.remote.address == n.remote && pending_nomination_.count(i) == 0) {
                pending_nomination_.insert(i);
                break;
            }
        }
    }
    for (const auto& n : accepted_noms) {
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            CandidatePair& p = checklist_.pair(i);
            if (p.local.component != n.component || p.local.base != n.local_base ||
                p.remote.address != n.remote) {
                continue;
            }
            p.state = CandidatePairState::Succeeded;
            if (!p.nominated) {
                p.nominated = true;
                on_nominated(p.local.component, i, /*emit_event=*/false);
            }
            break;
        }
    }
    started_ = true;
    paced_ = false;
    if (cfg_.lite && cfg_.peer_is_lite && cfg_.trickle) {
        // The §6.2 selection runs once, here; candidates trickled
        // afterwards would never re-select and the session would
        // silently stall. Reject the combination loudly instead of
        // accepting a configuration that cannot converge.
        return Error{ErrorCategory::Invalid, 0,
                     "both-lite (lite + peer_is_lite) does not support trickle; "
                     "supply all candidates before Start"};
    }
    if (lite_sel) {
        // RFC 8445 §6.2 (both-lite): "it selects a candidate pair based
        // on the ones in the candidate exchange ... and then updates
        // the peer with the new candidate information reflecting that
        // selection, if needed (it is never needed for an IPv4-only
        // host)". No checks are exchanged between lite agents; each side
        // selects from the exchange.
        //
        // One pair for every component (the ordinary both-lite IPv4
        // deployment): the selection is identical for either role, so BOTH
        // endpoints apply it and conclude here. The pairs are counted before
        // any cap, as the one selected is: "if there is only one candidate
        // pair" (§8.2), and a cap that leaves one pair of several does not
        // make it so.
        //
        // With several pairs in a component, §8.2 has the Controlling agent
        // update the peer with its selection. That list goes by the
        // application's signaling: the Controlling side selects here, and
        // its Nominated events name its selected candidates, which is the
        // list; the Controlled side selects nothing at Start() and stays
        // Running, with no event and no wake-up, until the application
        // relays the list in peer_updated_candidates().
        //
        // The Controlling side with a list to send has selected, and not
        // concluded: "ICE processing is complete after and only after the
        // updated candidate exchange is complete" (§8.2), and that exchange
        // is its application's. So the session waits here, Running, with no
        // wake-up, for one of that application's two reports (see
        // updated_candidates_completed()). A selection that left a component
        // without a pair is no such case: nothing is exchanged for it, and
        // the tail below ends the session as it does for one pair.
        if (lite_sel->single_pair || role_ == IceRole::Controlling) {
            select_lite_pairs(lite_sel->keys);
            if (!lite_sel->single_pair &&
                checklist_.state(cfg_.components) == ChecklistState::Completed) {
                updated_exchange_ = ++updated_exchange_count_;
            }
            // Conclusion deliberately does NOT run here: the flags are
            // not final yet and the unified tail conclusion (below)
            // covers this path, including its failure outcomes (a
            // partial both-lite selection used to end Start silently).
        }
    }
    if (!cfg_.trickle) {
        // Non-trickle: every candidate is already known, so both sides
        // are trivially "done" -- preserves M8's one-shot behavior.
        local_done_ = true;
        remote_done_ = true;
    }
    // Conclusion runs for EVERY finalized Start path (not only restored
    // accepted nominations): running it earlier -- or gating it on
    // accepted_noms -- left an insufficient NON-EMPTY checklist (a
    // capped two-component both-lite selection with no pre-Start
    // nominations) in state() == Failed with no terminal event and --
    // for a lite agent, which has no pacing timer -- no later drive to
    // run maybe_conclude() again (the v0.10.0/v0.11.0 silent-terminal
    // findings). An EMPTY checklist is deliberately left Running:
    // peer-reflexive remote candidates can still be learned from
    // inbound checks (the responder test's flow), so it is "not yet",
    // not "nothing worked". The pre-Start conclusion's
    // duplicate-Completed suppression stays keyed on the
    // accepted-nomination identity.
    if (was_concluded && !accepted_noms.empty() &&
        checklist_.state(cfg_.components) == ChecklistState::Completed) {
        // Already reported pre-Start: restore the latch, don't replay
        // the Completed event for an unchanged generation.
        concluded_ = true;
    } else {
        maybe_conclude();  // empty checklists stay Running (see above)
    }
    return {};
}

template <class CP>
inline result<void, Error> IceAgent<CP>::restart(IceCredentials new_local,
                                                 IceCredentials new_remote) {
    // RFC 8445 §9 lets data keep flowing on the previous selected pair while
    // the restart runs, and RFC 7675 §5.1 has an endpoint that does so
    // "continue to perform consent freshness on that candidate pair". The
    // peer does the same, with the credentials it still holds, so those are
    // what its checks are answered with (answer_previous_session()). Each
    // target already holds the credentials of the session its pair was
    // nominated under, and with consent freshness on they are all the
    // answering goes by. Without it, and for an ICE-lite agent, nothing
    // records which pairs are still in service, so the credentials of the
    // session are what answer, on any path, until the restart concludes.
    if (!cfg_.consent || cfg_.lite) {
        prev_local_ = cfg_.local;
        prev_remote_ = cfg_.remote;
    }
    cfg_.local = std::move(new_local);
    cfg_.remote = std::move(new_remote);
    checklist_ = Checklist{};
    ++checklist_generation_;
    local_candidates_.clear();
    remote_candidates_.clear();
    remote_foundations_ = FoundationTable{};
    local_foundations_ = FoundationTable{};
    for (auto& [idx, txn] : active_checks_) (void)txn.close();
    active_checks_.clear();
    nominated_pair_.clear();
    // A consent check in flight was sent by the previous session; it is
    // closed with the ordinary checks, and the next one goes out on the
    // schedule already set (consent_target_, consent_last_ok_ and
    // consent_next_send_ stay). A component whose consent was lost before
    // the restart has nothing to continue: §5.1 needs a new session for
    // that pair.
    for (auto& [component, txn] : consent_checks_) (void)txn.close();
    consent_checks_.clear();
    for (auto it = consent_target_.begin(); it != consent_target_.end();) {
        if (consent_lost_reported_.count(it->first) == 0) {
            ++it;
            continue;
        }
        consent_last_ok_.erase(it->first);
        consent_next_send_.erase(it->first);
        it = consent_target_.erase(it);
    }
    consent_lost_reported_.clear();
    nominating_.clear();
    pending_nomination_.clear();
    pending_nom_txn_.clear();
    // checked_pairs_ is index-based against the (replaced) checklist and
    // would otherwise block admission of new peer-reflexive pairs into
    // recycled slots; outbound_/events_ may still hold datagrams and
    // events signed with the old generation's credentials.
    checked_pairs_.clear();
    for (auto& [id, entry] : retired_checks_) (void)entry.txn.close();
    retired_checks_.clear();
    outbound_.clear();
    events_.clear();
    started_ = false;
    paced_ = false;
    concluded_ = false;
    agent_failed_ = false;
    // The exchange the session before was waiting on is not the new one's:
    // its report is refused from here on, by the id it names.
    updated_exchange_.reset();
    local_done_ = false;
    remote_done_ = false;
    return {};
}

// "Topmost" is read over the whole column, the checklist's pairs of the
// foundation and the new one, as the tables of RFC 8838 §12 draw it: the
// new pair has to be above every one of them, by the comparison initialize()
// made for the pairs present at Start() (is_above_in_foundation()). An
// existing pair of the same component and priority keeps the new one from
// being topmost: the two would then tie, and the pair that is already there
// was topmost first. Only the new pair's state is set; §12 says nothing
// about the others, and a pair that was topmost stays Waiting.
template <class CP>
inline CandidatePairState IceAgent<CP>::trickled_pair_state(const CandidatePair& fresh) const {
    bool topmost = true;
    bool succeeded_sibling = false;
    for (const auto& p : checklist_.pairs()) {
        if (p.foundation() != fresh.foundation()) continue;
        if (p.state == CandidatePairState::Succeeded) succeeded_sibling = true;
        if (!is_above_in_foundation(fresh, p)) topmost = false;
    }
    if (topmost || succeeded_sibling) return CandidatePairState::Waiting;
    return CandidatePairState::Frozen;
}

template <class CP>
inline void IceAgent<CP>::insert_trickled_pairs(std::vector<CandidatePair> fresh) {
    for (auto& np : fresh) {
        auto existing = find_pair_index(np.local.base, np.remote.address, np.local.component);
        if (existing) {
            CandidatePair& old = checklist_.pair(*existing);
            if (old.state == CandidatePairState::Succeeded ||
                old.state == CandidatePairState::InProgress) {
                continue;
            }
            if (np.priority > old.priority) {
                old.local = np.local;
                old.remote = np.remote;
                old.priority = np.priority;
            }
            continue;
        }
        np.state = trickled_pair_state(np);
        (void)admit_pair(std::move(np));
    }
    maybe_conclude();
}

}  // namespace byoio::ice
