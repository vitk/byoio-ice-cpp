// byoio::ice — forming and pruning checklists of candidate pairs
// (RFC 8445 §6.1.2), plus the stateful Checklist scheduler (§6.1.4 frozen
// algorithm, §7.2.5.4 triggered checks).
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "byoio/ice/candidate_pair.hpp"

namespace byoio::ice {

// RFC 8445 §6.1.2.2 "Forming Candidate Pairs": pair every local candidate
// with every remote candidate that shares its component id and address
// family (IPv4 only pairs with IPv4, IPv6 only with IPv6). Pair priorities
// are computed for `role` (this agent's ICE role); the peer independently
// forms the same set of pairs from its own candidate lists using the
// opposite role, and — because the pair-priority formula treats
// controlling/controlled symmetrically once the role is fixed on each side
// — ends up with the same priorities in the same order (RFC 8445 §6.1.2.3).
[[nodiscard]] inline std::vector<CandidatePair> form_pairs(const std::vector<Candidate>& locals,
                                                           const std::vector<Candidate>& remotes,
                                                           IceRole role) {
    std::vector<CandidatePair> pairs;
    pairs.reserve(locals.size() * remotes.size());
    for (const auto& l : locals) {
        for (const auto& r : remotes) {
            if (l.component != r.component) continue;
            if (l.address.family != r.address.family) continue;
            CandidatePair p;
            p.local = l;
            p.remote = r;
            p.update_priority(role);
            pairs.push_back(std::move(p));
        }
    }
    return pairs;
}

// RFC 8445 §6.1.2.4 "Pruning the Pairs": pairs are redundant when their
// local candidates share a base and they target the same remote candidate —
// this commonly happens when a server-reflexive candidate's mapped address
// equals its own host candidate's address (no NAT between the agent and the
// STUN server), producing two pairs that would send from the same local
// 5-tuple. Keep only the highest-priority pair per (local base, remote
// candidate) group.
[[nodiscard]] inline std::vector<CandidatePair> prune_pairs(std::vector<CandidatePair> pairs) {
    // The redundancy key includes the component: pairs for different
    // components of the same data stream (e.g. RTP and RTCP sharing a base
    // and remote address) are distinct pairs -- each component needs its own
    // valid pair to conclude ICE (§8.1.2). Collapsing across components
    // (this function's old key) left the second component checkless.
    std::map<std::tuple<std::uint16_t, TransportAddress, TransportAddress>, std::size_t> best_index;
    for (std::size_t i = 0; i < pairs.size(); ++i) {
        auto key =
            std::make_tuple(pairs[i].local.component, pairs[i].local.base, pairs[i].remote.address);
        auto it = best_index.find(key);
        if (it == best_index.end() || pairs[i].priority > pairs[it->second].priority) {
            best_index[std::move(key)] = i;
        }
    }
    std::vector<CandidatePair> pruned;
    pruned.reserve(best_index.size());
    for (const auto& [key, idx] : best_index) pruned.push_back(std::move(pairs[idx]));
    return pruned;
}

// Cap a pruned pair list to the `max` highest-priority pairs (the
// max-candidate-pairs bound IceAgentConfig applies; ties keep insertion
// order via a stable sort). Returned order is priority-descending.
[[nodiscard]] inline std::vector<CandidatePair> cap_pairs(std::vector<CandidatePair> pairs,
                                                          std::size_t max) {
    if (max == 0) return {};
    if (pairs.size() <= max) return pairs;
    std::stable_sort(
        pairs.begin(), pairs.end(),
        [](const CandidatePair& a, const CandidatePair& b) { return a.priority > b.priority; });
    pairs.resize(max);
    return pairs;
}

// RFC 8445 §6.1.2.1 "Checklist State": Running (still has work to do),
// Completed (a nominated, succeeded pair exists for every component),
// Failed (nothing left to try and no component was ever satisfied).
enum class ChecklistState : std::uint8_t { Running, Completed, Failed };

// One checklist: the ordered candidate pairs for one media stream (or, for
// a single-stream agent, the whole session), plus the RFC 8445 §6.1.4
// frozen scheduling algorithm and the §7.2.5.4 triggered-check queue that
// together decide which pair IceAgent should check next.
//
// RFC 8445 groups pairs by foundation *across all of a session's
// checklists* both when computing initial states (§6.1.2.6) and when
// unfreezing after a success (§7.2.5.3.3). This class only coordinates
// within its own pairs; a caller running more than one checklist (multiple
// media streams) is responsible for calling unfreeze_foundation() on every
// sibling Checklist when one of them succeeds.
class Checklist {
public:
    // Take ownership of already formed+pruned pairs (see form_pairs() /
    // prune_pairs()) and run the RFC 8445 §6.1.2.6 initial state
    // computation: pairs are sorted by priority (descending, for ordinary
    // check selection), all start Frozen, then for each group of pairs
    // sharing a foundation, the pair with the lowest component ID (highest
    // priority breaks ties) is set to Waiting.
    void initialize(std::vector<CandidatePair> pairs) {
        pairs_ = std::move(pairs);
        failed_ = false;
        triggered_.clear();
        std::sort(pairs_.begin(), pairs_.end(), [](const CandidatePair& a, const CandidatePair& b) {
            return a.priority > b.priority;
        });
        for (auto& p : pairs_) p.state = CandidatePairState::Frozen;

        std::unordered_map<std::string, std::size_t> best;  // foundation -> pair index
        for (std::size_t i = 0; i < pairs_.size(); ++i) {
            const std::string fnd = pairs_[i].foundation();
            auto it = best.find(fnd);
            if (it == best.end()) {
                best.emplace(fnd, i);
                continue;
            }
            const CandidatePair& cur = pairs_[it->second];
            const CandidatePair& cand = pairs_[i];
            const bool better =
                cand.local.component < cur.local.component ||
                (cand.local.component == cur.local.component && cand.priority > cur.priority);
            if (better) it->second = i;
        }
        for (const auto& [fnd, idx] : best) pairs_[idx].state = CandidatePairState::Waiting;
    }

    [[nodiscard]] const std::vector<CandidatePair>& pairs() const noexcept { return pairs_; }
    [[nodiscard]] CandidatePair& pair(std::size_t index) { return pairs_.at(index); }
    [[nodiscard]] const CandidatePair& pair(std::size_t index) const { return pairs_.at(index); }
    [[nodiscard]] std::size_t add_pair(CandidatePair p) {
        pairs_.push_back(std::move(p));
        return pairs_.size() - 1;
    }

    void replace_pair(std::size_t index, CandidatePair p) {
        std::erase(triggered_, index);
        pairs_.at(index) = std::move(p);
    }

    // RFC 8445 §7.2.5.4: queue a pair for an out-of-schedule check (a
    // triggered check), e.g. because a request for it just arrived, or a
    // check response revealed a new valid pair. No-op if already queued or
    // if the pair already succeeded; a pair that is currently InProgress or
    // previously Failed IS re-queued (§7.3.1.4) -- cancelling any live
    // retransmission timer for an InProgress pair being re-triggered is
    // IceAgent's job, since only it tracks the live CheckClientTransaction.
    void trigger(std::size_t index) {
        if (index >= pairs_.size()) return;
        if (pairs_[index].state == CandidatePairState::Succeeded) return;
        for (auto i : triggered_) {
            if (i == index) return;
        }
        triggered_.push_back(index);
    }

    // RFC 8445 §6.1.4.2 "Performing Connectivity Checks": the next pair to send
    // a check on -- the front of the triggered-check queue if non-empty, else
    // the highest-priority Waiting pair, the lowest component ID breaking a
    // tie (step 3), else -- when nothing is Waiting -- the first Frozen pair,
    // in priority order, whose foundation has no pair Waiting or InProgress
    // (step 2). Returns std::nullopt once nothing is left to check (see
    // state() to tell Completed from Failed). Moves the chosen pair to
    // InProgress.
    [[nodiscard]] std::optional<std::size_t> next_check() {
        if (auto idx = pop_triggered()) return idx;
        if (auto idx = highest_priority_in_state(CandidatePairState::Waiting)) {
            pairs_[*idx].state = CandidatePairState::InProgress;
            return idx;
        }
        // RFC 8445 §6.1.4.2 step 2: for a given foundation, only unfreeze a
        // pair when *no* pair with that foundation (in any checklist; here
        // one checklist per agent) is Waiting or In-Progress -- the frozen
        // algorithm's whole point of limiting simultaneous checks per
        // foundation. Unfreezing the top Frozen pair unconditionally let
        // every foundation progress in parallel.
        for (std::size_t i = 0; i < pairs_.size(); ++i) {
            if (pairs_[i].state != CandidatePairState::Frozen) continue;
            if (foundation_active(pairs_[i].foundation())) continue;
            pairs_[i].state = CandidatePairState::InProgress;
            return i;
        }
        return std::nullopt;
    }

    // Is any pair with this foundation Waiting or In-Progress?
    [[nodiscard]] bool foundation_active(const std::string& foundation) const {
        for (const auto& p : pairs_) {
            if (p.foundation() != foundation) continue;
            if (p.state == CandidatePairState::Waiting ||
                p.state == CandidatePairState::InProgress) {
                return true;
            }
        }
        return false;
    }

    // Pop one explicitly trigger()-ed pair (§7.2.5.4). Historically the
    // "lite dispatch" hook; since the v0.6 lite rework (§2.5: lite agents
    // generate no checks) IceAgent no longer calls this for lite agents,
    // but the operation itself remains generally useful.
    [[nodiscard]] std::optional<std::size_t> next_triggered_check() { return pop_triggered(); }

    // RFC 8445 §7.2.5.3.3: once the pair at `index` succeeds, unfreeze every
    // other Frozen pair in *this* checklist sharing its foundation.
    void unfreeze_same_foundation(std::size_t index) {
        if (index >= pairs_.size()) return;
        unfreeze_foundation(pairs_[index].foundation());
    }
    // Unfreeze every Frozen pair (in this checklist) with the given
    // foundation. Exposed directly so a multi-checklist IceAgent can
    // propagate a sibling checklist's success here too.
    void unfreeze_foundation(const std::string& foundation) {
        for (auto& p : pairs_) {
            if (p.state == CandidatePairState::Frozen && p.foundation() == foundation) {
                p.state = CandidatePairState::Waiting;
            }
        }
    }

    // RFC 8445 §6.1.2.1 / §8: Completed once every component in `components`
    // has a nominated, Succeeded pair; Failed once nothing remains
    // Waiting/Frozen/InProgress/Succeeded-but-unnominated and that's still
    // not the case; else Running.
    // RFC 8445 §7.2.5.3.4: a failed nomination (either role) sets the
    // checklist state to Failed outright -- latched, regardless of other
    // pairs still having work to do. Cleared only by initialize().
    void fail() noexcept { failed_ = true; }

    [[nodiscard]] ChecklistState state(const std::vector<std::uint16_t>& components) const {
        if (failed_) return ChecklistState::Failed;
        // No pairs yet (e.g. still waiting to learn candidates): nothing has
        // failed, there's just nothing to report progress on yet.
        if (pairs_.empty()) return ChecklistState::Running;
        bool any_pending = false;
        for (const auto& p : pairs_) {
            // A Succeeded-but-not-yet-nominated pair still has a path to
            // Completed (the controlling side nominates it, or the peer's
            // nomination request is already in flight) even when nothing
            // else is Waiting/Frozen/InProgress -- e.g. the controlled side,
            // which never self-nominates, would otherwise see "nothing
            // pending" the instant its only check succeeds and
            // misreport Failed a moment before the peer's nomination
            // arrives. Only a pair that is Failed (or one that never
            // existed) truly has nothing left to try.
            if (p.state == CandidatePairState::Waiting || p.state == CandidatePairState::Frozen ||
                p.state == CandidatePairState::InProgress ||
                (p.state == CandidatePairState::Succeeded && !p.nominated)) {
                any_pending = true;
                break;
            }
        }
        bool all_nominated = !components.empty();
        for (auto comp : components) {
            bool nominated = false;
            for (const auto& p : pairs_) {
                if (p.local.component == comp && p.nominated &&
                    p.state == CandidatePairState::Succeeded) {
                    nominated = true;
                    break;
                }
            }
            if (!nominated) {
                all_nominated = false;
                break;
            }
        }
        if (all_nominated) return ChecklistState::Completed;
        if (!any_pending) return ChecklistState::Failed;
        return ChecklistState::Running;
    }

    // Highest-priority Succeeded (valid) pair for `component`, if any --
    // what the controlling agent nominates (RFC 8445 §8.1.1). A pair whose
    // nomination failed is Failed, so it is not among them.
    [[nodiscard]] std::optional<std::size_t> best_valid_pair(std::uint16_t component) const {
        std::optional<std::size_t> best;
        for (std::size_t i = 0; i < pairs_.size(); ++i) {
            if (pairs_[i].local.component != component) continue;
            if (pairs_[i].state != CandidatePairState::Succeeded) continue;
            if (!best || pairs_[i].priority > pairs_[*best].priority) best = i;
        }
        return best;
    }

private:
    [[nodiscard]] std::optional<std::size_t> pop_triggered() {
        while (!triggered_.empty()) {
            const std::size_t idx = triggered_.front();
            triggered_.pop_front();
            if (idx >= pairs_.size()) continue;
            CandidatePairState& st = pairs_[idx].state;
            if (st == CandidatePairState::Waiting || st == CandidatePairState::Frozen ||
                st == CandidatePairState::Failed || st == CandidatePairState::InProgress) {
                st = CandidatePairState::InProgress;
                return idx;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<std::size_t> highest_priority_in_state(
        CandidatePairState wanted) const {
        std::optional<std::size_t> best;
        for (std::size_t i = 0; i < pairs_.size(); ++i) {
            if (pairs_[i].state != wanted) continue;
            if (!best || outranks(pairs_[i], pairs_[*best])) best = i;
        }
        return best;
    }

    // RFC 8445 §6.1.4.2 step 3: the agent picks "the highest-priority
    // candidate pair (if there are multiple pairs with the same priority,
    // the pair with the lowest component ID is picked)". The priority comes
    // first here; in the initial state computation (§6.1.2.6 step 4) it is
    // the component ID that does.
    static bool outranks(const CandidatePair& a, const CandidatePair& b) noexcept {
        if (a.priority != b.priority) return a.priority > b.priority;
        return a.local.component < b.local.component;
    }

    std::vector<CandidatePair> pairs_;
    bool failed_ = false;  // §7.2.5.3.4 nomination-failure latch
    std::deque<std::size_t> triggered_;
};

}  // namespace byoio::ice
