// byoio::ice — forming and pruning checklists of candidate pairs
// (RFC 8445 §6.1.2), plus the stateful Checklist scheduler (§6.1.4 frozen
// algorithm, §7.2.5.4 triggered checks).
#pragma once

#include <algorithm>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <queue>
#include <set>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "byoio/ice/candidate_pair.hpp"

namespace byoio::ice {

// Identity key for redundancy pruning (RFC 8445 §6.1.2.4) and pre-Start
// nomination protection: two pairs with the same (component, local base,
// remote address) would send on the same 5-tuple for the same component.
struct PairKey {
    std::uint16_t component = 0;
    core::TransportAddress local_base{};
    core::TransportAddress remote{};
    bool operator==(const PairKey&) const = default;
    std::strong_ordering operator<=>(const PairKey&) const = default;
};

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
    // Count only matching (component, family) combinations before reserving
    // so mismatched components/families never over-allocate.
    using BucketKey = std::pair<std::uint16_t, core::Family>;
    std::map<BucketKey, std::size_t> local_counts;
    for (const auto& l : locals) ++local_counts[{l.component, l.address.family}];
    std::size_t exact = 0;
    for (const auto& r : remotes) {
        if (const auto it = local_counts.find({r.component, r.address.family});
            it != local_counts.end()) {
            exact += it->second;
        }
    }
    std::vector<CandidatePair> pairs;
    pairs.reserve(exact);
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

// RFC 8445 §6.1.2.5 "Removing Lower-Priority Pairs": cap a pruned pair list
// to at most `max` pairs, distributing slots evenly across components so a
// higher-priority component cannot starve another, while retaining the
// highest-priority pairs within each component (ties keep insertion order).
// When `pairs.size() > max`, returned order is priority-descending.
[[nodiscard]] inline std::vector<CandidatePair> cap_pairs(std::vector<CandidatePair> pairs,
                                                          std::size_t max) {
    if (max == 0) return {};
    if (pairs.size() <= max) return pairs;
    std::map<std::uint16_t, std::vector<std::size_t>> by_comp;
    for (std::size_t i = 0; i < pairs.size(); ++i) by_comp[pairs[i].local.component].push_back(i);
    for (auto& [comp, idxs] : by_comp) {
        std::stable_sort(idxs.begin(), idxs.end(), [&](std::size_t a, std::size_t b) {
            return pairs[a].priority > pairs[b].priority;
        });
    }
    std::map<std::uint16_t, std::size_t> cursor;
    std::vector<CandidatePair> kept;
    kept.reserve(max);
    while (kept.size() < max) {
        std::optional<std::uint16_t> best_comp;
        std::size_t best_taken = 0;
        std::uint64_t best_prio = 0;
        for (const auto& [comp, idxs] : by_comp) {
            const std::size_t pos = cursor[comp];
            if (pos >= idxs.size()) continue;
            const std::uint64_t prio = pairs[idxs[pos]].priority;
            if (!best_comp || pos < best_taken || (pos == best_taken && prio > best_prio)) {
                best_comp = comp;
                best_taken = pos;
                best_prio = prio;
            }
        }
        if (!best_comp) break;
        const std::size_t idx = by_comp[*best_comp][cursor[*best_comp]++];
        kept.push_back(std::move(pairs[idx]));
    }
    std::stable_sort(kept.begin(), kept.end(), [](const CandidatePair& a, const CandidatePair& b) {
        return a.priority > b.priority;
    });
    return kept;
}

// Form, prune (RFC 8445 §6.1.2.4) and cap (RFC 8445 §6.1.2.5) candidate pairs
// directly from `locals` and `remotes` without materializing their full
// cross-product.
//
// Because compute_pair_priority() is strictly increasing in each candidate's
// capped priority, pre-pruning locals by (component, family, base) and remotes
// by (component, family, address) selects the exact winner prune_pairs() would
// keep for every combination. Sorting each (component, family) bucket by
// capped priority descending makes pair priority non-increasing along both
// axes, so a small per-component max-heap extracts only the pairs needed to
// fill `max_pairs` (evenly across components per §6.1.2.5) in
// O((L + R) log(L + R) + K log K) time and O(L + R + K) memory.
//
// Pairs whose identity appears in `protected_keys` are retained first (up to
// `max_pairs`) so pre-Start nominations survive the cap. Returned pairs are
// sorted by priority descending.
[[nodiscard]] inline std::vector<CandidatePair> form_capped_pairs(
    const std::vector<Candidate>& locals, const std::vector<Candidate>& remotes, IceRole role,
    std::size_t max_pairs, const std::vector<PairKey>& protected_keys = {}) {
    if (max_pairs == 0 || locals.empty() || remotes.empty()) return {};

    const auto capped_prio = [](std::uint32_t p) noexcept {
        return p < kMaxCandidatePriority ? p : kMaxCandidatePriority;
    };
    const auto pair_prio = [role](const Candidate& l, const Candidate& r) noexcept {
        return role == IceRole::Controlling ? compute_pair_priority(l.priority, r.priority)
                                            : compute_pair_priority(r.priority, l.priority);
    };
    const auto make_pair = [role](const Candidate& l, const Candidate& r) {
        CandidatePair p;
        p.local = l;
        p.remote = r;
        p.update_priority(role);
        return p;
    };

    // Step 1: Pre-prune locals by (component, address.family, base) and
    // remotes by (component, address.family, address), keeping the first
    // candidate with the maximum capped priority per key.
    using CandKey = std::tuple<std::uint16_t, core::Family, core::TransportAddress>;
    std::map<CandKey, std::size_t> best_local;
    for (std::size_t i = 0; i < locals.size(); ++i) {
        const auto& c = locals[i];
        CandKey key{c.component, c.address.family, c.base};
        auto it = best_local.find(key);
        if (it == best_local.end() ||
            capped_prio(c.priority) > capped_prio(locals[it->second].priority)) {
            best_local[std::move(key)] = i;
        }
    }
    std::map<CandKey, std::size_t> best_remote;
    for (std::size_t i = 0; i < remotes.size(); ++i) {
        const auto& c = remotes[i];
        CandKey key{c.component, c.address.family, c.address};
        auto it = best_remote.find(key);
        if (it == best_remote.end() ||
            capped_prio(c.priority) > capped_prio(remotes[it->second].priority)) {
            best_remote[std::move(key)] = i;
        }
    }

    // Step 2: Retain any protected identities (e.g. pre-Start nominations)
    // directly through best_local/best_remote without scanning the product.
    std::vector<CandidatePair> kept;
    kept.reserve(max_pairs);
    std::set<PairKey> taken_keys;
    std::map<std::uint16_t, std::size_t> comp_count;
    if (!protected_keys.empty()) {
        std::vector<CandidatePair> prot;
        std::set<PairKey> seen_prot;
        for (const auto& k : protected_keys) {
            if (!seen_prot.insert(k).second) continue;
            const auto lit = best_local.find(CandKey{k.component, k.remote.family, k.local_base});
            const auto rit = best_remote.find(CandKey{k.component, k.remote.family, k.remote});
            if (lit == best_local.end() || rit == best_remote.end()) continue;
            prot.push_back(make_pair(locals[lit->second], remotes[rit->second]));
        }
        std::stable_sort(
            prot.begin(), prot.end(),
            [](const CandidatePair& a, const CandidatePair& b) { return a.priority > b.priority; });
        if (prot.size() > max_pairs) prot = cap_pairs(std::move(prot), max_pairs);
        for (auto& p : prot) {
            taken_keys.insert(PairKey{p.local.component, p.local.base, p.remote.address});
            ++comp_count[p.local.component];
            kept.push_back(std::move(p));
        }
        if (kept.size() >= max_pairs) return kept;
    }

    // Step 3: Group surviving candidates into priority-sorted (component,
    // family) grids and extract remaining slots evenly across components.
    using BucketKey = std::pair<std::uint16_t, core::Family>;
    std::map<BucketKey, std::vector<std::size_t>> local_buckets;
    std::map<BucketKey, std::vector<std::size_t>> remote_buckets;
    for (const auto& [key, idx] : best_local) {
        local_buckets[{std::get<0>(key), std::get<1>(key)}].push_back(idx);
    }
    for (const auto& [key, idx] : best_remote) {
        remote_buckets[{std::get<0>(key), std::get<1>(key)}].push_back(idx);
    }

    struct FamilyGrid {
        std::vector<std::size_t> ls;
        std::vector<std::size_t> rs;
    };
    struct HeapEntry {
        std::uint64_t priority = 0;
        std::size_t grid_idx = 0;
        std::size_t li = 0;
        std::size_t ri = 0;
        bool operator<(const HeapEntry& o) const noexcept {
            if (priority != o.priority) return priority < o.priority;
            if (grid_idx != o.grid_idx) return grid_idx > o.grid_idx;
            if (li != o.li) return li > o.li;
            return ri > o.ri;
        }
    };
    struct ComponentStream {
        std::vector<FamilyGrid> grids;
        std::priority_queue<HeapEntry> heap;
        std::optional<CandidatePair> peek;
    };

    std::map<std::uint16_t, ComponentStream> streams;
    for (auto& [bkey, l_idxs] : local_buckets) {
        auto rit = remote_buckets.find(bkey);
        if (rit == remote_buckets.end() || l_idxs.empty() || rit->second.empty()) continue;
        auto& r_idxs = rit->second;
        std::stable_sort(l_idxs.begin(), l_idxs.end(), [&](std::size_t a, std::size_t b) {
            return capped_prio(locals[a].priority) > capped_prio(locals[b].priority);
        });
        std::stable_sort(r_idxs.begin(), r_idxs.end(), [&](std::size_t a, std::size_t b) {
            return capped_prio(remotes[a].priority) > capped_prio(remotes[b].priority);
        });
        auto& st = streams[bkey.first];
        const std::size_t gidx = st.grids.size();
        st.grids.push_back(FamilyGrid{std::move(l_idxs), std::move(r_idxs)});
        const auto& g = st.grids.back();
        st.heap.push(HeapEntry{pair_prio(locals[g.ls[0]], remotes[g.rs[0]]), gidx, 0, 0});
    }

    auto advance = [&](ComponentStream& st) -> std::optional<CandidatePair> {
        while (!st.heap.empty()) {
            const HeapEntry top = st.heap.top();
            st.heap.pop();
            const auto& g = st.grids[top.grid_idx];
            if (top.ri + 1 < g.rs.size()) {
                st.heap.push(HeapEntry{
                    pair_prio(locals[g.ls[top.li]], remotes[g.rs[top.ri + 1]]),
                    top.grid_idx,
                    top.li,
                    top.ri + 1,
                });
            }
            if (top.ri == 0 && top.li + 1 < g.ls.size()) {
                st.heap.push(HeapEntry{
                    pair_prio(locals[g.ls[top.li + 1]], remotes[g.rs[0]]),
                    top.grid_idx,
                    top.li + 1,
                    0,
                });
            }
            const Candidate& l = locals[g.ls[top.li]];
            const Candidate& r = remotes[g.rs[top.ri]];
            if (!taken_keys.empty() &&
                taken_keys.count(PairKey{l.component, l.base, r.address}) != 0) {
                continue;
            }
            return make_pair(l, r);
        }
        return std::nullopt;
    };

    for (auto& [comp, st] : streams) st.peek = advance(st);

    while (kept.size() < max_pairs) {
        std::optional<std::uint16_t> best_comp;
        std::size_t best_count = 0;
        std::uint64_t best_prio = 0;
        for (const auto& [comp, st] : streams) {
            if (!st.peek) continue;
            const std::size_t c = comp_count[comp];
            const std::uint64_t p = st.peek->priority;
            if (!best_comp || c < best_count || (c == best_count && p > best_prio)) {
                best_comp = comp;
                best_count = c;
                best_prio = p;
            }
        }
        if (!best_comp) break;
        auto& st = streams[*best_comp];
        kept.push_back(std::move(*st.peek));
        ++comp_count[*best_comp];
        st.peek = advance(st);
    }

    std::stable_sort(kept.begin(), kept.end(), [](const CandidatePair& a, const CandidatePair& b) {
        return a.priority > b.priority;
    });
    return kept;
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
            if (is_above_in_foundation(cand, cur)) it->second = i;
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
    // the component ID that does (is_above_in_foundation()).
    static bool outranks(const CandidatePair& a, const CandidatePair& b) noexcept {
        if (a.priority != b.priority) return a.priority > b.priority;
        return a.local.component < b.local.component;
    }

    std::vector<CandidatePair> pairs_;
    bool failed_ = false;  // §7.2.5.3.4 nomination-failure latch
    std::deque<std::size_t> triggered_;
};

}  // namespace byoio::ice
