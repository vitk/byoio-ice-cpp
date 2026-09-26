// byoio::ice — forming and pruning checklists of candidate pairs
// (RFC 8445 §6.1.2).
#pragma once

#include <cstddef>
#include <map>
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
    std::map<std::pair<TransportAddress, TransportAddress>, std::size_t> best_index;
    for (std::size_t i = 0; i < pairs.size(); ++i) {
        auto key = std::make_pair(pairs[i].local.base, pairs[i].remote.address);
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

}  // namespace byoio::ice
