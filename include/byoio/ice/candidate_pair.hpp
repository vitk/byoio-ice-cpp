// byoio::ice — ICE candidate pairs and pair priority (RFC 8445 §6.1.2).
#pragma once

#include <cstdint>
#include <string>
#include <utility>

#include "byoio/ice/candidate.hpp"

namespace byoio::ice {

// RFC 8445 §6.1.2.6 "Computing Candidate Pair States": a pair's state.
enum class CandidatePairState : std::uint8_t {
    Frozen,      // not yet eligible to be checked (§6.1.4 frozen algorithm)
    Waiting,     // eligible, not yet checked
    InProgress,  // a check has been sent, no response yet
    Succeeded,   // a successful check response was received
    Failed,      // the check failed (error response, timeout, or ICMP)
};

// RFC 8445 §6.1.1: which role this agent holds for the session. Needed by
// the pair-priority formula (§6.1.2.3), which is asymmetric in local vs.
// remote candidate priority.
enum class IceRole : std::uint8_t { Controlling, Controlled };

// RFC 8445 §6.1.2.3 "Computing Pair Priority and Ordering Pairs":
//   pair priority = 2^32*MIN(G,D) + 2*MAX(G,D) + (G>D ? 1 : 0)
// where G is the controlling agent's candidate priority and D is the
// controlled agent's candidate priority for this pair. The 2^32 term is why
// this must be 64-bit: RFC 8445 §5.1.2 keeps each priority at or below
// 2^31 - 1, so 2^32*MIN alone can approach 2^63.
//
// A priority above that is taken as 2^31 - 1. The SDP parser refuses one,
// but a received check's PRIORITY attribute is "a 32-bit unsigned
// integer" on the wire (§16.1), and a peer-reflexive candidate learned
// from that check holds whatever it carried. Left as it is, the sum runs
// past 64 bits: a pair of two 4294967295s came out below a pair of two 1s.
[[nodiscard]] constexpr std::uint64_t compute_pair_priority(
    std::uint32_t controlling_priority, std::uint32_t controlled_priority) noexcept {
    const auto capped = [](std::uint32_t p) {
        return static_cast<std::uint64_t>(p < kMaxCandidatePriority ? p : kMaxCandidatePriority);
    };
    const auto g = capped(controlling_priority);
    const auto d = capped(controlled_priority);
    const std::uint64_t lo = g < d ? g : d;
    const std::uint64_t hi = g < d ? d : g;
    return (lo << 32) + (hi << 1) + (g > d ? 1u : 0u);
}

// RFC 8445 §6.1.2: one candidate pair — a local candidate this agent can
// send from, and a remote candidate (learned from the peer) it targets.
struct CandidatePair {
    Candidate local;
    Candidate remote;
    std::uint64_t priority = 0;
    CandidatePairState state = CandidatePairState::Frozen;
    bool nominated = false;

    // RFC 8445 §6.1.2.6: the pair's foundation is the concatenation of its
    // local and remote candidates' foundations. Pairs sharing a
    // pair-foundation are unfrozen together (§7.2.5.3.3) once one of them
    // first succeeds.
    [[nodiscard]] std::string foundation() const { return local.foundation + remote.foundation; }

    // Recompute `priority` for the given role. Must be (re)called whenever
    // the agent's role changes (role conflict, RFC 8445 §7.3.1.1).
    void update_priority(IceRole role) {
        priority = role == IceRole::Controlling
                       ? compute_pair_priority(local.priority, remote.priority)
                       : compute_pair_priority(remote.priority, local.priority);
    }
};

// RFC 8445 §6.1.2.6 step 4 and RFC 8838 §12 Rule 1 both take a foundation's
// first pair, "ordered by the lowest component ID and then the highest
// priority if component IDs are equal" -- "the topmost pair in the column",
// as RFC 8838 draws it. Is `a` that pair before `b`? Both comparisons are
// strict: of two pairs equal on both, neither is above the other. It says
// nothing about pairs of different foundations.
[[nodiscard]] constexpr bool is_above_in_foundation(const CandidatePair& a,
                                                    const CandidatePair& b) noexcept {
    if (a.local.component != b.local.component) return a.local.component < b.local.component;
    return a.priority > b.priority;
}

}  // namespace byoio::ice
