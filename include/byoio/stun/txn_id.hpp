// byoio::stun — random STUN transaction ID generation (RFC 8489 §5).
//
// RFC 8489 §5: "the transaction ID MUST be uniformly and randomly chosen
// from the interval 0 .. 2**96-1 and MUST be cryptographically random."
// (RFC 5389's weaker "SHOULD be cryptographically random" was tightened to
// a MUST in RFC 8489.) A small deterministic counter is NOT an acceptable
// substitute: besides being predictable (letting an off-path attacker guess/collide with a live
// transaction ID), a counter that repeats quickly can also collide with a
// server's own retransmission cache (see StunServerAgent's 40s txn_cache_)
// or another in-flight transaction using the same key space (e.g. TurnClient's
// `std::map<TxnId, Pending>`).
//
// This single generator is shared by StunClientTransaction, TurnClient, and
// CheckClientTransaction so there is exactly one place generating fresh IDs,
// rather than three independent (and previously buggy) copies.
#pragma once

#include <cstddef>
#include <cstdint>
#include <random>

#include "byoio/stun/attr.hpp"

namespace byoio::stun {

// Draw a fresh, uniformly random 96-bit transaction ID. std::random_device
// is typically backed by the OS's CSPRNG (e.g. getrandom(2) on Linux); each
// call here draws enough 32-bit words to fill all 12 bytes. Note this is a
// practical, not a portability, guarantee: the C++ standard itself only
// requires random_device to be a "uniformly-distributed random number
// generator", not a cryptographic one, so an implementation is technically
// free to back it with something weaker. An injectable RNG provider would
// close that gap (and double as a deterministic-testing seam), but is not
// attempted here.
[[nodiscard]] inline TxnId random_txn_id() {
    static thread_local std::random_device rd;
    TxnId t{};
    for (std::size_t i = 0; i < t.size(); i += 4) {
        const std::uint32_t word = rd();
        const std::size_t remaining = t.size() - i;
        const std::size_t n = remaining < 4 ? remaining : 4;
        for (std::size_t j = 0; j < n; ++j) {
            t[i + j] = static_cast<std::byte>(word >> (8 * j));
        }
    }
    return t;
}

}  // namespace byoio::stun
