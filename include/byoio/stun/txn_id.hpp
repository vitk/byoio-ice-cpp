// byoio::stun — random STUN transaction ID generation (RFC 8489 §5).
//
// RFC 8489 §5: "the transaction ID MUST be uniformly and randomly chosen
// from the interval 0 .. 2**96-1 and MUST be cryptographically random."
// (RFC 5389's weaker "SHOULD be cryptographically random" was tightened to
// a MUST in RFC 8489.) Predictable IDs are a real weakness: an off-path
// attacker who can guess a live transaction ID can spoof its response, and
// ids that repeat collide with a server's retransmission cache (see
// StunServerAgent's 40s txn_cache_) or with another in-flight transaction
// in the same key space (e.g. TurnClient's `std::map<TxnId, Pending>`).
//
// The randomness comes from the CryptoProvider's `random_bytes`, so in
// production it is the CSPRNG of the injected backend (RAND_bytes for
// OpenSSLCrypto). There is deliberately NO provider-free overload: the old
// zero-argument generator used std::random_device, which the C++ standard
// only requires to be a "uniformly-distributed random number generator",
// not a cryptographic one, so a conforming implementation may back it with
// something predictable -- and an insecure default sitting next to the
// secure path is exactly what gets called by accident.
//
// This single generator is shared by StunClientTransaction, TurnClient,
// CheckClientTransaction and the nonce generator, so there is exactly one
// place generating fresh IDs.
#pragma once

#include <cstddef>
#include <cstdint>

#include "byoio/crypto/crypto_provider.hpp"
#include "byoio/stun/attr.hpp"

namespace byoio::stun {

// Draw a fresh, uniformly random 96-bit transaction ID from the provider's
// CSPRNG. Throws whatever `crypto.random_bytes` throws if secure randomness
// is unavailable; it never falls back to a predictable source.
template <class CP>
[[nodiscard]] inline TxnId random_txn_id(const CP& crypto) {
    TxnId t{};
    crypto.random_bytes(byoio::core::MutByteSpan{t.data(), t.size()});
    return t;
}

}  // namespace byoio::stun
