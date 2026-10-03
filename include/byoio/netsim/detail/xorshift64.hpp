// byoio::netsim::detail — a small deterministic PRNG for the simulator.
//
// Mirrors the style already used for IceAgent's consent-jitter PRNG (see
// byoio/ice/agent.hpp): determinism matters far more than cryptographic
// quality for a test harness, since a fixed seed must reproduce an identical
// run. Shared by SimNetwork (link-impairment loss/duplication/jitter rolls)
// and NatBox (random port assignment).
#pragma once

#include <cstdint>

namespace byoio::netsim::detail {

class Xorshift64 {
public:
    explicit Xorshift64(std::uint64_t seed) noexcept
        : state_(seed != 0 ? seed : 0x9E3779B97F4A7C15ull) {}

    std::uint64_t next() noexcept {
        state_ ^= state_ << 13;
        state_ ^= state_ >> 7;
        state_ ^= state_ << 17;
        return state_;
    }

    // Uniform double in [0, 1).
    double next_unit() noexcept {
        return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0);  // 2^-53
    }

private:
    std::uint64_t state_;
};

}  // namespace byoio::netsim::detail
