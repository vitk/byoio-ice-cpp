// byoio::netsim — shared virtual-clock type aliases.
//
// Factored out of network.hpp so nat.hpp can use the same clock types
// without including all of network.hpp (which itself needs to include
// nat.hpp for NatBox -- a one-directional dependency: network.hpp -> nat.hpp
// -> {this header, detail/xorshift64.hpp}, no cycle).
//
// Deliberately the exact same underlying type as byoio::stun::{Clock,
// TimePoint,Duration} (both are plain aliases for
// std::chrono::steady_clock::time_point/duration) so a test can freely pass
// a SimNetwork's now() to any sans-IO Protocol's handle_timeout() without a
// link dependency on byoio::stun from this library -- see network.hpp's file
// comment for the full rationale.
#pragma once

#include <chrono>

namespace byoio::netsim {

using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;
using Duration = Clock::duration;

}  // namespace byoio::netsim
