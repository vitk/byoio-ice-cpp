// byoio::core — generic Clock concept + FakeClock for tests.
//
// Sans-IO machines never call a real clock; they expose timers via
// poll_timeout()/handle_timeout(now).  The `now` value is supplied by the
// adapter through whatever Clock it chooses (steady_clock, tick counts, ...).
#pragma once

#include <chrono>
#include <concepts>

namespace byoio::core {

template <class C>
concept Clock = requires(C& c) {
    typename C::time_point;
    typename C::duration;
    { c.now() } -> std::same_as<typename C::time_point>;
} && requires(typename C::time_point t, typename C::duration d) {
    { t + d } -> std::same_as<typename C::time_point>;
    { d + d } -> std::same_as<typename C::duration>;
};

// Deterministic, manually-advanced clock for sans-IO unit tests.
class FakeClock {
public:
    using duration = std::chrono::nanoseconds;
    using time_point = std::chrono::time_point<FakeClock, duration>;

    time_point now() const noexcept { return now_; }
    void advance(duration d) noexcept { now_ += d; }
    void reset() noexcept { now_ = time_point{}; }

private:
    time_point now_{};
};

static_assert(Clock<FakeClock>);

}  // namespace byoio::core
