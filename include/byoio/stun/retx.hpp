// byoio::stun — retransmission policy and state for sans-IO request transactions.
//
// STUN requests sent over UDP are retransmitted with exponential backoff until a
// response is received or the transaction gives up.  RFC 8489 §7.2.1: RTO = 500ms,
// Rm = 16 retransmissions, each interval doubled.  The policy is parameterizable so
// Binding, ICE connectivity checks, TURN Allocate, and other usages can each
// supply their own timing.
//
// RetxState is driven by the caller's clock: arm() at transaction start, on_timeout(now)
// fires a retransmit and advances the next deadline, poll_timeout() yields the
// next deadline so the adapter can schedule a single timer for the whole machine.
//
// Lives in byoio::stun (not byoio::turn) because STUN is the lower layer and TURN
// reuses it — dependency direction core ← crypto ← stun ← turn.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace byoio::stun {

using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;
using Duration = Clock::duration;

// Retransmission policy.  Defaults follow RFC 8489 §7.2.1.
struct RetxPolicy {
    Duration rto{std::chrono::milliseconds(500)};
    std::size_t max_retrans{16};
    double backoff_factor{2.0};
    // Optional wall cap on total elapsed time; if unset, give up after max_retrans
    // retransmissions.  Set this to impose a hard deadline (e.g. ICE Tr).
    std::optional<Duration> max_total_time{};

    [[nodiscard]] constexpr Duration interval(std::size_t retrans_count) const noexcept {
        auto mul = 1.0;
        for (std::size_t i = 0; i < retrans_count; ++i) mul *= backoff_factor;
        const auto ms = std::chrono::duration_cast<Duration>(
            std::chrono::duration<double, std::milli>(rto) * mul);
        return ms;
    }

    [[nodiscard]] constexpr Duration total_until(std::size_t retrans_count) const noexcept {
        Duration sum{};
        for (std::size_t i = 0; i <= retrans_count; ++i) sum += interval(i);
        return sum;
    }
};

inline constexpr RetxPolicy kDefaultRetxPolicy{};

// Tracks one transaction's retransmission schedule.  All time math is done by
// the caller via `now` so the state is fully deterministic under a fake clock.
class RetxState {
public:
    RetxState() = default;
    explicit RetxState(RetxPolicy p) noexcept : policy_(p) {}

    void arm(TimePoint start) noexcept {
        start_ = start;
        next_ = start + policy_.rto;
        count_ = 0;
        given_up_ = false;
    }

    bool on_timeout(TimePoint now) noexcept {
        if (!next_ || given_up_) return false;
        if (now < *next_) return false;
        ++count_;
        if (limit_reached(now)) {
            given_up_ = true;
            next_.reset();
            return false;
        }
        next_ = *next_ + policy_.interval(count_);
        return true;
    }

    [[nodiscard]] std::optional<TimePoint> next_deadline() const noexcept { return next_; }
    [[nodiscard]] bool given_up() const noexcept { return given_up_; }
    [[nodiscard]] bool active() const noexcept { return next_.has_value(); }

    void cancel() noexcept {
        next_.reset();
        given_up_ = false;
    }

private:
    [[nodiscard]] bool limit_reached(TimePoint now) const noexcept {
        if (policy_.max_total_time) {
            return now - start_ >= *policy_.max_total_time;
        }
        return count_ > policy_.max_retrans;
    }

    RetxPolicy policy_;
    TimePoint start_{};
    std::optional<TimePoint> next_;
    std::size_t count_ = 0;
    bool given_up_ = false;
};

}  // namespace byoio::stun
