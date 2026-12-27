// byoio::turn::detail — TurnClient's timers.
//
// Definitions of the private TurnClient members declared in byoio/turn/client.hpp
// that decide when an allocation, a permission or a channel binding is due for
// maintenance, fire the timers, and recover a pending outcome whose request
// was dropped. client.hpp includes this header after the class definition;
// include that one, not this one.
#pragma once

#include "byoio/turn/client.hpp"

namespace byoio::turn {

// ---- Timers: allocation, permission and channel maintenance ----

template <class CP>
inline bool TurnClient<CP>::alloc_maintenance_eligible(const Pending& p) const {
    return p.armed_generation >= delete_generation_ || alloc_resumed_gen_ > p.armed_generation;
}

template <class CP>
inline bool TurnClient<CP>::perm_maintenance_eligible(const Pending& p) const {
    if (p.armed_generation >= delete_generation_) return true;
    auto it = perm_resumed_gen_.find(permission_key(p.peer));
    return it != perm_resumed_gen_.end() && it->second > p.armed_generation;
}

template <class CP>
inline bool TurnClient<CP>::chan_maintenance_eligible(const Pending& p) const {
    if (p.armed_generation >= delete_generation_) return true;
    auto it = chan_resumed_gen_.find(p.channel);
    return it != chan_resumed_gen_.end() && it->second > p.armed_generation;
}

template <class CP>
inline void TurnClient<CP>::arm_allocation_timers() {
    const auto now = TurnClient::now();
    // RFC 8656 §8: "It is suggested that the client refresh the
    // allocation roughly 1 minute before it expires". A
    // fixed -60s goes negative (arming an immediate refresh that
    // re-arms itself every timer tick) when the granted lifetime is
    // 60s or less, so subtract at most half the lifetime instead.
    const auto lifetime = std::chrono::seconds(alloc_.lifetime);
    const auto early = std::min(std::chrono::seconds{60}, lifetime / 2);
    alloc_refresh_at_ = now + (lifetime - early);
    alloc_expiry_at_ = now + lifetime;
}

template <class CP>
inline void TurnClient<CP>::fire_timers(TimePoint now) {
    // Expire first: a late timer drive must not refresh resources already gone.
    // Not an allocation the server said was over while a Delete is in flight
    // (allocation_gone_): the Delete reports the end by its own outcome, and a
    // tick here cancelled it before its reply, which then had no event.
    if (alloc_expiry_at_ && allocation_gone_ == GoneBy::None && now >= *alloc_expiry_at_) {
        state_ = State::Closed;
        cancel_all();
        emit(TurnClientEvent{
            TurnClientEvent::Kind::AllocationClosed, {}, {}, 0, {}, 0, {}, Error{}});
        return;
    }
    prune_expired_bindings(now);
    for (auto it = permissions_.begin(); it != permissions_.end();) {
        if (it->second.expiry_at && now >= *it->second.expiry_at) {
            emit(TurnClientEvent{
                TurnClientEvent::Kind::PermissionExpired, {}, {}, 0, it->first, 0, {}, Error{}});
            it = permissions_.erase(it);
        } else
            ++it;
    }
    for (auto it = channels_.begin(); it != channels_.end();) {
        if (it->second.expiry_at && now >= *it->second.expiry_at) {
            emit(TurnClientEvent{TurnClientEvent::Kind::ChannelExpired,
                                 {},
                                 {},
                                 0,
                                 it->second.peer,
                                 it->first,
                                 {},
                                 Error{}});
            // RFC 8656 §12 rebinding quarantine (see start_channel_bind).
            record_expired_binding(it->first, it->second.peer, now);
            it = channels_.erase(it);
        } else
            ++it;
    }
    // Each start below arms nothing when it fails (see build_request()), so
    // the failure is the request's to report: the timer that fired it has
    // been consumed, and dropping the result left the resource unmaintained
    // with nothing said.
    if (alloc_refresh_at_ && now >= *alloc_refresh_at_ && state_ == State::Allocated) {
        alloc_refresh_at_.reset();
        TurnClientCmd cmd{};
        cmd.kind = TurnClientCmd::Kind::Refresh;
        if (auto r = start_refresh(cmd); !r) {
            maintenance_not_started(std::move(r).error(), kMethodRefresh, {}, 0, now);
        }
    }
    for (auto& [peer, p] : permissions_) {
        if (p.refresh_at && now >= p.refresh_at) {
            p.refresh_at.reset();
            TurnClientCmd cmd{};
            cmd.kind = TurnClientCmd::Kind::CreatePermission;
            cmd.peer = peer;
            if (auto r = start_create_permission(cmd); !r) {
                maintenance_not_started(std::move(r).error(), kMethodCreatePermission, peer, 0,
                                        now);
            }
        }
    }
    for (auto& [ch, c] : channels_) {
        if (c.refresh_at && now >= c.refresh_at) {
            c.refresh_at.reset();
            TurnClientCmd cmd{};
            cmd.kind = TurnClientCmd::Kind::ChannelBind;
            cmd.channel = ch;
            cmd.peer = c.peer;
            if (auto r = start_channel_bind(cmd); !r) {
                maintenance_not_started(std::move(r).error(), kMethodChannelBind, c.peer, ch, now);
            }
        }
    }
}

template <class CP>
inline void TurnClient<CP>::maintenance_not_started(Error error, std::uint16_t method,
                                                    TransportAddress peer, std::uint16_t channel,
                                                    TimePoint now) {
    // Same recovery as for a request that was sent and gave up
    // (drop_given_up()): arm the next attempt inside the resource's
    // remaining lifetime.
    if (method == kMethodRefresh && state_ == State::Allocated && alloc_expiry_at_) {
        alloc_refresh_at_ = maintenance_retry_at(now, *alloc_expiry_at_);
    } else if (method == kMethodCreatePermission) {
        if (auto pit = permissions_.find(permission_key(peer));
            pit != permissions_.end() && pit->second.expiry_at) {
            pit->second.refresh_at = maintenance_retry_at(now, *pit->second.expiry_at);
        }
    } else if (method == kMethodChannelBind) {
        if (auto cit = channels_.find(channel); cit != channels_.end() && cit->second.expiry_at) {
            cit->second.refresh_at = maintenance_retry_at(now, *cit->second.expiry_at);
        }
    }
    emit(TurnClientEvent{method == kMethodCreatePermission ? TurnClientEvent::Kind::PermissionError
                                                           : TurnClientEvent::Kind::Error,
                         {},
                         {},
                         0,
                         peer,
                         channel,
                         {},
                         std::move(error)});
}

template <class CP>
inline bool TurnClient<CP>::terminal_recover(std::uint16_t method,
                                             std::optional<std::uint32_t> lifetime) {
    if (method == kMethodAllocate && state_ == State::Allocating) {
        state_ = State::Idle;
    }
    // Transaction ownership: only the Delete transaction itself
    // (Refresh with lifetime 0) maps a terminal failure back to
    // Allocated -- "the delete failed, the allocation is still live".
    // Recovering Deleting -> Allocated for *any* method (the v0.7.0
    // consolidation) let an unrelated sibling failure undo an
    // in-flight Delete, whose later success then read as an ordinary
    // refresh (allocated=1, no AllocationClosed).
    if (method == kMethodRefresh && lifetime == 0 && state_ == State::Deleting) {
        // Unless the server has said the allocation is over: there is none
        // to return to. The caller reports the Delete's failure, then closes
        // the allocation (close_gone()).
        if (allocation_gone_ != GoneBy::None) return true;
        state_ = State::Allocated;
    }
    return false;
}

// Called once the Delete's own failure is reported, so that its Error is read
// before the end of the allocation is.
template <class CP>
inline void TurnClient<CP>::close_gone() {
    state_ = State::Closed;
    cancel_all();
    emit(TurnClientEvent{
        TurnClientEvent::Kind::AllocationClosed,
        {},
        {},
        0,
        {},
        0,
        {},
        Error{ErrorCategory::Transaction, 0,
              allocation_gone_ == GoneBy::AnotherRequest437 ? kAllocationGoneBy437
                                                            : kAllocationGoneNoLifetime}});
}

template <class CP>
inline Duration TurnClient<CP>::give_up_estimate() const {
    // Mirrors RetxState's schedule exactly: the first retransmission
    // sits one RTO out, each subsequent one back off by the factor
    // (rto, rto*b, ..., rto*b^(R-1): a geometric sum), and the final
    // wait is Rm*RTO. A wall cap, when configured, shortens it.
    auto ms = std::chrono::duration<double, std::milli>(retx_.rto);
    double total_ms = 0;
    for (std::size_t i = 0; i < retx_.max_retrans; ++i) {
        total_ms += ms.count();
        ms *= retx_.backoff_factor;
    }
    total_ms +=
        std::chrono::duration<double, std::milli>(retx_.rto).count() * retx_.final_wait_multiplier;
    Duration natural =
        std::chrono::duration_cast<Duration>(std::chrono::duration<double, std::milli>(total_ms));
    if (retx_.max_total_time) return std::min(natural, *retx_.max_total_time);
    return natural;
}

template <class CP>
inline TimePoint TurnClient<CP>::maintenance_retry_at(TimePoint now, TimePoint expiry) const {
    const auto latest_start = expiry - give_up_estimate() - std::chrono::seconds(1);
    if (latest_start <= now) return now + std::chrono::seconds(1);
    const Duration backoff = std::min<Duration>(kRefreshRetry, latest_start - now);
    return now + std::max<Duration>(backoff, std::chrono::seconds(1));
}

template <class CP>
inline void TurnClient<CP>::drop_given_up() {
    for (auto it = pending_.begin(); it != pending_.end();) {
        if (it->second.retx.given_up()) {
            const auto method = it->second.method;
            const auto lifetime = it->second.lifetime;
            const auto peer = it->second.peer;
            const auto channel = it->second.channel;
            const bool closes = terminal_recover(method, lifetime);
            // The one-shot maintenance timers (alloc_refresh_at_ and the
            // per-resource refresh_at) were consumed when the request
            // started, and only a success re-arms them. Without this, a
            // timed-out Refresh/CreatePermission/ChannelBind silently
            // stopped maintaining that resource until expiry dropped it.
            // The retry deadline is bounded by the resource's remaining
            // lifetime and the retransmission budget (a fixed 30 s delay
            // overran the refresh margin under the default policy); a
            // timed-out Delete arms nothing -- re-arming an allocation
            // refresh for it would silently start extending an
            // allocation the caller asked to close. The application
            // learns of the failed delete from the Error event and may
            // re-issue it.
            const auto now = TurnClient::now();
            const bool is_delete = method == kMethodRefresh && lifetime == 0;
            if (method == kMethodRefresh && !is_delete && state_ == State::Allocated &&
                alloc_expiry_at_ && alloc_maintenance_eligible(it->second)) {
                alloc_refresh_at_ = maintenance_retry_at(now, *alloc_expiry_at_);
            } else if (method == kMethodCreatePermission && perm_maintenance_eligible(it->second)) {
                if (auto pit = permissions_.find(permission_key(peer));
                    pit != permissions_.end() && pit->second.expiry_at) {
                    pit->second.refresh_at = maintenance_retry_at(now, *pit->second.expiry_at);
                }
            } else if (method == kMethodChannelBind && chan_maintenance_eligible(it->second)) {
                if (auto cit = channels_.find(channel);
                    cit != channels_.end() && cit->second.expiry_at) {
                    cit->second.refresh_at = maintenance_retry_at(now, *cit->second.expiry_at);
                }
            }
            // RFC 8489 §9.2.5: a transaction whose every response failed
            // integrity verification reports the violation rather than a
            // plain timeout. A timed-out CreatePermission is a
            // PermissionError, matching the error-response paths.
            emit(TurnClientEvent{method == kMethodCreatePermission
                                     ? TurnClientEvent::Kind::PermissionError
                                     : TurnClientEvent::Kind::Error,
                                 {},
                                 {},
                                 0,
                                 peer,
                                 channel,
                                 {},
                                 it->second.saw_integrity_violation
                                     ? Error{ErrorCategory::Auth, 0, "response integrity violated"}
                                     : Error{ErrorCategory::Transaction, 0, "request timeout"}});
            it = pending_.erase(it);
            // A Delete that gave up after the server said the allocation was
            // over closes it, its Error reported. close_gone() clears the map
            // this loop walks, so there is nothing to go on to.
            if (closes) {
                close_gone();
                return;
            }
        } else {
            ++it;
        }
    }
}

}  // namespace byoio::turn
