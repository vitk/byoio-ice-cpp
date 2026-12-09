// byoio::turn::detail — TurnServerAgent's timers.
//
// Definitions of the private TurnServerAgent members declared in
// byoio/turn/server.hpp that expire the transaction cache and allocations whose
// lifetime ran out. server.hpp includes this header after the class definition;
// include that one, not this one.
#pragma once

#include "byoio/turn/server.hpp"

namespace byoio::turn {

// ---- Timers: transaction cache and allocation expiry ----

template <class CP>
inline void TurnServerAgent<CP>::expire_cache(TimePoint now) {
    for (auto it = txn_cache_.begin(); it != txn_cache_.end();) {
        if (now >= it->second.expiry) {
            it = txn_cache_.erase(it);
        } else {
            ++it;
        }
    }
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::expire_pending_allocates(TimePoint now) {
    for (auto it = pending_allocates_.begin(); it != pending_allocates_.end();) {
        if (now < it->second.created_at + pending_allocate_ttl_) {
            ++it;
            continue;
        }
        const TransportAddress client = it->first;
        PendingAllocate pa = std::move(it->second);
        it = pending_allocates_.erase(it);
        in_flight_.erase({client, pa.txn_id});
        TurnMessage resp;
        resp.method = kMethodAllocate;
        resp.cls = MsgClass::Error;
        resp.txn_id = pa.txn_id;
        resp.attrs.push_back(make_error_code(kErrInsufficientCapacity, "Insufficient Capacity"));
        // Retire every due entry in one drive: returning after the
        // first left the rest due-but-alive for a tick each, with
        // poll_timeout() reporting a past deadline the whole time.
        if (auto r = finish_response(client, pa.txn_id, pa.had_integrity, pa.username, pa.realm,
                                     resp, pa.request_key, pa.had_fingerprint,
                                     byoio::stun::kPwdAlgMd5, pa.response_sha256);
            !r) {
            return r;
        }
    }
    return {};
}

template <class CP>
inline void TurnServerAgent<CP>::expire_allocations(TimePoint now) {
    for (auto it = allocations_.begin(); it != allocations_.end();) {
        auto& alloc = it->second;
        for (auto pit = alloc.permissions.begin(); pit != alloc.permissions.end();) {
            if (now >= pit->second) {
                emit_action(act(ServerAction::Kind::RemovePermission, it->first, alloc.relayed,
                                pit->first));
                pit = alloc.permissions.erase(pit);
            } else {
                ++pit;
            }
        }
        for (auto cit = alloc.channels.begin(); cit != alloc.channels.end();) {
            if (now >= cit->second.expiry) {
                cit = alloc.channels.erase(cit);
            } else {
                ++cit;
            }
        }
        if (now >= alloc.expiry) {
            emit_action(act(ServerAction::Kind::AllocationExpired, it->first, alloc.relayed));
            emit_action(act(ServerAction::Kind::FreeRelaySocket, it->first, alloc.relayed));
            it = allocations_.erase(it);
        } else {
            ++it;
        }
    }
}

}  // namespace byoio::turn
