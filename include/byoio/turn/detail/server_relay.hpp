// byoio::turn::detail — TurnServerAgent's relay event handlers.
//
// Definitions of the private TurnServerAgent members declared in
// byoio/turn/server.hpp that react to what the adapter's relay socket reports:
// bound or failed, a datagram or an ICMP packet from a peer (RFC 8656 §11.3-§11.6,
// §12.7). server.hpp includes this header after the class definition; include
// that one, not this one.
#pragma once

#include "byoio/turn/server.hpp"

namespace byoio::turn {

// ---- Relay event handlers (RFC 8656 §11.3-§11.6, §12.7) ----

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::handle_relay_bound(TransportAddress client,
                                                                   TransportAddress relayed,
                                                                   std::uint32_t operation) {
    auto it = pending_allocates_.find(client);
    if (it == pending_allocates_.end()) {
        auto active = allocations_.find(client);
        if (active == allocations_.end() || active->second.relayed != relayed)
            emit_action(act(ServerAction::Kind::FreeRelaySocket, client, relayed));
        return {};
    }
    // The operation token is mandatory while a pending request exists:
    // an untokenized callback cannot be correlated to a generation and
    // could complete (or fail) the wrong one -- the exact race the
    // token exists to close. Token 0 is only meaningful when nothing
    // is pending (nothing to correlate against).
    if (operation == 0 || it->second.generation != operation) {
        // Stale or untokenized: release the socket it bound; do not
        // complete (or fail) the current pending request with it.
        emit_action(act(ServerAction::Kind::FreeRelaySocket, client, relayed));
        return {};
    }
    PendingAllocate pa = std::move(it->second);
    pending_allocates_.erase(it);
    in_flight_.erase({client, pa.txn_id});
    // RFC 8656 §7.2: of an EVEN-PORT with R = 0 the server "allocates a
    // relayed transport address with an even port number". A socket on an odd
    // one, from an adapter that did not read the action's even_port, is
    // released and the request refused as one no socket could be bound for.
    if (pa.even_port && relayed.port % 2 != 0) {
        emit_action(act(ServerAction::Kind::FreeRelaySocket, client, relayed));
        return refuse_pending(client, pa);
    }

    Allocation alloc;
    alloc.client = client;
    alloc.username = pa.username;
    alloc.relayed = relayed;
    alloc.lifetime = pa.lifetime;
    alloc.expiry = now() + std::chrono::seconds(pa.lifetime);
    allocations_[client] = alloc;

    TurnMessage resp;
    resp.method = kMethodAllocate;
    resp.cls = MsgClass::Success;
    resp.txn_id = pa.txn_id;
    resp.attrs.push_back({kAttrXorRelayedAddress, TurnAttrValue{XorRelayedAddress{relayed}}});
    resp.attrs.push_back(make_xor_mapped(client));
    resp.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{pa.lifetime}}});
    return finish_response(client, pa.txn_id, pa.had_integrity, pa.username, pa.realm, resp,
                           pa.request_key, pa.had_fingerprint, byoio::stun::kPwdAlgMd5,
                           pa.response_sha256);
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::handle_relay_error(TransportAddress client,
                                                                   std::uint32_t operation) {
    auto it = pending_allocates_.find(client);
    if (it == pending_allocates_.end()) return {};
    if (operation == 0 || it->second.generation != operation) return {};  // stale/untokenized
    PendingAllocate pa = std::move(it->second);
    pending_allocates_.erase(it);
    // 508 Insufficient Capacity: could not bind a relay socket.
    return refuse_pending(client, pa);
}

// The 508 that ends a pending Allocate nothing could be bound for: the adapter
// reported a failure, or an odd port for a request that asked for an even one.
// Signed as the request asked (RFC 8489 §9.2.4), as every deferred response
// is. The pending entry is gone before this; its mark in in_flight_ goes here.
template <class CP>
inline result<void, Error> TurnServerAgent<CP>::refuse_pending(TransportAddress client,
                                                               const PendingAllocate& pa) {
    in_flight_.erase({client, pa.txn_id});
    TurnMessage resp;
    resp.method = kMethodAllocate;
    resp.cls = MsgClass::Error;
    resp.txn_id = pa.txn_id;
    resp.attrs.push_back(make_error_code(kErrInsufficientCapacity, "Insufficient Capacity"));
    return finish_response(client, pa.txn_id, pa.had_integrity, pa.username, pa.realm, resp,
                           pa.request_key, pa.had_fingerprint, byoio::stun::kPwdAlgMd5,
                           pa.response_sha256);
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::handle_peer_datagram(TransportAddress relayed,
                                                                     TransportAddress peer,
                                                                     Bytes data) {
    for (auto it = allocations_.begin(); it != allocations_.end(); ++it) {
        if (it->second.relayed != relayed) continue;
        // Allocation liveness at use time: peer traffic must not be
        // relayed for an allocation that expired between timer sweeps
        // (the client-side paths have gated this since v0.7.0; the
        // peer-originated paths were the missing siblings).
        if (!allocation_live(it->second, now())) {
            retire_allocation(it, /*use_time=*/true);
            return {};
        }
        auto& alloc = it->second;
        const auto& client = it->first;
        {
            // RFC 8656 §11.3: the permission set gates relaying first --
            // a channel only decides the *formatting* (ChannelData vs
            // Data indication). A channel outlives its permission
            // (600s vs 300s), so checking the channel first kept
            // forwarding peer traffic for 300s after authorization
            // expired. (Client-to-peer ChannelData is deliberately
            // unaffected: that direction follows §12's own rules.)
            // The expiry timestamp is compared at use time as well:
            // the map is only swept on timer drives, and an adapter
            // delivering between drives must not be authorized by a
            // permission already past its deadline.
            if (!permission_live(alloc.permissions, permission_key(peer), now())) return {};
            for (auto& [ch, binding] : alloc.channels) {
                if (binding.peer == peer && now() < binding.expiry) {
                    ChannelData cd;
                    cd.channel = ch;
                    cd.data = std::move(data);
                    auto enc = encode_channel_data(cd);
                    if (!enc) return enc.error();
                    outbound_.push_back({client, std::move(enc.value())});
                    return {};
                }
            }
            // No channel for this peer -> forward as a Data indication.
            {
                TurnMessage ind;
                ind.method = kMethodData;
                ind.cls = MsgClass::Indication;
                ind.txn_id = new_txn();
                ind.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
                ind.attrs.push_back({kAttrData, TurnAttrValue{Data{data}}});
                auto enc = byoio::turn::encode(ind);
                if (!enc) return enc.error();
                outbound_.push_back({client, std::move(enc.value())});
            }
            return {};
        }
    }
    return {};
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::handle_peer_icmp(TransportAddress relayed,
                                                                 TransportAddress peer, Icmp icmp) {
    for (auto it = allocations_.begin(); it != allocations_.end(); ++it) {
        if (it->second.relayed != relayed) continue;
        if (!allocation_live(it->second, now())) {
            retire_allocation(it, /*use_time=*/true);
            return {};
        }
        auto& [client, alloc] = *it;
        {
            // RFC 8656 §11.3 applies to ICMP relaying too: the
            // permission set gates it (a channel alone no longer does),
            // with the same use-time expiry comparison.
            if (!permission_live(alloc.permissions, permission_key(peer), now())) {
                return {};
            }
            TurnMessage ind;
            ind.method = kMethodData;
            ind.cls = MsgClass::Indication;
            ind.txn_id = new_txn();
            ind.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
            ind.attrs.push_back({kAttrIcmp, TurnAttrValue{icmp}});
            auto enc = byoio::turn::encode(ind);
            if (!enc) return enc.error();
            outbound_.push_back({client, std::move(enc.value())});
            return {};
        }
    }
    return {};
}

}  // namespace byoio::turn
