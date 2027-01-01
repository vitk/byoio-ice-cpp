// byoio::turn::detail — TurnServerAgent's request dispatch and method handlers.
//
// Definitions of the private TurnServerAgent members declared in byoio/turn/server.hpp
// that classify an inbound datagram (RFC 7983) and handle each TURN method:
// Allocate, Refresh, CreatePermission, ChannelBind, Send indications and ChannelData.
// server.hpp includes this header after the class definition; include that one,
// not this one.
#pragma once

#include "byoio/turn/server.hpp"

namespace byoio::turn {

// ---- Request dispatch (RFC 7983) ----

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::dispatch_request(const TurnMessage& req,
                                                                 TransportAddress src,
                                                                 ByteSpan raw) {
    std::optional<Bytes> authenticated_key;
    // With `authenticated_key`: whether the request named a password
    // algorithm, which decides the attribute its response is signed with.
    bool response_sha256 = false;
    // Long-term authentication for request methods (RFC 8656 §5).
    if (creds_ != nullptr) {
        if (!req_had_integrity(req)) {
            return send_error(req, src, 401, "Unauthenticated");
        }
        auto username = text_attr(req, kAttrUsername);
        auto realm = text_attr(req, kAttrRealm);
        auto nonce = text_attr(req, kAttrNonce);
        if (!username || !realm || !nonce) {
            return send_error(req, src, 400, "Bad Request");
        }
        if (*realm != default_realm_) return send_error(req, src, 401, "Unauthenticated");
        // RFC 8489 §9.2.4 (inherited via RFC 8656 §5) from the third bullet to
        // the last: the password algorithm check, the key, the integrity --
        // MESSAGE-INTEGRITY-SHA256 when present, else MESSAGE-INTEGRITY (this
        // used to check SHA1 alone, so a request with a valid SHA1 MAC but an
        // *invalid* SHA256 one was wrongly accepted) -- and the nonce. Written
        // once for both servers (byoio/stun/auth.hpp).
        const auto auth = byoio::stun::authenticate_long_term_request(
            *creds_, *username, default_realm_, *nonce, req, raw, src, now(), crypto_, nonces_);
        if (auth.error) return send_error(req, src, auth.error, auth.reason);
        authenticated_key = std::move(auth.key);
        response_sha256 = auth.response_sha256;
        // RFC 8656 §5: authentication does not authorize a different user
        // to modify an allocation already owned by this transport tuple.
        auto allocation = allocations_.find(src);
        if (req.method != kMethodAllocate && allocation != allocations_.end() &&
            allocation->second.username != username) {
            return send_error(req, src, kErrWrongCredentials, "Wrong Credentials");
        }
    }
    // RFC 8489 §6.3: "Once the authentication checks are done, the STUN
    // agent checks for unknown attributes" -- the 420 scan runs after
    // authentication (challenges come first; no free 420 oracle for
    // unsigned requests carrying unknown attributes). RFC 8656 §7.2
    // step 4: DONT-FRAGMENT on a non-DF-capable server is treated as an
    // unknown comprehension-required attribute (420) too. send_error()
    // lists in the 420 what this scan rejects (attr_unsupported).
    for (const auto& a : req.attrs) {
        if (attr_unsupported(a.type)) {
            return send_error(req, src, 420, "Unknown Attribute");
        }
    }
    // Use-time liveness for everything except Allocate (which creates
    // or re-437s): Refresh/CreatePermission/ChannelBind on an expired
    // allocation must not resurrect it.
    if (req.method != kMethodAllocate) {
        auto it = allocations_.find(src);
        if (it != allocations_.end() && !allocation_live(it->second, now())) {
            // Expired but not yet swept: retire it now so the request
            // sees "no allocation" (437/441) instead of acting on it.
            retire_allocation(it, /*use_time=*/true);
        }
    }
    switch (req.method) {
        case kMethodAllocate:
            return handle_allocate(req, src, std::move(authenticated_key), response_sha256);
        case kMethodRefresh:
            return handle_refresh(req, src);
        case kMethodCreatePermission:
            return handle_create_permission(req, src);
        case kMethodChannelBind:
            return handle_channel_bind(req, src);
        default:
            return send_error(req, src, 400, "Bad Request");
    }
}

// ---- TURN method handlers (RFC 8656 §7.2, §8.2, §10.2, §11.2, §12.2, §12.6) ----

template <class CP>
inline std::uint32_t TurnServerAgent<CP>::desired_lifetime(const TurnMessage& req,
                                                           bool allow_delete) const {
    for (const auto& a : req.attrs) {
        if (a.type == kAttrLifetime) {
            if (const auto* v = std::get_if<Lifetime>(&a.value)) {
                if (allow_delete && v->seconds == 0) return 0;
                return std::max(default_lifetime_, std::min(v->seconds, maximum_lifetime_));
            }
        }
    }
    return default_lifetime_;
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::handle_allocate(const TurnMessage& req,
                                                                TransportAddress src,
                                                                std::optional<Bytes> request_key,
                                                                bool response_sha256) {
    // 437 Allocation Mismatch: a 5-tuple already has an allocation. An
    // expired-but-unswept one is retired instead -- a fresh Allocate is
    // exactly how the client replaces it, and the 437 was for the live
    // case only.
    if (auto it = allocations_.find(src);
        it != allocations_.end() && !allocation_live(it->second, now())) {
        retire_allocation(it, /*use_time=*/true);
    }
    if (allocations_.count(src) != 0 || pending_allocates_.count(src) != 0) {
        return send_error(req, src, kErrAllocationMismatch, "Allocation Mismatch");
    }
    // 442 Unsupported Transport Protocol: only UDP (17) is supported.
    std::uint8_t proto = kProtoUdp;
    bool got_transport = false;
    for (const auto& a : req.attrs) {
        if (a.type == kAttrRequestedTransport) {
            if (const auto* v = std::get_if<RequestedTransport>(&a.value)) {
                proto = v->protocol;
                got_transport = true;
            }
        }
    }
    if (!got_transport) return send_error(req, src, 400, "Bad Request");
    if (proto != kProtoUdp) {
        return send_error(req, src, kErrUnsupportedTransportProtocol,
                          "Unsupported Transport Protocol");
    }
    const auto has = [&](std::uint16_t type) {
        return std::any_of(req.attrs.begin(), req.attrs.end(),
                           [type](const auto& a) { return a.type == type; });
    };
    const bool token = has(kAttrReservationToken);
    const bool even = has(kAttrEvenPort);
    const bool raf = has(kAttrRequestedAddressFamily);
    const bool aaf = has(kAttrAdditionalAddressFamily);
    bool reserve = false;
    bool additional_ipv4 = false;
    for (const auto& a : req.attrs) {
        if (const auto* v = std::get_if<EvenPort>(&a.value)) reserve = v->reserve;
        if (const auto* v = std::get_if<AdditionalAddressFamily>(&a.value))
            additional_ipv4 = v->family == kFamilyIpv4;
    }
    if ((token && (even || raf || aaf)) || (raf && aaf) || (reserve && aaf) || additional_ipv4)
        return send_error(req, src, 400, "Bad Request");
    // Relay actions carry neither a reservation nor a second family: a token
    // and a dual allocation are refused (RFC 8656 §7.2, steps 5 and 9). An
    // even port alone is the adapter's to bind.
    if (token || aaf) return send_error(req, src, 508, "Insufficient Capacity");
    // 440 Address Family Not Supported.
    std::uint8_t family = kFamilyIpv4;
    for (const auto& a : req.attrs) {
        if (a.type == kAttrRequestedAddressFamily) {
            if (const auto* v = std::get_if<RequestedAddressFamily>(&a.value)) {
                family = v->family;
            }
        }
    }
    if (!supports_family(family)) {
        return send_error(req, src, kErrAddressFamilyNotSupported, "Address Family Not Supported");
    }
    // An EVEN-PORT with the R bit asks for a reserved pair of ports and a
    // token back, which a relay action cannot carry. It is step 8's refusal,
    // after step 7's: a family the server has not is answered 440, whatever
    // the EVEN-PORT says.
    if (even && reserve) return send_error(req, src, 508, "Insufficient Capacity");
    // 486 Allocation Quota Reached. RFC 8656 §7.2 step 10: the server
    // "SHOULD define it based on the username used to authenticate the
    // request and not on the client's transport address" -- one heavy
    // (or hostile) user must not exhaust the quota
    // for everyone else. The username only counts when it was actually
    // authenticated: without a credential policy every allocation shares
    // one anonymous bucket (an unverified USERNAME attribute must not
    // mint quota buckets -- varying it bypassed the limit).
    const auto quota_username =
        creds_ != nullptr ? text_attr(req, kAttrUsername) : std::optional<std::string>{};
    if (username_allocations(quota_username) >= allocation_quota_ ||
        live_allocation_count() + pending_allocates_.size() >= global_allocation_limit_) {
        return send_error(req, src, kErrAllocationQuotaReached, "Allocation Quota Reached");
    }
    // Defer: ask the adapter for a relay socket on the requested family.
    PendingAllocate pa;
    pa.txn_id = req.txn_id;
    pa.had_integrity = req_had_integrity(req);
    pa.username = quota_username;
    pa.realm = text_attr(req, kAttrRealm);
    pa.family = family;
    pa.request_key = std::move(request_key);
    pa.response_sha256 = response_sha256;
    pa.lifetime = desired_lifetime(req, false);
    pa.created_at = now();
    pa.had_fingerprint = req_had_fingerprint(req);
    pa.generation = ++relay_generation_;
    pa.even_port = even;  // here only without the R bit
    pending_allocates_[src] = std::move(pa);
    in_flight_.insert({src, req.txn_id});
    emit_action(act(ServerAction::Kind::AllocateRelaySocket, src, {}, {}, 0, family, {}, 0, false,
                    pending_allocates_[src].generation, even));
    return {};
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::handle_refresh(const TurnMessage& req,
                                                               TransportAddress src) {
    auto it = allocations_.find(src);
    if (it == allocations_.end()) {
        return send_error(req, src, kErrAllocationMismatch, "Allocation Mismatch");
    }
    for (const auto& a : req.attrs) {
        if (a.type == kAttrRequestedAddressFamily) {
            if (const auto* v = std::get_if<RequestedAddressFamily>(&a.value)) {
                const auto family = it->second.relayed.family == byoio::core::Family::IPv4
                                        ? kFamilyIpv4
                                        : kFamilyIpv6;
                if (v->family != family)
                    return send_error(req, src, kErrPeerAddressFamilyMismatch,
                                      "Peer Address Family Mismatch");
            }
        }
    }
    const auto lifetime = desired_lifetime(req, true);
    TurnMessage resp;
    resp.method = kMethodRefresh;
    resp.cls = MsgClass::Success;
    resp.txn_id = req.txn_id;
    resp.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{lifetime}}});
    if (lifetime == 0) {
        // Delete the allocation: free the relay socket.
        emit_action(act(ServerAction::Kind::FreeRelaySocket, src, it->second.relayed));
        allocations_.erase(it);
    } else {
        it->second.lifetime = lifetime;
        it->second.expiry = now() + std::chrono::seconds(lifetime);
        emit_action(act(ServerAction::Kind::RefreshAllocation, src, it->second.relayed, {}, 0, 0,
                        {}, lifetime));
    }
    return send_response(req, src, resp);
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::handle_create_permission(const TurnMessage& req,
                                                                         TransportAddress src) {
    auto it = allocations_.find(src);
    if (it == allocations_.end()) {
        return send_error(req, src, kErrAllocationMismatch, "Allocation Mismatch");
    }
    // RFC 8656 §10.2: the request "MUST contain at least one XOR-PEER-
    // ADDRESS attribute and MAY contain multiple such attributes... the
    // server installs or refreshes a permission for the IP address
    // contained in each XOR-PEER-ADDRESS attribute."
    std::vector<TransportAddress> peers;
    for (const auto& a : req.attrs) {
        if (a.type == kAttrXorPeerAddress) {
            if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) {
                peers.push_back(v->addr);
            }
        }
    }
    if (peers.empty()) {
        return send_error(req, src, 400, "Bad Request");
    }
    // 443 Peer Address Family Mismatch (checked per peer; the RFC rejects
    // the request if an address family differs from the allocation's).
    for (const auto& peer : peers) {
        if (peer_family_mismatch(peer, it->second.relayed)) {
            return send_error(req, src, kErrPeerAddressFamilyMismatch,
                              "Peer Address Family Mismatch");
        }
    }
    for (const auto& peer : peers) {
        it->second.permissions[permission_key(peer)] =
            now() + std::chrono::seconds(permission_lifetime_);
        emit_action(act(ServerAction::Kind::InstallPermission, src, it->second.relayed, peer));
    }
    TurnMessage resp;
    resp.method = kMethodCreatePermission;
    resp.cls = MsgClass::Success;
    resp.txn_id = req.txn_id;
    return send_response(req, src, resp);
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::handle_channel_bind(const TurnMessage& req,
                                                                    TransportAddress src) {
    auto it = allocations_.find(src);
    if (it == allocations_.end()) {
        return send_error(req, src, kErrAllocationMismatch, "Allocation Mismatch");
    }
    std::uint16_t channel = 0;
    TransportAddress peer;
    bool got_ch = false;
    bool got_peer = false;
    for (const auto& a : req.attrs) {
        if (a.type == kAttrChannelNumber) {
            if (const auto* v = std::get_if<ChannelNumber>(&a.value)) {
                channel = v->channel;
                got_ch = true;
            }
        } else if (a.type == kAttrXorPeerAddress) {
            if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) {
                peer = v->addr;
                got_peer = true;
            }
        }
    }
    if (!got_ch || !got_peer || !is_channel_number(channel)) {
        return send_error(req, src, 400, "Bad Request");
    }
    if (peer_family_mismatch(peer, it->second.relayed)) {
        return send_error(req, src, kErrPeerAddressFamilyMismatch, "Peer Address Family Mismatch");
    }
    const TimePoint now_v = now();
    std::erase_if(it->second.channels,
                  [&now_v](const auto& entry) { return entry.second.expiry <= now_v; });
    for (const auto& [number, binding] : it->second.channels) {
        if ((number == channel && binding.peer != peer) ||
            (number != channel && binding.peer == peer))
            return send_error(req, src, 400, "Bad Request");
    }
    it->second.channels[channel] = {peer, now() + std::chrono::seconds(channel_lifetime_)};
    // ChannelBind also installs/refreshes a permission for the peer (RFC 8656 §12.2).
    it->second.permissions[permission_key(peer)] =
        now() + std::chrono::seconds(permission_lifetime_);
    emit_action(act(ServerAction::Kind::BindChannel, src, it->second.relayed, peer, channel));
    TurnMessage resp;
    resp.method = kMethodChannelBind;
    resp.cls = MsgClass::Success;
    resp.txn_id = req.txn_id;
    return send_response(req, src, resp);
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::handle_indication(const TurnMessage& ind,
                                                                  ByteSpan raw,
                                                                  TransportAddress src) {
    // RFC 8489 §6.3.2: "If the indication contains unknown comprehension-required
    // attributes, the indication is discarded and processing ceases." Asked of
    // every indication, before its method is: nothing is done with such a one.
    // Read off the datagram as the decoders read it, so an attribute after
    // MESSAGE-INTEGRITY is ignored here too (§9). Until here a Send indication
    // carrying one was relayed.
    if (!byoio::stun::unknown_comprehension_required(raw).empty()) return {};
    if (ind.method != kMethodSend) return {};  // unknown indication -> discard
    auto it = allocations_.find(src);
    if (it == allocations_.end()) return {};             // no allocation -> discard
    if (!allocation_live(it->second, now())) return {};  // expired -> discard
    TransportAddress peer;
    Bytes data;
    bool got_peer = false;
    bool got_data = false;
    bool df = false;
    for (const auto& a : ind.attrs) {
        if (a.type == kAttrXorPeerAddress) {
            if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) {
                peer = v->addr;
                got_peer = true;
            }
        } else if (a.type == kAttrData) {
            if (const auto* v = std::get_if<Data>(&a.value)) {
                data = v->data;
                got_data = true;
            }
        } else if (a.type == kAttrDontFragment) {
            df = true;
        }
    }
    if (!got_peer || !got_data) return {};
    // RFC 8656 §11.2: the server checks that a permission is installed for
    // the peer's IP address and discards the indication if there is none; a
    // Send indication never refreshes the permission.  As on the other
    // client->peer paths, the check compares the expiry at use time.
    if (!permission_live(it->second.permissions, permission_key(peer), now())) return {};
    // RFC 8656 §11.2: a Send indication carrying DONT-FRAGMENT is
    // silently discarded when the server cannot honor DF.
    if (df && !df_supported_) return {};
    emit_action(act(ServerAction::Kind::SendToPeer, src, it->second.relayed, peer, 0, 0,
                    std::move(data), 0, df));
    return {};
}

template <class CP>
inline result<void, Error> TurnServerAgent<CP>::handle_channel_data(TransportAddress src,
                                                                    ByteSpan sp) {
    auto it = allocations_.find(src);
    if (it == allocations_.end()) return {};
    if (!allocation_live(it->second, now())) return {};  // expired -> discard
    auto r = decode_channel_data(sp);
    if (!r) return {};
    const auto& cd = r.value();
    auto cit = it->second.channels.find(cd.channel);
    if (cit == it->second.channels.end()) return {};  // unbound channel -> discard
    if (now() >= cit->second.expiry) return {};       // expired binding -> discard
    emit_action(act(ServerAction::Kind::SendToPeer, src, it->second.relayed, cit->second.peer, 0, 0,
                    cd.data));
    return {};
}

}  // namespace byoio::turn
