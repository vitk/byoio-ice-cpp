// byoio::turn::detail — TurnClient's request builders.
//
// Definitions of the private TurnClient members declared in byoio/turn/client.hpp
// that build and arm the client's own requests: Allocate (RFC 8656 §7.1),
// Refresh and Delete (§8.1), CreatePermission (§10.1), ChannelBind (§12.1), and
// Send indications and ChannelData (§11.1, §12.5). client.hpp includes this header
// after the class definition; include that one, not this one.
#pragma once

#include "byoio/turn/client.hpp"

namespace byoio::turn {

// ---- Request builders (RFC 8656 §7.1, §8.1, §10.1, §11.1, §12.1, §12.5) ----

template <class CP>
inline result<void, Error> TurnClient<CP>::start_allocate(const TurnClientCmd& cmd) {
    if (state_ != State::Idle) {
        return Error{ErrorCategory::Invalid, 0, "Allocate while not idle"};
    }
    // RFC 8656 §7.1: "If the RESERVATION-TOKEN attribute is included, then the
    // client MUST omit the EVEN-PORT attribute", and "Clients MUST NOT include
    // a REQUESTED-ADDRESS-FAMILY attribute in an Allocate request that
    // contains a RESERVATION-TOKEN attribute": the port is the one the token
    // reserved, so neither may choose another. A reserve_pair without even_port
    // would put an R bit nowhere. Each is refused here, before anything is
    // built or armed, so that none is sent for the server to answer 400.
    if (cmd.reservation_token && (cmd.even_port || cmd.requested_family)) {
        return Error{ErrorCategory::Invalid, 0,
                     "an Allocate with a reservation token carries neither EVEN-PORT nor a "
                     "requested address family (RFC 8656 §7.1)"};
    }
    if (cmd.reserve_pair && !cmd.even_port) {
        return Error{ErrorCategory::Invalid, 0,
                     "reserve_pair is the R bit of EVEN-PORT: set even_port"};
    }
    TurnMessage m;
    m.method = kMethodAllocate;
    m.txn_id = byoio::stun::random_txn_id(crypto_provider_);
    m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
    if (cmd.requested_family) {
        m.attrs.push_back({kAttrRequestedAddressFamily,
                           TurnAttrValue{RequestedAddressFamily{*cmd.requested_family}}});
    }
    if (cmd.lifetime) {
        m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{*cmd.lifetime}}});
    }
    // RFC 8656 §7.1: "If the client requires the port number of the relayed
    // transport address to be even, the client includes the EVEN-PORT
    // attribute", its R bit the reserve_pair (§18.7).
    if (cmd.even_port) {
        m.attrs.push_back({kAttrEvenPort, TurnAttrValue{EvenPort{cmd.reserve_pair}}});
    }
    if (cmd.reservation_token) {
        m.attrs.push_back(
            {kAttrReservationToken, TurnAttrValue{ReservationToken{*cmd.reservation_token}}});
    }
    // Built before anything is armed: a request that cannot be encoded or
    // signed leaves the client idle, with no transaction to answer.
    auto built = build_request(m, creds_);
    if (!built) return built.error();
    // A new attempt leaves an earlier 300 behind: the server it named was
    // the one to try instead of the request it answered.
    alternate_server_.reset();
    auto& p = arm_pending(m.txn_id, kMethodAllocate, {}, 0, cmd);
    state_ = State::Allocating;
    send_request(p, std::move(built).value());
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::start_refresh(const TurnClientCmd& cmd) {
    if (state_ != State::Allocated) {
        return Error{ErrorCategory::Invalid, 0, "Refresh while not allocated"};
    }
    TurnMessage m;
    m.method = kMethodRefresh;
    m.txn_id = byoio::stun::random_txn_id(crypto_provider_);
    if (cmd.lifetime) {
        m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{*cmd.lifetime}}});
    }
    auto built = build_request(m, creds_);
    if (!built) return built.error();
    auto& p = arm_pending(m.txn_id, kMethodRefresh, {}, 0, cmd);
    send_request(p, std::move(built).value());
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::start_delete() {
    if (state_ != State::Allocated) {
        return Error{ErrorCategory::Invalid, 0, "Delete while not allocated"};
    }
    // Build a Refresh with LIFETIME=0 directly; start_refresh() rejects
    // because state_ is already Allocated and we're about to Delete.
    TurnMessage m;
    m.method = kMethodRefresh;
    m.txn_id = byoio::stun::random_txn_id(crypto_provider_);
    m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{0}}});
    TurnClientCmd cmd{};  // for arm_pending bookkeeping
    cmd.kind = TurnClientCmd::Kind::Refresh;
    cmd.lifetime = 0;
    // Built first: nothing below is done for a Delete that cannot be sent.
    auto built = build_request(m, creds_);
    if (!built) return built.error();
    auto& p = arm_pending(m.txn_id, kMethodRefresh, {}, 0, cmd);
    state_ = State::Deleting;
    // Deletion intent latches maintenance suspension (see the member
    // comment): existing timers are cleared AND every later re-arm is
    // refused, so sibling successes/timeouts straddling the Delete
    // cannot restart automatic maintenance. The latch survives a
    // failed delete -- the Error event tells the application, which
    // may re-issue Delete or explicitly resume maintenance; expiry
    // timers stay armed so the resource's state stays truthful.
    // Each Delete revokes every earlier resume authorization: a
    // request resumed after a PREVIOUS Delete, still pending when this
    // one begins, must not re-enable maintenance after this Delete
    // fails without a fresh application resume (the v0.12.0 finding).
    ++delete_generation_;
    alloc_resumed_gen_ = 0;
    perm_resumed_gen_.clear();
    chan_resumed_gen_.clear();
    alloc_refresh_at_.reset();
    for (auto& [peer, perm] : permissions_) perm.refresh_at.reset();
    for (auto& [ch, c] : channels_) c.refresh_at.reset();
    send_request(p, std::move(built).value());
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::start_create_permission(const TurnClientCmd& cmd) {
    if (state_ != State::Allocated) {
        return Error{ErrorCategory::Invalid, 0, "CreatePermission while not allocated"};
    }
    TurnMessage m;
    m.method = kMethodCreatePermission;
    m.txn_id = byoio::stun::random_txn_id(crypto_provider_);
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{cmd.peer}}});
    auto built = build_request(m, creds_);
    if (!built) return built.error();
    auto& p = arm_pending(m.txn_id, kMethodCreatePermission, cmd.peer, 0, cmd);
    send_request(p, std::move(built).value());
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::start_channel_bind(const TurnClientCmd& cmd) {
    if (state_ != State::Allocated) {
        return Error{ErrorCategory::Invalid, 0, "ChannelBind while not allocated"};
    }
    // RFC 8656 §12: channel numbers are 0x4000-0x4FFF. Validate locally
    // instead of burning a round-trip on a guaranteed 400 from the server
    // (the server side already checks).
    if (!byoio::turn::is_channel_number(cmd.channel)) {
        return Error{ErrorCategory::Invalid, 0, "channel number outside 0x4000-0x4FFF"};
    }
    // RFC 8656 §12: "To prevent race conditions, the client MUST wait 5
    // minutes after the channel binding expires before attempting to
    // bind the channel number to a different transport address or the
    // transport address to a different channel number." Re-binding the
    // same (number, peer) pair is a plain refresh and stays allowed.
    if (auto clash = rebinding_quarantine(cmd.channel, cmd.peer); clash) {
        return Error{ErrorCategory::Invalid, 0,
                     "channel binding expired <5 minutes ago; RFC 8656 §12 forbids "
                     "rebinding the number to a different peer (or vice versa) yet"};
    }
    TurnMessage m;
    m.method = kMethodChannelBind;
    m.txn_id = byoio::stun::random_txn_id(crypto_provider_);
    m.attrs.push_back({kAttrChannelNumber, TurnAttrValue{ChannelNumber{cmd.channel}}});
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{cmd.peer}}});
    auto built = build_request(m, creds_);
    if (!built) return built.error();
    auto& p = arm_pending(m.txn_id, kMethodChannelBind, cmd.peer, cmd.channel, cmd);
    send_request(p, std::move(built).value());
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::start_send(const TurnClientCmd& cmd) {
    if (state_ != State::Allocated) {
        return Error{ErrorCategory::Invalid, 0, "Send while not allocated"};
    }
    TurnMessage m;
    m.method = kMethodSend;
    m.cls = MsgClass::Indication;
    m.txn_id = byoio::stun::random_txn_id(crypto_provider_);
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{cmd.peer}}});
    m.attrs.push_back({kAttrData, TurnAttrValue{Data{cmd.data}}});
    auto encoded_r = byoio::turn::encode(m);
    if (!encoded_r) return encoded_r.error();
    Bytes encoded = std::move(encoded_r.value());
    // RFC 8656 §11.1: Send indications carry no integrity attributes.
    enqueue_outbound(encoded);
    return {};
}

template <class CP>
inline result<void, Error> TurnClient<CP>::start_channel_data(const TurnClientCmd& cmd) {
    if (state_ != State::Allocated) {
        return Error{ErrorCategory::Invalid, 0, "ChannelData while not allocated"};
    }
    const auto channel = channels_.find(cmd.channel);
    if (channel == channels_.end() || !channel->second.expiry_at ||
        now() >= *channel->second.expiry_at)
        return Error{ErrorCategory::Invalid, 0, "ChannelData requires a live bound channel"};
    ChannelData cd;
    cd.channel = cmd.channel;
    cd.data = cmd.data;
    auto encoded_r = byoio::turn::encode_channel_data(cd);
    if (!encoded_r) return encoded_r.error();
    Bytes encoded = std::move(encoded_r.value());
    enqueue_outbound(encoded);
    return {};
}

}  // namespace byoio::turn
