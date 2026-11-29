// byoio::turn — TURN client sans-IO state machine (RFC 8656).
//
// TurnClient is a sans-IO Protocol implementation of the TURN client role: it
// owns one allocation's state (relayed/srflx transport addresses, lifetime, permissions,
// channels, pending requests, long-term credentials) and the retransmission timers,
// but no sockets.  The adapter reads datagrams and calls handle_read(), pushes app
// commands via handle_write()/handle_event(), and drives time via handle_timeout();
// it drains poll_write() for bytes to send, poll_read() for allocation/permission/
// channel results, and poll_event() for TurnClientEvent (Allocated, DataFromPeer, ...).
//
// See README.md (this directory) for the full Allocate/Refresh/CreatePermission/
// ChannelBind/Send-Data lifecycle as a sequence diagram.
#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/concepts.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/crypto_provider.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/stun/txn_id.hpp"
#include "byoio/stun/validate.hpp"
#include "byoio/turn/attr.hpp"
#include "byoio/turn/codec.hpp"

namespace byoio::turn {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::result;
using byoio::core::to_span;
using byoio::core::TransportAddress;
using byoio::stun::add_message_integrity;
using byoio::stun::AttrValue;
using byoio::stun::kAttrAlternateServer;
using byoio::stun::kAttrErrorCode;
using byoio::stun::kAttrUsername;
using byoio::stun::kAttrXorMappedAddress;
using byoio::stun::MappedAddr;
using byoio::stun::TextAttr;
using byoio::stun::XorMappedAddr;
// Retransmission primitives (relocated to byoio::stun so both layers share them).
using byoio::stun::Clock;
using byoio::stun::Duration;
using byoio::stun::kAttrMessageIntegrity;
using byoio::stun::kAttrMessageIntegritySha256;
using byoio::stun::kAttrNonce;
using byoio::stun::kAttrRealm;
using byoio::stun::kAttrUsername;
using byoio::stun::kAttrXorMappedAddress;
using byoio::stun::kDefaultRetxPolicy;
using byoio::stun::kMethodAllocate;
using byoio::stun::kMethodBinding;
using byoio::stun::kMethodChannelBind;
using byoio::stun::kMethodCreatePermission;
using byoio::stun::kMethodData;
using byoio::stun::kMethodRefresh;
using byoio::stun::kMethodSend;
using byoio::stun::MsgClass;
using byoio::stun::RetxPolicy;
using byoio::stun::RetxState;
using byoio::stun::TextAttr;
using byoio::stun::TimePoint;
using byoio::stun::TxnId;
using byoio::stun::verify_message_integrity;
using byoio::stun::verify_message_integrity_sha256;

// ---- Types pushed in by the adapter / application ----

// A datagram received from the wire (from the TURN server or a peer).
struct RawDatagram {
    TransportAddress from;
    Bytes data;
};

// Application command to the TURN client.
struct TurnClientCmd {
    enum class Kind {
        Allocate,
        Refresh,
        CreatePermission,
        ChannelBind,
        SendTo,           // Send indication
        SendDataChannel,  // ChannelData message
        Delete,           // Refresh with LIFETIME=0
    } kind;
    TransportAddress peer;                  // CreatePermission/ChannelBind/SendTo/SendDataChannel
    std::uint16_t channel = 0;              // ChannelBind/SendDataChannel
    Bytes data;                             // SendTo/SendDataChannel
    std::optional<std::uint32_t> lifetime;  // Allocate/Refresh requested lifetime
    std::optional<std::uint8_t> requested_family;    // Allocate
    std::optional<std::uint64_t> reservation_token;  // Allocate
};

// Lifecycle signal from the application.
struct TurnClientSignal {
    enum class Kind { Start, Cancel, ConnectionFailed } kind;
};

struct ReliableTransport {
    Duration timeout{std::chrono::milliseconds(39500)};
};

// ---- Types pulled out by the adapter ----

// Result delivered via poll_read() for a finished request/indication.
struct TurnClientEvent {
    enum class Kind {
        Allocated,
        AllocationRefreshed,
        PermissionOk,
        PermissionError,
        ChannelBound,
        DataFromPeer,
        AllocationClosed,
        Error,
        PermissionExpired,
        ChannelExpired,
    } kind;
    TransportAddress relayed;    // Allocated/AllocationRefreshed
    TransportAddress srflx;      // Allocated (server-reflexive)
    std::uint32_t lifetime = 0;  // Allocated/AllocationRefreshed (granted seconds)
    TransportAddress
        peer;  // Permission*/ChannelBound/DataFromPeer; PermissionExpired is IP-wide (port 0)
    std::uint16_t channel = 0;  // ChannelBound/DataFromPeer
    Bytes data;                 // DataFromPeer
    Error error;                // Error/PermissionError
};

// Outbound bytes to send to the TURN server.
struct Outbound {
    Bytes bytes;
};

// ---- The sans-IO state machine ----
//
// Protocol<Rin=RawDatagram, Win=TurnClientCmd, Ein=TurnClientSignal>,
//   Rout=TurnClientEvent, Wout=Outbound, Eout=TurnClientEvent, Error=Error,
//   Time=TimePoint.
//
// Templated on the CryptoProvider so tests can inject a stub backend and
// production can use OpenSSLCrypto; the core stays crypto-agnostic.
template <class CP = byoio::crypto::OpenSSLCrypto>
class TurnClient {
public:
    using rin_type = RawDatagram;
    using win_type = TurnClientCmd;
    using ein_type = TurnClientSignal;
    using rout_type = TurnClientEvent;
    using wout_type = Outbound;
    using eout_type = TurnClientEvent;
    using error_type = Error;
    using time_type = TimePoint;

    // Long-term credentials (RFC 8489 §9.2).  The username/realm are learned from the
    // 401 challenge; the password is supplied by the application.
    struct Credentials {
        std::string username;
        std::string realm;
        std::string password;
        std::string nonce;  // current nonce from the server
    };

    TurnClient(TransportAddress server, Credentials creds,
               byoio::stun::RetxPolicy retx = byoio::stun::kDefaultRetxPolicy)
        : server_(server), creds_(std::move(creds)), retx_(retx) {}
    TurnClient(TransportAddress server, Credentials creds, byoio::stun::RetxPolicy retx,
               TimePoint now)
        : server_(server), creds_(std::move(creds)), retx_(retx) {
        now_ = now;
    }
    TurnClient(TransportAddress server, Credentials creds, ReliableTransport transport)
        : TurnClient(server, std::move(creds),
                     byoio::stun::RetxPolicy{transport.timeout, 0, 1.0, {}, 1.0}) {
        if (transport.timeout <= Duration::zero())
            throw std::invalid_argument("invalid reliable timeout");
        reliable_ = true;
    }
    result<void, Error> handle_read(RawDatagram dg) {
        if (dg.from == server_) return handle_server_datagram(std::move(dg));
        // A datagram from anyone else is relayed peer data (the server forwards peer
        // UDP to the client's host transport address directly only for TCP relays;
        // for UDP relays peer data arrives as Data indications / ChannelData on the
        // 5-tuple).  For the UDP-relay case we simply ignore direct peer datagrams.
        return {};
    }

    result<void, Error> handle_write(TurnClientCmd cmd) {
        switch (cmd.kind) {
            case TurnClientCmd::Kind::Allocate:
            case TurnClientCmd::Kind::Refresh:
            case TurnClientCmd::Kind::CreatePermission:
            case TurnClientCmd::Kind::ChannelBind: {
                // Resume maintenance only when the command is ACCEPTED: a
                // rejected one (wrong state, invalid arguments) must not
                // change maintenance policy without a request ever being
                // sent. start_* validates state before arming anything, so
                // the latch is cleared only on their success.
                switch (cmd.kind) {
                    case TurnClientCmd::Kind::Allocate: {
                        auto r = start_allocate(cmd);
                        if (r && delete_generation_ > 0)
                            alloc_resumed_gen_ = delete_generation_ + 1;
                        return r;
                    }
                    case TurnClientCmd::Kind::Refresh: {
                        auto r = start_refresh(cmd);
                        if (r && delete_generation_ > 0)
                            alloc_resumed_gen_ = delete_generation_ + 1;
                        return r;
                    }
                    case TurnClientCmd::Kind::CreatePermission: {
                        auto r = start_create_permission(cmd);
                        if (r && delete_generation_ > 0)
                            perm_resumed_gen_[permission_key(cmd.peer)] = delete_generation_ + 1;
                        return r;
                    }
                    case TurnClientCmd::Kind::ChannelBind: {
                        auto r = start_channel_bind(cmd);
                        if (r && delete_generation_ > 0) {
                            chan_resumed_gen_[cmd.channel] = delete_generation_ + 1;
                            // The bind also installs the peer's permission
                            // (§12.2): the explicit action covers it too.
                            perm_resumed_gen_[permission_key(cmd.peer)] = delete_generation_ + 1;
                        }
                        return r;
                    }
                    default:
                        break;
                }
                return {};
            }
            case TurnClientCmd::Kind::Delete:
                return start_delete();
            case TurnClientCmd::Kind::SendTo:
                return start_send(cmd);
            case TurnClientCmd::Kind::SendDataChannel:
                return start_channel_data(cmd);
        }
        return {};
    }

    result<void, Error> handle_event(TurnClientSignal sig) {
        if (sig.kind == TurnClientSignal::Kind::ConnectionFailed) {
            if (pending_.empty()) {
                TurnClientEvent ev{};
                ev.kind = TurnClientEvent::Kind::Error;
                ev.error = Error{ErrorCategory::Transaction, 0, "connection failed"};
                emit(std::move(ev));
            }
            for (const auto& [id, p] : pending_) {
                (void)id;
                TurnClientEvent ev{};
                ev.kind = TurnClientEvent::Kind::Error;
                ev.peer = p.peer;
                ev.channel = p.channel;
                ev.error = Error{ErrorCategory::Transaction, 0, "connection failed"};
                emit(std::move(ev));
            }
            cancel_all();
            state_ = State::Closed;
        }
        if (sig.kind == TurnClientSignal::Kind::Cancel) {
            cancel_all();
            state_ = State::Closed;
        }
        return {};
    }

    result<void, Error> handle_timeout(TimePoint now) {
        now_ = now;
        // Fire retransmissions.
        for (auto& [id, pen] : pending_) {
            if (pen.retx.on_timeout(now)) enqueue_outbound(pen.encoded);
        }
        // Fire permission/channel refresh timers and allocation refresh/expiry.
        fire_timers(now);
        // Drop any pending that have given up.
        drop_given_up();
        return {};
    }

    std::optional<TurnClientEvent> poll_read() {
        if (!results_.empty()) {
            auto e = std::move(results_.front());
            results_.pop_front();
            return e;
        }
        return std::nullopt;
    }

    std::optional<Outbound> poll_write() {
        if (!outbound_.empty()) {
            auto o = std::move(outbound_.front());
            outbound_.pop_front();
            return o;
        }
        return std::nullopt;
    }

    std::optional<TurnClientEvent> poll_event() { return poll_read(); }

    std::optional<TimePoint> poll_timeout() {
        std::optional<TimePoint> best;
        auto consider = [&](std::optional<TimePoint> t) {
            if (t && (!best || *t < *best)) best = t;
        };
        for (auto& [id, pen] : pending_) consider(pen.retx.next_deadline());
        consider(alloc_refresh_at_);
        consider(alloc_expiry_at_);
        for (const auto& [peer, p] : permissions_) {
            consider(p.refresh_at);
            consider(p.expiry_at);
        }
        for (const auto& [ch, c] : channels_) {
            consider(c.refresh_at);
            consider(c.expiry_at);
        }
        return best;
    }

    result<void, Error> close() {
        cancel_all();
        state_ = State::Closed;
        return {};
    }

    // ---- introspection (for tests) ----
    [[nodiscard]] bool allocated() const noexcept { return state_ == State::Allocated; }
    [[nodiscard]] bool closed() const noexcept { return state_ == State::Closed; }
    [[nodiscard]] std::optional<TransportAddress> relayed_address() const noexcept {
        if (state_ == State::Allocated) return alloc_.relayed;
        return std::nullopt;
    }

    // Clock model (v0.6): each instance owns its time *by value*. The
    // constructor seeds it from Clock::now() (no frozen epoch); every
    // handle_timeout(t) advances it; set_now() is the explicit hook for
    // tests and adapters that deliver inputs without a timeout drive.
    // There are no pointers to owner members (moving the owner is safe)
    // and no reads of process-wide state after construction.
    static TimePoint seed_now() { return Clock::now(); }
    void set_now(TimePoint t) noexcept { now_ = t; }
    [[nodiscard]] TimePoint now() const noexcept { return now_; }

private:
    // ---- state ----
    enum class State {
        Idle,
        Allocating,
        AllocatingReauth,
        AllocatingRedirect,
        Allocated,
        Deleting,
        Closed
    } state_{State::Idle};

    // Deletion intent latches maintenance suspension: every re-arm site
    // (refresh/permission/channel successes, give-up retries) honors it, so
    // a sibling request landing during -- or straddling -- a Delete cannot
    // restart automatic maintenance for an allocation the application
    // asked to close (the one-time timer clear in start_delete alone
    // missed these; the v0.9.0 review reproduced all variants). Resource
    // expiry timestamps stay truthful throughout. Resumed only by an
    // ACCEPTED application-issued Allocate/Refresh/CreatePermission/
    // ChannelBind (a rejected command changes nothing) -- never by
    // automatic machinery. Resume is RESOURCE-LOCAL and OUTCOME-CORRELATED:
    // each accepted resume stamps its resource's generation marker, and a
    // re-arm (success or give-up retry) is scheduled only for requests
    // armed under a generation that resource has explicitly resumed. An
    // old pending outcome crossing ANOTHER resource's resume therefore
    // cannot re-enable this one (the v0.11.0 finding), while a request
    // issued before the Delete stays ineligible until its own resource is
    // explicitly resumed.
    std::uint64_t delete_generation_ = 0;  // bumped by each Delete
    std::uint64_t alloc_resumed_gen_ = 0;  // 0 = never suspended
    // Resume authorization is per ENTRY, not per kind: permission A's
    // explicit resume must not re-enable permission B's old pending work
    // (the v0.12.0 finding). ChannelBind stamps both its channel entry and
    // its peer's permission -- an explicit application action that
    // legitimately touches both resources (RFC 8656 §12.2 installs the
    // permission as part of the bind).
    std::map<TransportAddress, std::uint64_t> perm_resumed_gen_;
    std::map<std::uint16_t, std::uint64_t> chan_resumed_gen_;

    struct Allocation {
        TransportAddress relayed;
        TransportAddress srflx;
        std::uint32_t lifetime = 0;
    } alloc_;

    struct Permission {
        std::optional<TimePoint> refresh_at;
        std::optional<TimePoint> expiry_at;
    };
    struct Channel {
        TransportAddress peer;
        std::optional<TimePoint> refresh_at;
        std::optional<TimePoint> expiry_at;
    };

    struct Pending {
        std::uint16_t method;
        TxnId txn_id;
        Bytes encoded;  // original request bytes (for retransmission)
        RetxState retx;
        // Whether `encoded` carries MESSAGE-INTEGRITY (i.e. creds_.nonce was
        // already established when this request was sent). Once true, the
        // response to this specific request must be re-authenticated with
        // the same key before being trusted (RFC 8489 §9.2.5).
        bool signed_request = false;
        // RFC 8489 §9.2.5: a response arrived but failed integrity
        // verification (retransmission continued); reported at give-up.
        bool saw_integrity_violation = false;
        std::size_t auth_rounds = 0;
        std::string auth_realm;
        // The delete_generation_ when this request was armed: a pending
        // outcome may only re-arm maintenance if its resource was
        // explicitly resumed at a generation >= this one.
        std::uint64_t armed_generation = 0;
        Bytes request_key;  // Immutable key for this transaction, not global credential state.
        // For CreatePermission/ChannelBind/Send the peer/channel to correlate responses.
        TransportAddress peer;
        std::uint16_t channel = 0;
        // For Allocate/Refresh the requested lifetime/family/token, to redo on 401.
        std::optional<std::uint32_t> lifetime;
        std::optional<std::uint8_t> requested_family;
        std::optional<std::uint64_t> reservation_token;
    };

    TransportAddress server_;
    Credentials creds_;
    byoio::stun::RetxPolicy retx_;
    bool reliable_ = false;
    std::map<TxnId, Pending> pending_;
    std::map<TransportAddress, Permission> permissions_;
    std::map<std::uint16_t, Channel> channels_;

    // ---- RFC 8656 §12 five-minute rebinding quarantine ----
    struct ExpiredBinding {
        std::uint16_t channel;
        TransportAddress peer;
        TimePoint until;
    };
    static constexpr Duration kRebindQuarantine{std::chrono::seconds{300}};

    void record_expired_binding(std::uint16_t channel, TransportAddress peer, TimePoint now) {
        expired_bindings_.push_back(ExpiredBinding{channel, peer, now + kRebindQuarantine});
    }
    // Non-null when (channel, peer) collides with a quarantined binding on
    // exactly one side (same number to a different peer, or the same peer to
    // a different number).
    [[nodiscard]] const ExpiredBinding* rebinding_quarantine(std::uint16_t channel,
                                                             const TransportAddress& peer) const {
        const auto now = TurnClient::now();
        for (const auto& b : expired_bindings_) {
            if (now >= b.until) continue;
            if (b.channel == channel && b.peer == peer) continue;  // plain refresh
            if (b.channel == channel || b.peer == peer) return &b;
        }
        return nullptr;
    }
    std::vector<ExpiredBinding> expired_bindings_;
    std::deque<Outbound> outbound_;
    std::deque<TurnClientEvent> results_;
    std::optional<TransportAddress> alternate_server_;
    // Timers (absolute clock deadlines).
    std::optional<TimePoint> alloc_refresh_at_;
    std::optional<TimePoint> alloc_expiry_at_;

    // ---- helpers ----
    // 401 (Unauthenticated) / 438 (Stale Nonce) are the long-term-auth
    // challenge codes; per RFC 8489 §9.2.5 the response to the first,
    // credential-less request in an exchange is not itself integrity-protected.
    [[nodiscard]] static bool is_challenge_code(std::uint16_t code) noexcept {
        return code == 401 || code == 438;
    }

    void emit(TurnClientEvent e) { results_.push_back(std::move(e)); }

    void enqueue_outbound(Bytes b) { outbound_.push_back(Outbound{std::move(b)}); }

    void cancel_all() {
        pending_.clear();
        outbound_.clear();
        permissions_.clear();
        channels_.clear();
        alloc_refresh_at_.reset();
        alloc_expiry_at_.reset();
    }

    // Record a pending request under the given transaction id (the message's txn id).
    Pending& arm_pending(TxnId id, std::uint16_t method, TransportAddress peer,
                         std::uint16_t channel, const TurnClientCmd& cmd) {
        Pending p;
        p.method = method;
        p.txn_id = id;
        p.peer = peer;
        p.channel = channel;
        p.armed_generation = delete_generation_;
        p.lifetime = cmd.lifetime;
        p.requested_family = cmd.requested_family;
        p.reservation_token = cmd.reservation_token;
        p.retx = byoio::stun::RetxState{retx_};
        pending_[id] = std::move(p);
        return pending_[id];
    }

    // Encode a TURN request and enqueue it.  Before the 401 challenge (nonce
    // empty) the request carries no auth attrs.  After the challenge, add
    // USERNAME/REALM/NONCE + MESSAGE-INTEGRITY (RFC 8489 §9.2).
    result<void, Error> send_request(Pending& p, const TurnMessage& msg) {
        TurnMessage m = msg;
        if (!creds_.nonce.empty()) {
            replace_text_attr(m, kAttrUsername, creds_.username);
            replace_text_attr(m, kAttrRealm, creds_.realm);
            replace_text_attr(m, kAttrNonce, creds_.nonce);
        }
        auto encoded_r = byoio::turn::encode(m);
        if (!encoded_r) return encoded_r.error();
        Bytes encoded = std::move(encoded_r.value());
        if (!creds_.nonce.empty()) {
            p.request_key = current_key();
            if (auto r = add_message_integrity(encoded, to_span(p.request_key), crypto_provider_);
                !r)
                return r.error();
        }
        p.encoded = encoded;
        p.signed_request = !creds_.nonce.empty();
        p.auth_realm = p.signed_request ? creds_.realm : "";
        if (!p.signed_request) p.request_key.clear();
        p.retx.arm(now());
        enqueue_outbound(encoded);
        return {};
    }

    // Current HMAC key: long-term ha1 (MD5 by default; SHA-256 when the server negotiates it).
    [[nodiscard]] Bytes current_key() const {
        return byoio::stun::long_term_key_md5(creds_.username, creds_.realm, creds_.password,
                                              crypto_provider_);
    }

    [[nodiscard]] static bool has_attr(const TurnMessage& msg, std::uint16_t type) noexcept {
        for (const auto& a : msg.attrs) {
            if (a.type == type) return true;
        }
        return false;
    }

    // ---- request builders ----
    result<void, Error> start_allocate(const TurnClientCmd& cmd) {
        if (state_ != State::Idle) {
            return Error{ErrorCategory::Invalid, 0, "Allocate while not idle"};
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
        if (cmd.reservation_token) {
            std::byte tmp[8];
            byoio::core::store_be64(byoio::core::as_u8(tmp), *cmd.reservation_token);
            m.attrs.push_back(
                {kAttrReservationToken, TurnAttrValue{ReservationToken{*cmd.reservation_token}}});
        }
        auto& p = arm_pending(m.txn_id, kMethodAllocate, {}, 0, cmd);
        state_ = State::Allocating;
        return send_request(p, m);
    }

    result<void, Error> start_refresh(const TurnClientCmd& cmd) {
        if (state_ != State::Allocated) {
            return Error{ErrorCategory::Invalid, 0, "Refresh while not allocated"};
        }
        TurnMessage m;
        m.method = kMethodRefresh;
        m.txn_id = byoio::stun::random_txn_id(crypto_provider_);
        if (cmd.lifetime) {
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{*cmd.lifetime}}});
        }
        auto& p = arm_pending(m.txn_id, kMethodRefresh, {}, 0, cmd);
        return send_request(p, m);
    }

    result<void, Error> start_delete() {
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
        return send_request(p, m);
    }

    result<void, Error> start_create_permission(const TurnClientCmd& cmd) {
        if (state_ != State::Allocated) {
            return Error{ErrorCategory::Invalid, 0, "CreatePermission while not allocated"};
        }
        TurnMessage m;
        m.method = kMethodCreatePermission;
        m.txn_id = byoio::stun::random_txn_id(crypto_provider_);
        m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{cmd.peer}}});
        auto& p = arm_pending(m.txn_id, kMethodCreatePermission, cmd.peer, 0, cmd);
        return send_request(p, m);
    }

    result<void, Error> start_channel_bind(const TurnClientCmd& cmd) {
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
        auto& p = arm_pending(m.txn_id, kMethodChannelBind, cmd.peer, cmd.channel, cmd);
        return send_request(p, m);
    }

    result<void, Error> start_send(const TurnClientCmd& cmd) {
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

    result<void, Error> start_channel_data(const TurnClientCmd& cmd) {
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

    // ---- response handling ----
    result<void, Error> handle_server_datagram(RawDatagram dg) {
        // Demultiplex by first byte: STUN-formatted vs ChannelData (RFC 7983).
        if (dg.data.empty()) return {};
        if (is_channel_data(to_span(dg.data))) {
            return handle_channel_data(std::move(dg));
        }
        if (!byoio::stun::is_stun(to_span(dg.data))) return {};
        auto r = byoio::turn::decode(to_span(dg.data));
        if (!r) return {};  // malformed -> silently discard
        const auto& msg = r.value();
        // Correlate to a pending request by transaction id.
        auto it = pending_.find(msg.txn_id);
        if (it != pending_.end()) {
            return handle_response(it->second, msg, to_span(dg.data));
        }
        // A Data indication arrives with its own (new) transaction id.
        if (msg.method == kMethodData && msg.cls == MsgClass::Indication) {
            return handle_data_indication(msg);
        }
        return {};
    }

    result<void, Error> handle_response(Pending& p, const TurnMessage& msg, ByteSpan raw) {
        // Everything except the transaction-id lookup (done by the caller)
        // is the shared response pipeline (RFC 8489 §6.3 + §9.2.5) -- see
        // stun/validate.hpp. Note this now also discards an unsigned
        // *Success* to the pre-401 unsigned Allocate, which the hand-rolled
        // version accepted (a spoofable relayed-address oracle).
        byoio::stun::ResponseCheck check;
        check.request_method = p.method;
        check.response_method = msg.method;
        check.response_cls = msg.cls;
        check.is_challenge_error =
            msg.cls == MsgClass::Error && is_challenge_code(peek_error_code(msg));
        check.require_fingerprint = false;  // TurnClient never sends FINGERPRINT
        check.signed_request = p.signed_request;
        check.long_term = true;  // TURN always uses long-term credentials (RFC 8656 §5)
        auto verdict =
            byoio::stun::check_response(raw, check, to_span(p.request_key), crypto_provider_);
        if (!verdict) return {};  // defensive: malformed counts as a discard
        if (verdict.value() == byoio::stun::ResponseVerdict::Discard) return {};
        if (verdict.value() == byoio::stun::ResponseVerdict::IntegrityViolated) {
            // §9.2.5: the response is discarded as if never received. UDP
            // retransmission continues and reports the violation at give-up;
            // reliable mode fails the transaction immediately (except for an
            // unsigned 400, which is just a transport-level rejection).
            p.saw_integrity_violation = true;
            if (reliable_ && (msg.cls != MsgClass::Error || peek_error_code(msg) != 400 ||
                              has_attr(msg, kAttrMessageIntegrity) ||
                              has_attr(msg, kAttrMessageIntegritySha256))) {
                TurnClientEvent ev{};
                ev.kind = TurnClientEvent::Kind::Error;
                ev.peer = p.peer;
                ev.channel = p.channel;
                ev.error = Error{ErrorCategory::Auth, 0, "response integrity violated"};
                emit(std::move(ev));
                // Copy what recovery needs before erasing the node `p`
                // lives in.
                const auto method = p.method;
                const auto lifetime = p.lifetime;
                pending_.erase(msg.txn_id);
                terminal_recover(method, lifetime);
            }
            return {};
        }
        // Handle first, erase after: handle_401/438 reissue needs `p`
        // (which lives in the map), so erasing up-front would dangle it.
        result<void, Error> resp = {};
        if (msg.cls == MsgClass::Success) {
            resp = handle_success(p, msg);
        } else {
            resp = handle_error(p, msg);
        }
        pending_.erase(msg.txn_id);
        return resp;
    }

    // Peek the ERROR-CODE of an error response without the rest of handle_error()'s
    // side effects (401/438/300 branching, event emission).
    [[nodiscard]] static std::uint16_t peek_error_code(const TurnMessage& msg) noexcept {
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrErrorCode) {
                if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                    if (const auto* e = std::get_if<byoio::stun::ErrorCode>(sv)) return e->code;
                }
            }
        }
        return 0;
    }

    result<void, Error> handle_success(Pending& p, const TurnMessage& msg) {
        switch (msg.method) {
            case kMethodAllocate:
                return handle_allocate_success(p, msg);
            case kMethodRefresh:
                return handle_refresh_success(p, msg);
            case kMethodCreatePermission:
                return handle_permission_success(p, msg);
            case kMethodChannelBind:
                return handle_channel_bind_success(p, msg);
            default:
                break;  // unknown method -> no-op (fallthrough to return {})
        }
        return {};
    }

    void extract_addr(const TurnMessage& msg, TransportAddress& out) {
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrXorMappedAddress) {
                if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                    if (const auto* x = std::get_if<byoio::stun::XorMappedAddr>(sv)) {
                        out = x->addr;
                    }
                }
            }
        }
    }

    result<void, Error> handle_allocate_success(Pending& /*p*/, const TurnMessage& msg) {
        alloc_.lifetime = 0;
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrXorRelayedAddress) {
                if (const auto* v = std::get_if<XorRelayedAddress>(&a.value))
                    alloc_.relayed = v->addr;
            } else if (a.type == kAttrXorMappedAddress) {
                if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                    if (const auto* x = std::get_if<byoio::stun::XorMappedAddr>(sv))
                        alloc_.srflx = x->addr;
                }
            } else if (a.type == kAttrLifetime) {
                if (const auto* v = std::get_if<Lifetime>(&a.value)) alloc_.lifetime = v->seconds;
            }
        }
        state_ = State::Allocated;
        arm_allocation_timers();
        emit(TurnClientEvent{TurnClientEvent::Kind::Allocated,
                             alloc_.relayed,
                             alloc_.srflx,
                             alloc_.lifetime,
                             {},
                             0,
                             {},
                             Error{}});
        return {};
    }

    result<void, Error> handle_refresh_success(Pending& p, const TurnMessage& msg) {
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrLifetime) {
                if (const auto* v = std::get_if<Lifetime>(&a.value)) alloc_.lifetime = v->seconds;
            }
        }
        // Transaction ownership (mirrors terminal_recover): only the Delete
        // transaction's own success (a Refresh with LIFETIME=0) closes the
        // allocation. An ordinary Refresh that was already pending when the
        // Delete started must report AllocationRefreshed and leave the
        // in-flight Delete alone -- keying on global state_ alone closed the
        // allocation and cancel_all() discarded the real Delete.
        const bool is_delete = p.method == kMethodRefresh && p.lifetime == 0;
        if (is_delete && state_ == State::Deleting) {
            state_ = State::Closed;
            cancel_all();
            emit(TurnClientEvent{
                TurnClientEvent::Kind::AllocationClosed, {}, {}, 0, {}, 0, {}, Error{}});
        } else {
            // Expiry bookkeeping is always truthful -- the grant extends
            // the allocation regardless of maintenance policy (skipping it
            // left the client closing a live allocation early, or Allocated
            // past its real deadline, after a suspended Refresh + failed
            // Delete). Only the automatic refresh scheduling is suppressed
            // while maintenance is suspended.
            alloc_expiry_at_ = TurnClient::now() + std::chrono::seconds(alloc_.lifetime);
            if (alloc_maintenance_eligible(p)) arm_allocation_timers();
            emit(TurnClientEvent{TurnClientEvent::Kind::AllocationRefreshed,
                                 alloc_.relayed,
                                 alloc_.srflx,
                                 alloc_.lifetime,
                                 {},
                                 0,
                                 {},
                                 Error{}});
        }
        return {};
    }

    result<void, Error> handle_permission_success(Pending& p, const TurnMessage& /*msg*/) {
        // Permission installed/refreshed: expiry = now + 300s (RFC 8656 §9).
        const auto now = TurnClient::now();
        permissions_[permission_key(p.peer)] = Permission{
            perm_maintenance_eligible(p) ? std::optional<TimePoint>{now + kPermissionRefresh}
                                         : std::optional<TimePoint>{},
            now + kPermissionLifetime};
        emit(TurnClientEvent{
            TurnClientEvent::Kind::PermissionOk, {}, {}, 0, p.peer, 0, {}, Error{}});
        return {};
    }

    result<void, Error> handle_channel_bind_success(Pending& p, const TurnMessage& /*msg*/) {
        const auto now = TurnClient::now();
        channels_[p.channel] =
            Channel{p.peer,
                    chan_maintenance_eligible(p) ? std::optional<TimePoint>{now + kChannelRefresh}
                                                 : std::optional<TimePoint>{},
                    now + kChannelLifetime};
        // ChannelBind also installs/refreshes a permission for the peer (RFC 8656 §12.2).
        permissions_[permission_key(p.peer)] = Permission{
            perm_maintenance_eligible(p) ? std::optional<TimePoint>{now + kPermissionRefresh}
                                         : std::optional<TimePoint>{},
            now + kPermissionLifetime};
        emit(TurnClientEvent{
            TurnClientEvent::Kind::ChannelBound, {}, {}, 0, p.peer, p.channel, {}, Error{}});
        return {};
    }

    result<void, Error> handle_error(Pending& p, const TurnMessage& msg) {
        std::uint16_t code = 0;
        std::optional<std::string> reason;
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrErrorCode) {
                if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                    if (const auto* e = std::get_if<byoio::stun::ErrorCode>(sv)) {
                        code = e->code;
                        if (!e->reason.empty()) reason = e->reason;
                    }
                }
            }
        }
        switch (code) {
            case 401:
                return handle_401(p, msg);  // Unauthenticated -> long-term re-auth
            case 438:
                return handle_438(p, msg);  // Stale Nonce -> re-auth
            case 300:
                return handle_300(p, msg);  // Try Alternate -> redirect
            case 437: {
                // RFC 8656 §5: "A client receiving a 437 error response to a
                // request other than Allocate MUST assume the allocation no
                // longer exists." §8.3: a 437 answering a delete means the
                // allocation is already gone, so the delete has effectively
                // succeeded. Retransmitted deletes produce 437 per §8.2.
                const bool deleting =
                    state_ == State::Deleting || (p.method == kMethodRefresh && p.lifetime == 0);
                // Copy what the event needs before cancel_all() clears the
                // pending map `p` lives in (the caller only re-erases by key,
                // which is a safe no-op once emptied).
                const auto peer = p.peer;
                const auto channel = p.channel;
                state_ = State::Closed;
                cancel_all();
                emit(TurnClientEvent{
                    deleting ? TurnClientEvent::Kind::AllocationClosed
                             : TurnClientEvent::Kind::Error,
                    {},
                    {},
                    0,
                    peer,
                    channel,
                    {},
                    Error{ErrorCategory::Transaction, code,
                          deleting ? "allocation gone (delete complete)"
                                   : reason.value_or("allocation no longer exists")}});
                return {};
            }
            default: {
                // Terminal errors must not wedge the state machine: a failed
                // Allocate returns to Idle (same as the auth-challenge
                // failure path) so it can be retried, and a failed delete
                // leaves the still-live allocation usable.
                terminal_recover(p.method, p.lifetime);
                // Pick the event kind from the request method: CreatePermission
                // failures surface as PermissionError; others as generic Error.
                auto ek = (p.method == kMethodCreatePermission)
                              ? TurnClientEvent::Kind::PermissionError
                              : TurnClientEvent::Kind::Error;
                emit(TurnClientEvent{
                    ek,
                    {},
                    {},
                    0,
                    p.peer,
                    p.channel,
                    {},
                    Error{ErrorCategory::Transaction, code, reason.value_or("TURN error")}});
                return {};
            }
        }
    }

    // 401 Unauthenticated: learn realm+nonce, recompute ha1, re-issue.
    result<void, Error> handle_401(Pending& p, const TurnMessage& msg) {
        return handle_challenge(p, msg, 401);
    }
    result<void, Error> handle_438(Pending& p, const TurnMessage& msg) {
        return handle_challenge(p, msg, 438);
    }
    result<void, Error> handle_challenge(Pending& p, const TurnMessage& msg, std::uint16_t code) {
        std::string realm, nonce;
        for (const auto& a : msg.attrs) {
            if (const auto* value = std::get_if<AttrValue>(&a.value)) {
                if (const auto* text = std::get_if<byoio::stun::TextAttr>(value)) {
                    if (a.type == kAttrRealm) realm = text->s;
                    if (a.type == kAttrNonce) nonce = text->s;
                }
            }
        }
        if (creds_.username.empty() || creds_.password.empty() ||
            !byoio::stun::retry_authentication_challenge(code, p.auth_realm, realm, nonce,
                                                         p.auth_rounds)) {
            terminal_recover(p.method, p.lifetime);
            auto event = TurnClientEvent{};
            event.kind = p.method == kMethodCreatePermission
                             ? TurnClientEvent::Kind::PermissionError
                             : TurnClientEvent::Kind::Error;
            event.peer = p.peer;
            event.channel = p.channel;
            event.error =
                Error{ErrorCategory::Auth, code, "invalid or repeated authentication challenge"};
            emit(std::move(event));
            return {};
        }
        ++p.auth_rounds;
        p.auth_realm = realm;
        creds_.realm = std::move(realm);
        creds_.nonce = std::move(nonce);
        return reissue(p);
    }

    // Re-issue the original request with a fresh transaction id and the new nonce.
    result<void, Error> reissue(Pending& p) {
        auto old_txn = p.txn_id;
        auto new_id = byoio::stun::random_txn_id(crypto_provider_);
        // Re-decode the original request, patch txn id + USERNAME/NONCE/REALM, re-encode.
        auto decoded = byoio::turn::decode(to_span(p.encoded));
        if (!decoded) return decoded.error();
        auto& m = decoded.value();
        m.txn_id = new_id;
        // Strip any existing MESSAGE-INTEGRITY from the decoded message (it was
        // computed over the old txn id / nonce and must not be re-encoded).
        m.attrs.erase(
            std::remove_if(m.attrs.begin(), m.attrs.end(),
                           [](const TurnAttr& a) { return a.type == kAttrMessageIntegrity; }),
            m.attrs.end());
        // Add/replace USERNAME, REALM, NONCE.  Per RFC 5389 §15.4 the USERNAME
        // is the bare username (e.g. "alice"), not "alice:realm" — the realm is
        // carried separately in REALM.
        replace_text_attr(m, kAttrUsername, creds_.username);
        replace_text_attr(m, kAttrRealm, creds_.realm);
        replace_text_attr(m, kAttrNonce, creds_.nonce);
        p.txn_id = new_id;
        auto encoded_r = byoio::turn::encode(m);
        if (!encoded_r) return encoded_r.error();
        Bytes encoded = std::move(encoded_r.value());
        p.request_key = current_key();
        if (auto r = add_message_integrity(encoded, to_span(p.request_key), crypto_provider_); !r)
            return r.error();
        p.encoded = encoded;
        p.signed_request = true;  // reissue() always runs post-challenge, with a nonce in hand
        p.retx.arm(now());
        pending_[new_id] = std::move(p);
        pending_.erase(old_txn);
        enqueue_outbound(encoded);
        return {};
    }

    void replace_text_attr(TurnMessage& m, std::uint16_t type, std::string_view s) {
        m.attrs.erase(std::remove_if(m.attrs.begin(), m.attrs.end(),
                                     [type](const TurnAttr& a) { return a.type == type; }),
                      m.attrs.end());
        // Build the shared STUN text attribute and wrap it as a TurnAttrValue holding
        // an AttrValue (delegation).  Constructing in three steps avoids nested-variant
        // brace-init ambiguity.
        std::string text{s};
        TextAttr ta{std::move(text)};
        AttrValue av(std::in_place_type<TextAttr>, std::move(ta));
        m.attrs.push_back(TurnAttr{type, TurnAttrValue{std::move(av)}});
    }

    // 300 Try Alternate: surface the alternate server and terminate the transaction.
    result<void, Error> handle_300(Pending& p, const TurnMessage& msg) {
        for (const auto& a : msg.attrs) {
            if (a.type == byoio::stun::kAttrAlternateServer) {
                if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                    if (const auto* ma = std::get_if<byoio::stun::MappedAddr>(sv)) {
                        alternate_server_ = ma->addr;
                    }
                }
            }
        }
        terminal_recover(p.method, p.lifetime);
        pending_.erase(msg.txn_id);
        emit(TurnClientEvent{TurnClientEvent::Kind::Error,
                             {},
                             {},
                             0,
                             {},
                             0,
                             {},
                             Error{ErrorCategory::Transaction, 300, "Try Alternate"}});
        return {};
    }

    // ---- Data indications and ChannelData ----
    result<void, Error> handle_data_indication(const TurnMessage& msg) {
        // RFC 8656 §11.4: a Data indication always carries XOR-PEER-ADDRESS.
        // A malformed/forged one without it is discarded, not delivered with
        // a fabricated 0.0.0.0:0 peer the app might treat as a reply target.
        bool got_peer = false;
        TransportAddress peer;
        Bytes data;
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrXorPeerAddress) {
                if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) {
                    peer = v->addr;
                    got_peer = true;
                }
            } else if (a.type == kAttrData) {
                if (const auto* v = std::get_if<Data>(&a.value)) data = v->data;
            }
        }
        if (!got_peer) return {};
        emit(TurnClientEvent{
            TurnClientEvent::Kind::DataFromPeer, {}, {}, 0, peer, 0, std::move(data), Error{}});
        return {};
    }

    result<void, Error> handle_channel_data(RawDatagram dg) {
        auto r = byoio::turn::decode_channel_data(to_span(dg.data));
        if (!r) return {};
        const auto& cd = r.value();
        auto it = channels_.find(cd.channel);
        if (it == channels_.end() || !it->second.expiry_at || now() >= *it->second.expiry_at)
            return {};  // unbound or expired channel -> discard
        emit(TurnClientEvent{TurnClientEvent::Kind::DataFromPeer,
                             {},
                             {},
                             0,
                             it->second.peer,
                             cd.channel,
                             cd.data,
                             Error{}});
        return {};
    }

    // ---- timers ----
    // A pending outcome may schedule maintenance only when EITHER it was
    // armed after the last Delete (normal operation), OR its resource was
    // explicitly resumed at a generation newer than the request (the
    // documented resume path). A pre-Delete request that crosses an
    // unrelated resource's resume matches neither and stays ineligible.
    [[nodiscard]] bool alloc_maintenance_eligible(const Pending& p) const {
        return p.armed_generation >= delete_generation_ || alloc_resumed_gen_ > p.armed_generation;
    }
    [[nodiscard]] bool perm_maintenance_eligible(const Pending& p) const {
        if (p.armed_generation >= delete_generation_) return true;
        auto it = perm_resumed_gen_.find(permission_key(p.peer));
        return it != perm_resumed_gen_.end() && it->second > p.armed_generation;
    }
    [[nodiscard]] bool chan_maintenance_eligible(const Pending& p) const {
        if (p.armed_generation >= delete_generation_) return true;
        auto it = chan_resumed_gen_.find(p.channel);
        return it != chan_resumed_gen_.end() && it->second > p.armed_generation;
    }

    void arm_allocation_timers() {
        const auto now = TurnClient::now();
        // RFC 8656 §8: "It is suggested that the client refresh the
        // allocation roughly 1 minute before the expected expiration". A
        // fixed -60s goes negative (arming an immediate refresh that
        // re-arms itself every timer tick) when the granted lifetime is
        // 60s or less, so subtract at most half the lifetime instead.
        const auto lifetime = std::chrono::seconds(alloc_.lifetime);
        const auto early = std::min(std::chrono::seconds{60}, lifetime / 2);
        alloc_refresh_at_ = now + (lifetime - early);
        alloc_expiry_at_ = now + lifetime;
    }

    void fire_timers(TimePoint now) {
        // Expire first: a late timer drive must not refresh resources already gone.
        if (alloc_expiry_at_ && now >= *alloc_expiry_at_) {
            state_ = State::Closed;
            cancel_all();
            emit(TurnClientEvent{
                TurnClientEvent::Kind::AllocationClosed, {}, {}, 0, {}, 0, {}, Error{}});
            return;
        }
        for (auto it = permissions_.begin(); it != permissions_.end();) {
            if (it->second.expiry_at && now >= *it->second.expiry_at) {
                emit(TurnClientEvent{TurnClientEvent::Kind::PermissionExpired,
                                     {},
                                     {},
                                     0,
                                     it->first,
                                     0,
                                     {},
                                     Error{}});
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
        if (alloc_refresh_at_ && now >= *alloc_refresh_at_ && state_ == State::Allocated) {
            alloc_refresh_at_.reset();
            TurnClientCmd cmd{};
            cmd.kind = TurnClientCmd::Kind::Refresh;
            (void)start_refresh(cmd);
        }
        for (auto& [peer, p] : permissions_) {
            if (p.refresh_at && now >= p.refresh_at) {
                p.refresh_at.reset();
                TurnClientCmd cmd{};
                cmd.kind = TurnClientCmd::Kind::CreatePermission;
                cmd.peer = peer;
                (void)start_create_permission(cmd);
            }
        }
        for (auto& [ch, c] : channels_) {
            if (c.refresh_at && now >= c.refresh_at) {
                c.refresh_at.reset();
                TurnClientCmd cmd{};
                cmd.kind = TurnClientCmd::Kind::ChannelBind;
                cmd.channel = ch;
                cmd.peer = c.peer;
                (void)start_channel_bind(cmd);
            }
        }
    }

    // One transaction-owned terminal transition, shared by the
    // error-response, challenge-failure, 300-alternate,
    // reliable-integrity-failure and timeout paths: a finished Allocate
    // returns to Idle (reusable); the Delete transaction's own terminal
    // failure (a Refresh with LIFETIME=0) keeps the still-live allocation
    // usable (§8.2 -- a failed delete means the allocation exists until it
    // expires). Recovery is keyed to the failing transaction, not global
    // state: an unrelated sibling's failure must not undo an in-flight
    // Delete whose later success would then read as an ordinary refresh.
    void terminal_recover(std::uint16_t method, std::optional<std::uint32_t> lifetime) {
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
            state_ = State::Allocated;
        }
    }

    // Worst-case elapsed time from a request's first transmission to
    // give-up under the configured policy -- the budget a retry must fit
    // inside to reliably finish before its resource expires.
    [[nodiscard]] Duration give_up_estimate() const {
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
        total_ms += std::chrono::duration<double, std::milli>(retx_.rto).count() *
                    retx_.final_wait_multiplier;
        Duration natural = std::chrono::duration_cast<Duration>(
            std::chrono::duration<double, std::milli>(total_ms));
        if (retx_.max_total_time) return std::min(natural, *retx_.max_total_time);
        return natural;
    }

    // Retry a maintenance request no later than one full retransmission
    // schedule before the resource expires; earlier than the fixed backoff
    // when the remaining lifetime is short (the default policy's 39.5 s
    // give-up window plus a fixed 30 s overran the 60 s refresh margin and
    // the resource died unmaintained). If even the earliest reliable start
    // has passed, one last-chance attempt goes out immediately -- a fast
    // response still renews the resource, and a slow one simply loses to
    // the expiry sweep.
    [[nodiscard]] TimePoint maintenance_retry_at(TimePoint now, TimePoint expiry) const {
        const auto latest_start = expiry - give_up_estimate() - std::chrono::seconds(1);
        if (latest_start <= now) return now + std::chrono::seconds(1);
        const Duration backoff = std::min<Duration>(kRefreshRetry, latest_start - now);
        return now + std::max<Duration>(backoff, std::chrono::seconds(1));
    }

    void drop_given_up() {
        for (auto it = pending_.begin(); it != pending_.end();) {
            if (it->second.retx.given_up()) {
                const auto method = it->second.method;
                const auto lifetime = it->second.lifetime;
                const auto peer = it->second.peer;
                const auto channel = it->second.channel;
                terminal_recover(method, lifetime);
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
                } else if (method == kMethodCreatePermission &&
                           perm_maintenance_eligible(it->second)) {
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
                emit(TurnClientEvent{
                    method == kMethodCreatePermission ? TurnClientEvent::Kind::PermissionError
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
            } else {
                ++it;
            }
        }
    }

    // ---- crypto backend (injectable; default-constructed) ----
    CP crypto_provider_{};
    TimePoint now_{seed_now()};  // last-seen time (handle_timeout advances)

    // Permission/channel timing constants (RFC 8656 §9 / §3.5 / §12).
    static constexpr Duration kPermissionLifetime = std::chrono::seconds(300);
    static constexpr Duration kPermissionRefresh = std::chrono::seconds(240);  // 300 - 60
    static constexpr Duration kChannelLifetime = std::chrono::seconds(600);
    static constexpr Duration kChannelRefresh = std::chrono::seconds(540);  // 600 - 60
    // Re-arm delay for a maintenance timer whose request timed out: well
    // under every resource lifetime, above the retransmission give-up
    // window, so maintenance retries instead of silently stopping.
    static constexpr Duration kRefreshRetry = std::chrono::seconds(30);
};

// Compile-time check that the default instantiation satisfies the sans-IO Protocol
// concept.  Clang evaluates the requires-clauses with an incomplete class, so
// the check must be outside the class body.  Other instantiations are checked
// at use site (e.g. in the tests).
static_assert(byoio::core::Protocol<TurnClient<byoio::crypto::OpenSSLCrypto>, RawDatagram,
                                    TurnClientCmd, TurnClientSignal>);

}  // namespace byoio::turn
