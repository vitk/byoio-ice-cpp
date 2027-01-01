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
// For a consumer that includes this header alone: nothing else it includes
// brings these two into byoio::turn. The library names them through
// byoio::stun, or through turn/server.hpp, which declares both itself.
using byoio::stun::verify_message_integrity;
using byoio::stun::verify_message_integrity_sha256;
// Retransmission primitives (relocated to byoio::stun so both layers share them).
using byoio::stun::Clock;
using byoio::stun::Duration;
using byoio::stun::kAttrMessageIntegrity;
using byoio::stun::kAttrMessageIntegritySha256;
using byoio::stun::kAttrNonce;
using byoio::stun::kAttrRealm;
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
using byoio::stun::TimePoint;
using byoio::stun::TxnId;

// ---- Types pushed in by the adapter / application ----

// A datagram received from the wire (from the TURN server or a peer).
struct RawDatagram {
    TransportAddress from;
    Bytes data;
};

// Application command to the TURN client.
struct TurnClientCmd {
    // `kind` has no default member initializer, and that is on purpose: it
    // says what the command is, so `TurnClientCmd{.lifetime = 600}`, which
    // would read as an Allocate, is warned of under -Wextra. Every other field
    // has one, each being asked for by some kinds of command only:
    // `TurnClientCmd{.kind = ...}`, as the README writes it, is the whole
    // command (IceAgentConfig says when a field gets a default and when it
    // does not).
    enum class Kind {
        Allocate,
        Refresh,
        CreatePermission,
        ChannelBind,
        SendTo,           // Send indication
        SendDataChannel,  // ChannelData message
        Delete,           // Refresh with LIFETIME=0; a Refresh command with 0 is one
    } kind;
    TransportAddress peer{};                  // CreatePermission/ChannelBind/SendTo/SendDataChannel
    std::uint16_t channel = 0;                // ChannelBind/SendDataChannel
    Bytes data{};                             // SendTo/SendDataChannel
    std::optional<std::uint32_t> lifetime{};  // Allocate/Refresh requested lifetime
    std::optional<std::uint8_t> requested_family{};    // Allocate
    std::optional<std::uint64_t> reservation_token{};  // Allocate
    // Allocate (RFC 8656 §7.1). `even_port` puts EVEN-PORT in the request: the
    // port of the relayed transport address is to be even. `reserve_pair` sets
    // the attribute's R bit, asking the server to hold the next-higher port
    // for a later Allocate, which then carries the RESERVATION-TOKEN of this
    // one's Allocated event. It means nothing without `even_port`, and a
    // command that sets it there is refused, as one that sets `even_port`
    // together with a `reservation_token` is. A server with no even port to
    // give answers 508 (§7.4): the client reports it and is Idle again, for
    // the application to ask once more without the attribute.
    bool even_port = false;     // Allocate
    bool reserve_pair = false;  // Allocate, with even_port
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
        // An ICMP error about a packet on its way to a peer, as the server
        // relayed it: a Data indication with an ICMP attribute (RFC 8656
        // §11.5, §11.6). Said under a live permission for the peer, as
        // DataFromPeer is, and in place of it: an indication with both
        // attributes is this event, and its data is not delivered.
        PeerIcmp,
    } kind;
    TransportAddress relayed;    // Allocated/AllocationRefreshed
    TransportAddress srflx;      // Allocated (server-reflexive)
    std::uint32_t lifetime = 0;  // Allocated/AllocationRefreshed (granted seconds)
    TransportAddress peer;  // Permission*/ChannelBound/DataFromPeer/PeerIcmp; PermissionExpired is
                            // IP-wide (port 0)
    std::uint16_t channel = 0;  // ChannelBound/DataFromPeer
    Bytes data;                 // DataFromPeer
    Error error;                // Error/PermissionError
    // Allocated: the RESERVATION-TOKEN of the success (RFC 8656 §18.10) when
    // the server reserved the next-higher port, as an Allocate with EVEN-PORT
    // and the R bit asks it to; empty when it reserved none. It is for a
    // later Allocate's `reservation_token`, from another transport address:
    // the one holding the allocation is answered 437.
    std::optional<std::uint64_t> reservation_token{};
    // Allocated: what the request asked of the relayed port and the success
    // did not give. RFC 8656 §7.2 has the server grant an even port to
    // EVEN-PORT, a RESERVATION-TOKEN with the R bit and the relayed address
    // in the family REQUESTED-ADDRESS-FAMILY named -- IPv4 when none was
    // named, the family an ordinary Allocate is for -- or answer 508 (§7.4);
    // a success without one of them is a server that did not honour the
    // request. The allocation stands, on the address `relayed` names, and the
    // application decides: one that cannot use it sends the Delete command.
    // A success that lacks XOR-RELAYED-ADDRESS or XOR-MAPPED-ADDRESS, or
    // whose LIFETIME is missing or zero, is not applied at all (§7.2): the
    // Allocate fails, an Error names what is missing and the client is Idle.
    // The same of a Refresh success without LIFETIME (§8.3): the refresh fails, the allocation
    // keeps its deadline; one with LIFETIME zero closes it, after a Delete in flight if any.
    bool odd_port = false;              // EVEN-PORT was in the request; the relayed port is odd
    bool no_reservation_token = false;  // the R bit was in it; the success brought no token
    // No RESERVATION-TOKEN was in the request, and `relayed` is in another
    // family than the one requested, or than IPv4.
    bool other_address_family = false;
    // PeerIcmp: what the indication's ICMP attribute said (RFC 8656 §18.13):
    // its type and code, and the Error Data after them -- four bytes, the
    // MTU of the next-hop link for a 'fragmentation needed' (ICMPv4) or a
    // 'packet too big' (ICMPv6), zero otherwise. The family of `peer` says
    // which ICMP's type and code they are (§11.6); the peer is the address
    // the packet was on its way to, which a server names with port 0 where
    // it has no port for it (§11.5). Type 0, code 0 and no bytes for every
    // other kind of event.
    Icmp icmp{};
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
        std::string username{};
        std::string realm{};
        std::string password{};
        std::string nonce{};  // current nonce from the server
        // The password algorithms of the challenge that was answered, and the
        // algorithm chosen from its list (RFC 8489 §9.2.5). Both empty until a
        // challenge lists any; with them every request carries the two
        // attributes and MESSAGE-INTEGRITY-SHA256. (Given initialisers so that
        // a four-field `Credentials{u, r, p, n}` compiles under -Wextra.)
        std::optional<byoio::stun::PwdAlgorithms> password_algorithms = std::nullopt;
        std::optional<std::uint16_t> password_algorithm = std::nullopt;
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
                        // RFC 8656 §8.1: "If the client wishes to immediately
                        // delete an existing allocation, it includes a LIFETIME
                        // attribute with a value of zero." A Refresh command
                        // with that lifetime is the request the Delete command
                        // sends, and goes the same way: the client is Deleting
                        // while it is pending, its success closes the
                        // allocation at once, and no second command is taken.
                        // Tracked as an ordinary refresh, it reported
                        // AllocationRefreshed with no lifetime and left the
                        // client allocated until the next timer tick. Like the
                        // Delete command, it resumes no maintenance.
                        if (cmd.lifetime && *cmd.lifetime == 0) return start_delete();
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
                // Each request's own failure, said for it as every failure
                // is (failure_kind()).
                TurnClientEvent ev{};
                ev.kind = failure_kind(p.method);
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
        // An allocation the server said was over is not expired by the clock
        // (see fire_timers): its deadline wakes nothing. Reported once it had
        // passed, the documented loop would be driven at a past instant, over
        // and over, until the Delete in flight was answered.
        if (allocation_gone_ == GoneBy::None) consider(alloc_expiry_at_);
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

    // The server a 300 (Try Alternate) named: the first ALTERNATE-SERVER of
    // that response. RFC 8489 §10 has the server name the address family of
    // the request first and the other family, when offered, after it. Held
    // from the response until the next Allocate goes out, and empty when the
    // 300 named none. The client does not follow the redirect itself: RFC
    // 8656 §7.4 has it try the alternate server before any other, and that
    // is left to the application, after the Error event.
    [[nodiscard]] std::optional<TransportAddress> alternate_server() const noexcept {
        return alternate_server_;
    }

    // ---- introspection (for tests) ----
    [[nodiscard]] bool allocated() const noexcept { return state_ == State::Allocated; }
    [[nodiscard]] bool closed() const noexcept { return state_ == State::Closed; }
    [[nodiscard]] std::optional<TransportAddress> relayed_address() const noexcept {
        if (state_ == State::Allocated) return alloc_.relayed;
        return std::nullopt;
    }
    // Number of expired channel bindings retained for the RFC 8656 §12
    // five-minute rebinding quarantine.
    [[nodiscard]] std::size_t quarantined_binding_count() const noexcept {
        return expired_bindings_.size();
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
    enum class State { Idle, Allocating, Allocated, Deleting, Closed } state_{State::Idle};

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
        // the response to this specific request must be re-authenticated with
        // the same key before being trusted (RFC 8489 §9.2.5).
        bool signed_request = false;
        // Whether this request named a password algorithm (RFC 8489 §9.2.4):
        // its response must then be signed with MESSAGE-INTEGRITY-SHA256.
        bool names_password_algorithm = false;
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
        // For Allocate, what the request asked of the relayed port: to say in
        // the Allocated event what a success did not give (RFC 8656 §7.2).
        bool even_port = false;
        bool reserve_pair = false;
    };

    TransportAddress server_;
    Credentials creds_;
    byoio::stun::RetxPolicy retx_;
    bool reliable_ = false;
    // Why the server has said an allocation is over while its Delete is in
    // flight (allocation_gone_): an ordinary Refresh was granted no
    // lifetime, or a 437 answered a request other than the Delete (RFC 8656
    // §5). Of the two, the first to say so is kept. The Delete reports the
    // end by its own outcome. Until it does the client stays Deleting: no
    // Send is taken, no tick expires the allocation or wakes for its
    // deadline, and nothing another pending request is granted is applied --
    // no grant to another Refresh brings it back, and no permission or
    // channel is installed on it. A Delete that then succeeds, or is
    // answered 437, closes the allocation as ever; one that fails or gives
    // up closes it after its Error (terminal_recover(), close_gone()),
    // saying which of the two had said so. Nothing leaves Deleting for a
    // live state while it is set: only terminal_recover() could, to
    // Allocated, and it refuses to.
    enum class GoneBy { None, NoLifetime, AnotherRequest437 };
    GoneBy allocation_gone_ = GoneBy::None;
    // What each says of an allocation closed after it.
    static constexpr const char* kAllocationGoneNoLifetime =
        "allocation gone: a Refresh was granted no lifetime";
    static constexpr const char* kAllocationGoneBy437 =
        "allocation gone: a 437 answered another request";
    // The same two, as a success not applied because of one of them says so.
    static constexpr const char* kGoneBy437Cause = "a 437 answered another request";
    static constexpr const char* kGoneNoLifetimeCause = "the allocation was granted no lifetime";

    // Why the server said this allocation is over, for what a success that
    // arrives for another request meanwhile is not applied: the cause, as
    // the event's message ends. Called only with allocation_gone_ set.
    [[nodiscard]] const char* gone_cause() const noexcept {
        return allocation_gone_ == GoneBy::AnotherRequest437 ? kGoneBy437Cause
                                                             : kGoneNoLifetimeCause;
    }

    // The kind a request's failure is said by: a CreatePermission's by a
    // PermissionError, any other request's by an Error. What fails a pending
    // request, whatever its method, is said by it, with the request's peer
    // and channel -- an error response of any code, a 300, a challenge
    // refused or too large to re-issue under, a timeout, a connection failed,
    // a refresh a timer could not start, and a success not applied. (An
    // Allocate's or a Refresh's success that lacks what it must carry fails
    // by an Error of its own kind, the answer this gives for them.)
    [[nodiscard]] static constexpr TurnClientEvent::Kind failure_kind(
        std::uint16_t method) noexcept {
        return method == kMethodCreatePermission ? TurnClientEvent::Kind::PermissionError
                                                 : TurnClientEvent::Kind::Error;
    }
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

    void prune_expired_bindings(TimePoint now) {
        std::erase_if(expired_bindings_, [now](const ExpiredBinding& b) { return now >= b.until; });
    }
    void record_expired_binding(std::uint16_t channel, TransportAddress peer, TimePoint now) {
        expired_bindings_.push_back(ExpiredBinding{channel, peer, now + kRebindQuarantine});
    }
    // Non-null when (channel, peer) collides with a quarantined binding on
    // exactly one side (same number to a different peer, or the same peer to
    // a different number). Elapsed entries are pruned before scanning.
    [[nodiscard]] const ExpiredBinding* rebinding_quarantine(std::uint16_t channel,
                                                             const TransportAddress& peer) {
        prune_expired_bindings(TurnClient::now());
        for (const auto& b : expired_bindings_) {
            if (b.channel == channel && b.peer == peer) continue;  // plain refresh
            if (b.channel == channel || b.peer == peer) return &b;
        }
        return nullptr;
    }
    std::vector<ExpiredBinding> expired_bindings_;
    std::deque<Outbound> outbound_;
    std::deque<TurnClientEvent> results_;
    // Set by handle_300(), read by alternate_server(), cleared by start_allocate().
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
        expired_bindings_.clear();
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
        p.even_port = cmd.even_port;
        p.reserve_pair = cmd.reserve_pair;
        p.retx = byoio::stun::RetxState{retx_};
        pending_[id] = std::move(p);
        return pending_[id];
    }

    // A request as it goes on the wire. Before the 401 challenge (nonce
    // empty) the request carries no auth attrs. After the challenge, add
    // USERNAME/REALM/NONCE + MESSAGE-INTEGRITY (RFC 8489 §9.2); after a
    // challenge that listed password algorithms, PASSWORD-ALGORITHMS +
    // PASSWORD-ALGORITHM + MESSAGE-INTEGRITY-SHA256 (RFC 8489 §9.2.5).
    struct BuiltRequest {
        Bytes encoded;
        Bytes request_key;       // the key the integrity attribute was computed with
        std::string auth_realm;  // the realm it was signed with, if any
        bool signed_request = false;
        bool names_password_algorithm = false;
    };

    // Encode (and, past the challenge, sign) a request under `creds`.
    // Building can fail: a message with no room left for MESSAGE-INTEGRITY.
    // So it is done before anything is armed, and a failure leaves the
    // client as it was. The credentials are a parameter so that a re-issue
    // can be built under a challenge before the challenge is adopted.
    result<BuiltRequest, Error> build_request(const TurnMessage& msg,
                                              const Credentials& creds) const {
        TurnMessage m = msg;
        if (!creds.nonce.empty()) {
            replace_text_attr(m, kAttrUsername, creds.username);
            replace_text_attr(m, kAttrRealm, creds.realm);
            replace_text_attr(m, kAttrNonce, creds.nonce);
            if (creds.password_algorithm) {
                // RFC 8489 §9.2.5: after a challenge that listed password
                // algorithms, the request carries the list back and names the
                // algorithm chosen from it.
                if (!creds.password_algorithms) {
                    return Error{ErrorCategory::Invalid, 0,
                                 "a password algorithm requires the list it was chosen from"};
                }
                byoio::stun::replace_password_algorithm_attributes(m, *creds.password_algorithms,
                                                                   *creds.password_algorithm);
            }
        }
        auto encoded_r = byoio::turn::encode(m);
        if (!encoded_r) return encoded_r.error();
        BuiltRequest built;
        built.encoded = std::move(encoded_r.value());
        if (!creds.nonce.empty()) {
            auto key = current_key(creds);
            if (!key) return key.error();
            built.request_key = std::move(key.value());
            // RFC 8489 §9.2.5: a request that names a password algorithm is
            // authenticated with MESSAGE-INTEGRITY-SHA256; any other with
            // MESSAGE-INTEGRITY.
            auto r = creds.password_algorithm
                         ? byoio::stun::add_message_integrity_sha256(
                               built.encoded, to_span(built.request_key), crypto_provider_)
                         : add_message_integrity(built.encoded, to_span(built.request_key),
                                                 crypto_provider_);
            if (!r) return r.error();
            built.signed_request = true;
            built.names_password_algorithm = creds.password_algorithm.has_value();
            built.auth_realm = creds.realm;
        }
        return built;
    }

    // Arm a request that build_request() made and queue it. Cannot fail.
    void send_request(Pending& p, BuiltRequest built) {
        p.request_key = std::move(built.request_key);
        p.encoded = std::move(built.encoded);
        p.signed_request = built.signed_request;
        p.names_password_algorithm = built.names_password_algorithm;
        p.auth_realm = std::move(built.auth_realm);
        p.retx.arm(now());
        enqueue_outbound(p.encoded);
    }

    // The key a request is signed with: the long-term key of the algorithm
    // the request names (RFC 8489 §18.5.1), or MD5's (§9.2.2) when it names
    // none. An error for an algorithm no key can be derived for.
    [[nodiscard]] result<Bytes, Error> current_key(const Credentials& creds) const {
        if (!creds.password_algorithm) {
            return byoio::stun::long_term_key_md5(creds.username, creds.realm, creds.password,
                                                  crypto_provider_);
        }
        auto key = byoio::stun::long_term_key_for(creds.username, creds.realm, creds.password,
                                                  *creds.password_algorithm, crypto_provider_);
        if (!key) return Error{ErrorCategory::Invalid, 0, "unsupported password algorithm"};
        return std::move(key.value());
    }

    // ---- request builders ----
    result<void, Error> start_allocate(const TurnClientCmd& cmd);

    result<void, Error> start_refresh(const TurnClientCmd& cmd);

    result<void, Error> start_delete();

    result<void, Error> start_create_permission(const TurnClientCmd& cmd);

    result<void, Error> start_channel_bind(const TurnClientCmd& cmd);

    result<void, Error> start_send(const TurnClientCmd& cmd);

    result<void, Error> start_channel_data(const TurnClientCmd& cmd);

    // ---- response handling ----
    result<void, Error> handle_server_datagram(RawDatagram dg);

    result<void, Error> handle_response(Pending& p, const TurnMessage& msg, ByteSpan raw);

    // Peek the ERROR-CODE of an error response without the rest of handle_error()'s
    // side effects (401/438/300 branching, event emission).
    [[nodiscard]] static std::uint16_t peek_error_code(const TurnMessage& msg) noexcept;

    result<void, Error> handle_success(Pending& p, const TurnMessage& msg);

    void extract_addr(const TurnMessage& msg, TransportAddress& out);

    result<void, Error> handle_allocate_success(Pending& /*p*/, const TurnMessage& msg);

    result<void, Error> handle_refresh_success(Pending& p, const TurnMessage& msg);

    result<void, Error> handle_permission_success(Pending& p, const TurnMessage& /*msg*/);

    result<void, Error> handle_channel_bind_success(Pending& p, const TurnMessage& /*msg*/);

    result<void, Error> handle_error(Pending& p, const TurnMessage& msg);

    // 401 Unauthenticated: learn realm+nonce, recompute ha1, re-issue.
    result<void, Error> handle_401(Pending& p, const TurnMessage& msg);
    result<void, Error> handle_438(Pending& p, const TurnMessage& msg);
    result<void, Error> handle_challenge(Pending& p, const TurnMessage& msg, std::uint16_t code);

    // Re-issue the original request with a fresh transaction id and the new nonce.
    // Re-issue `p` under the realm and nonce of a challenge, and the password
    // algorithms it listed. The challenge's credentials are adopted only if
    // the request can be built under them.
    result<void, Error> reissue(Pending& p, std::string realm, std::string nonce,
                                const byoio::stun::ChallengeAlgorithms& algorithms);

    static void replace_text_attr(TurnMessage& m, std::uint16_t type, std::string_view s);

    // 300 Try Alternate: surface the alternate server and terminate the transaction.
    result<void, Error> handle_300(Pending& p, const TurnMessage& msg);

    // ---- Data indications and ChannelData ----
    // `raw` is the datagram the indication was decoded from: what it carries
    // that no layer understands is read there (RFC 8489 §6.3.2).
    result<void, Error> handle_data_indication(const TurnMessage& msg, ByteSpan raw);

    result<void, Error> handle_channel_data(RawDatagram dg);

    // Whether the client believes there is an active permission for `peer`
    // (RFC 8656 §11.4): one was installed by a success, its lifetime is not
    // past, and the server has not said the allocation is over. A closed
    // client has none, every end clearing them.
    [[nodiscard]] bool permission_live_for(const TransportAddress& peer) const;

    // ---- timers ----
    // A pending outcome may schedule maintenance only when EITHER it was
    // armed after the last Delete (normal operation), OR its resource was
    // explicitly resumed at a generation newer than the request (the
    // documented resume path). A pre-Delete request that crosses an
    // unrelated resource's resume matches neither and stays ineligible.
    [[nodiscard]] bool alloc_maintenance_eligible(const Pending& p) const;
    [[nodiscard]] bool perm_maintenance_eligible(const Pending& p) const;
    [[nodiscard]] bool chan_maintenance_eligible(const Pending& p) const;

    void arm_allocation_timers();

    void fire_timers(TimePoint now);

    // One transaction-owned terminal transition, shared by the
    // error-response, challenge-failure, 300-alternate,
    // reliable-integrity-failure and timeout paths: a finished Allocate
    // returns to Idle (reusable); the Delete transaction's own terminal
    // failure (a Refresh with LIFETIME=0) keeps the still-live allocation
    // usable (§8.2 -- a failed delete means the allocation exists until it
    // expires). Recovery is keyed to the failing transaction, not global
    // state: an unrelated sibling's failure must not undo an in-flight
    // Delete whose later success would then read as an ordinary refresh.
    //
    // Returns true when there is no allocation to return to: the server had
    // said it was gone (allocation_gone_), and it is the Delete that failed.
    // The caller then reports the Delete's outcome and calls close_gone().
    // Nothing is cleared here, so that a caller still reading its pending
    // entry may.
    [[nodiscard]] bool terminal_recover(std::uint16_t method,
                                        std::optional<std::uint32_t> lifetime);

    // Closes an allocation the server said was gone, once its Delete has
    // reported its outcome: one AllocationClosed that says why, nothing left.
    void close_gone();

    // Worst-case elapsed time from a request's first transmission to
    // give-up under the configured policy -- the budget a retry must fit
    // inside to reliably finish before its resource expires.
    [[nodiscard]] Duration give_up_estimate() const;

    // Retry a maintenance request no later than one full retransmission
    // schedule before the resource expires; earlier than the fixed backoff
    // when the remaining lifetime is short (the default policy's 39.5 s
    // give-up window plus a fixed 30 s overran the 60 s refresh margin and
    // the resource died unmaintained). If even the earliest reliable start
    // has passed, one last-chance attempt goes out immediately -- a fast
    // response still renews the resource, and a slow one simply loses to
    // the expiry sweep.
    [[nodiscard]] TimePoint maintenance_retry_at(TimePoint now, TimePoint expiry) const;

    void drop_given_up();

    // A maintenance request whose timer fired could not be built. The
    // one-shot timer was consumed to start it, so -- as for one that timed
    // out -- a retry is armed, bounded by the resource's remaining lifetime,
    // and the application is told.
    void maintenance_not_started(Error error, std::uint16_t method, TransportAddress peer,
                                 std::uint16_t channel, TimePoint now);

    // The re-issue for a challenge could not be built. The transaction ends
    // here: the state it held is recovered and the application is told.
    void fail_reissue(Pending& p, Error error);

    // ---- crypto backend (injectable; default-constructed) ----
    CP crypto_provider_{};
    TimePoint now_{seed_now()};  // last-seen time (handle_timeout advances)

    // Permission/channel timing constants (RFC 8656 §9 / §3.5 / §12).
    static constexpr Duration kPermissionLifetime = std::chrono::seconds(300);
    static constexpr Duration kPermissionRefresh = std::chrono::seconds(240);  // 300 - 60
    static constexpr Duration kChannelLifetime = std::chrono::seconds(600);
    static constexpr Duration kChannelRefresh = std::chrono::seconds(540);  // 600 - 60
    // Re-arm delay for a maintenance timer whose request timed out, so
    // maintenance retries instead of silently stopping: well under every
    // resource lifetime. maintenance_retry_at() shortens it when the
    // resource would expire first: the retry is armed for the latest
    // instant from which one more attempt can still give up before expiry.
    // Once that instant has passed, the retry goes out a second after the
    // give-up all the same. Under the default policy it always has: the
    // first attempt at a refresh 60 s before expiry spends its 39.5 s
    // window, and what is left of the 60 s is one last attempt, not one
    // that can give up in time.
    static constexpr Duration kRefreshRetry = std::chrono::seconds(30);
};

// Compile-time check that the default instantiation satisfies the sans-IO Protocol
// concept.  Clang evaluates the requires-clauses with an incomplete class, so
// the check must be outside the class body.  Other instantiations are checked
// at use site (e.g. in the tests).
static_assert(byoio::core::Protocol<TurnClient<byoio::crypto::OpenSSLCrypto>, RawDatagram,
                                    TurnClientCmd, TurnClientSignal>);

}  // namespace byoio::turn

// The definitions of the private members declared above, one header per
// concern. They need the class to be complete, so they cannot go with the
// other includes at the top; include this header, not them.
#include "byoio/turn/detail/client_requests.hpp"
#include "byoio/turn/detail/client_responses.hpp"
#include "byoio/turn/detail/client_timers.hpp"
