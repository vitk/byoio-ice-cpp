// byoio::turn — TURN server agent state machine (RFC 8656).
//
// TurnServerAgent is a sans-IO Protocol that processes TURN requests
// (Allocate/Refresh/CreatePermission/ChannelBind) and indications (Send) for
// many 5-tuples, plus ChannelData from clients, and emits ServerAction relay
// actions for the adapter to execute (open relay sockets, sendto peers, free
// relay sockets, install/remove permissions, bind channels).  It enforces the
// RFC 8656 error codes (401/437/440/441/442/443/486/508), an allocation quota,
// and allocation/permission/channel expiry timers in core.  The adapter owns
// the real relay sockets and feeds results back as TurnServerEvents.
//
// Like the TURN client (and unlike a thin wrapper over StunServerAgent), this
// agent builds byoio::turn::TurnMessage directly and uses the TURN codec, so
// TURN-specific attributes (XOR-RELAYED-ADDRESS, LIFETIME, XOR-PEER-ADDRESS,
// DATA, CHANNEL-NUMBER, ICMP) are first-class.  Shared STUN attributes are held
// as a byoio::stun::AttrValue inside TurnAttrValue (delegation).  Authentication
// uses the codec-agnostic byoio::stun::verify_message_integrity /
// add_message_integrity helpers, which operate on the serialized bytes.
//
// No sockets: the adapter reads datagrams, calls handle_read(), feeds relay
// events via handle_event(), drives time via handle_timeout(), and drains
// poll_write() for response bytes and poll_read()/poll_event() for actions.
#pragma once

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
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
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/stun/nonce.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/stun/server.hpp"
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
using byoio::stun::add_fingerprint;
using byoio::stun::add_message_integrity;
using byoio::stun::attr_comprehension_required;
using byoio::stun::AttrValue;
using byoio::stun::Clock;
using byoio::stun::CredentialPolicy;
using byoio::stun::Duration;
using byoio::stun::ErrorCode;
using byoio::stun::kAttrErrorCode;
using byoio::stun::kAttrFingerprint;
using byoio::stun::kAttrMessageIntegrity;
using byoio::stun::kAttrMessageIntegritySha256;
using byoio::stun::kAttrNonce;
using byoio::stun::kAttrRealm;
using byoio::stun::kAttrUsername;
using byoio::stun::kAttrXorMappedAddress;
using byoio::stun::kMethodAllocate;
using byoio::stun::kMethodChannelBind;
using byoio::stun::kMethodCreatePermission;
using byoio::stun::kMethodData;
using byoio::stun::kMethodRefresh;
using byoio::stun::kMethodSend;
using byoio::stun::MsgClass;
using byoio::stun::TextAttr;
using byoio::stun::TimePoint;
using byoio::stun::TxnId;
using byoio::stun::verify_message_integrity;
using byoio::stun::verify_message_integrity_sha256;
using byoio::stun::XorMappedAddr;

// ---- Types pushed in by the adapter ----

// A datagram received from a client (on the TURN 5-tuple).
struct TurnServerDatagram {
    TransportAddress from;  // client's address (identifies the 5-tuple)
    Bytes data;
};

// A relay event from the adapter (peer data arrived at a relayed address,
// or a relay socket bind result/error).
struct TurnServerEvent {
    enum class Kind {
        PeerDatagram,      // a peer sent data to a relayed address
        PeerIcmp,          // an ICMP error was received for a relayed address
        RelaySocketBound,  // a relay socket was successfully bound
        RelaySocketError,  // a relay socket bind failed
    } kind;
    TransportAddress client;   // RelaySocketBound/Error: the pending client's addr
    TransportAddress relayed;  // the relayed transport address
    TransportAddress peer;     // PeerDatagram/PeerIcmp: the peer's address
    Bytes data;                // PeerDatagram: the peer's data
    Icmp icmp;                 // PeerIcmp: the ICMP details
    // RelaySocketBound/Error: the operation token copied from the
    // AllocateRelaySocket action (0 = untokenized/legacy). A callback whose
    // token no longer matches the pending allocate is stale and is
    // rejected -- a late completion for an expired request must not
    // complete (or fail) its successor on the same 5-tuple.
    std::uint32_t operation = 0;
};

// ---- Types pulled out by the adapter ----

// A relay action the adapter must execute.
struct ServerAction {
    enum class Kind {
        AllocateRelaySocket,  // bind a relay socket on the requested family
        FreeRelaySocket,      // close a relay socket (allocation deleted/expired)
        InstallPermission,    // allow a peer to send to the relayed address
        RemovePermission,     // drop a permission (expired)
        BindChannel,          // bind a channel number to a peer
        SendToPeer,           // relay data from client to a peer
        RefreshAllocation,    // allocation refreshed (new lifetime)
        AllocationExpired,    // allocation expired (emitted before FreeRelaySocket)
    } kind;
    TransportAddress client;      // the 5-tuple client addr
    TransportAddress relayed;     // the relayed transport address
    TransportAddress peer;        // InstallPermission/RemovePermission/BindChannel/SendToPeer
    std::uint16_t channel = 0;    // BindChannel
    std::uint8_t family = 0;      // AllocateRelaySocket: requested address family
    Bytes data;                   // SendToPeer
    std::uint32_t lifetime = 0;   // RefreshAllocation
    bool df = false;              // SendToPeer: send with the DF bit set (§11.2)
    std::uint32_t operation = 0;  // AllocateRelaySocket: correlation token
};

// Outbound response bytes to send to a client.
struct TurnServerOutbound {
    TransportAddress to;
    Bytes bytes;
};

// ---- The sans-IO TURN server agent ----
//
// Protocol<Rin=TurnServerDatagram, Win=std::monostate, Ein=TurnServerEvent,
//   Rout=ServerAction, Wout=TurnServerOutbound, Error=Error, Time=TimePoint>.
template <class CP = byoio::crypto::OpenSSLCrypto>
class TurnServerAgent {
public:
    using rin_type = TurnServerDatagram;
    using win_type = std::monostate;
    using ein_type = TurnServerEvent;
    using rout_type = ServerAction;
    using wout_type = TurnServerOutbound;
    using eout_type = ServerAction;
    using error_type = Error;
    using time_type = TimePoint;

    TurnServerAgent() = default;
    explicit TurnServerAgent(CredentialPolicy* creds, std::string realm = "example.org")
        : creds_(creds), default_realm_(std::move(realm)) {
        if (default_realm_.empty()) throw std::invalid_argument("empty authentication realm");
    }

    result<void, Error> handle_read(TurnServerDatagram dg) {
        const auto sp = to_span(dg.data);
        if (sp.empty()) return {};
        if (is_channel_data(sp)) return handle_channel_data(dg.from, sp);
        if (!byoio::stun::is_stun(sp)) return {};
        auto h = byoio::stun::decode_header(sp);
        if (!h) return {};  // malformed -> silently discard
        const auto& hdr = h.value();
        if (hdr.cls == MsgClass::Request) {
            // Retransmission idempotency: re-send a cached response (RFC 8489 §6.3.1).
            auto cit = txn_cache_.find({dg.from, hdr.txn_id});
            if (cit != txn_cache_.end()) {
                outbound_.push_back({dg.from, cit->second.response});
                return {};
            }
            // A deferred Allocate (relay socket pending): suppress retransmissions
            // until the adapter reports the bind result.
            if (in_flight_.count({dg.from, hdr.txn_id}) != 0) return {};
            auto r = byoio::turn::decode(sp);
            if (!r && hdr.method == kMethodAllocate) {
                // Preserve a malformed transport attribute for the method's 400 check,
                // while still decoding authentication and validating TLV framing.
                TurnMessage req;
                req.method = hdr.method;
                req.cls = hdr.cls;
                req.txn_id = hdr.txn_id;
                const auto parsed = byoio::stun::for_each_attr(
                    sp.subspan(byoio::core::kStunHeaderLen, hdr.body_len), hdr.txn_id,
                    [&](std::uint16_t type, ByteSpan value,
                        const TxnId& txn) -> result<void, Error> {
                        auto attr = decode_turn_attr_value(type, value, txn);
                        if (!attr) {
                            if (type != kAttrRequestedTransport) return attr.error();
                            req.attrs.push_back(
                                {type, TurnAttrValue{byoio::stun::AttrValue{byoio::stun::RawAttr{
                                           Bytes{value.begin(), value.end()}}}}});
                        } else {
                            req.attrs.push_back({type, std::move(attr.value())});
                        }
                        return {};
                    });
                if (parsed) return dispatch_request(req, dg.from, sp);
            }
            if (!r) return {};
            return dispatch_request(r.value(), dg.from, sp);
        }
        if (hdr.cls == MsgClass::Indication) {
            auto r = byoio::turn::decode(sp);
            if (!r) return {};
            return handle_indication(r.value(), dg.from);
        }
        return {};
    }

    result<void, Error> handle_write(std::monostate) { return {}; }

    result<void, Error> handle_event(TurnServerEvent ev) {
        switch (ev.kind) {
            case TurnServerEvent::Kind::RelaySocketBound:
                return handle_relay_bound(ev.client, ev.relayed, ev.operation);
            case TurnServerEvent::Kind::RelaySocketError:
                return handle_relay_error(ev.client, ev.operation);
            case TurnServerEvent::Kind::PeerDatagram:
                return handle_peer_datagram(ev.relayed, ev.peer, std::move(ev.data));
            case TurnServerEvent::Kind::PeerIcmp:
                return handle_peer_icmp(ev.relayed, ev.peer, ev.icmp);
        }
        return {};
    }

    result<void, Error> handle_timeout(TimePoint now) {
        now_ = now;
        expire_cache(now);
        expire_allocations(now);
        return expire_pending_allocates(now);
    }

    std::optional<TurnServerOutbound> poll_write() {
        if (!outbound_.empty()) {
            auto o = std::move(outbound_.front());
            outbound_.pop_front();
            return o;
        }
        return std::nullopt;
    }

    std::optional<ServerAction> poll_read() {
        if (!actions_.empty()) {
            auto a = std::move(actions_.front());
            actions_.pop_front();
            return a;
        }
        return std::nullopt;
    }
    std::optional<ServerAction> poll_event() { return poll_read(); }

    std::optional<TimePoint> poll_timeout() {
        std::optional<TimePoint> best;
        auto consider = [&](TimePoint t) {
            if (!best || t < *best) best = t;
        };
        for (const auto& [id, e] : txn_cache_) consider(e.expiry);
        for (const auto& [c, a] : allocations_) {
            consider(a.expiry);
            for (const auto& [p, pe] : a.permissions) consider(pe);
            for (const auto& [ch, cb] : a.channels) consider(cb.expiry);
        }
        for (const auto& [c, pa] : pending_allocates_)
            consider(pa.created_at + pending_allocate_ttl_);
        return best;
    }

    result<void, Error> close() { return {}; }

    // ---- configuration (for tests / deployment) ----
    void set_allocation_quota(std::uint32_t q) noexcept { allocation_quota_ = q; }

    // Retirements triggered by use-time checks (peer traffic, requests,
    // admission) rather than the timer sweep -- observability for the
    // seed-reachability gate.
    [[nodiscard]] unsigned use_time_retirement_count() const noexcept {
        return use_time_retirements;
    }

    // Defense in depth on top of the per-username quota (§7.2 step 10
    // concerns fairness; this concerns total server capacity).
    void set_global_allocation_limit(std::uint32_t limit) noexcept {
        global_allocation_limit_ = limit;
    }

    // RFC 8656 §7.2 step 4 / §11.2: whether this adapter can send UDP with
    // the DF bit set. Off by default: a plain sendto() adapter cannot honor
    // DONT-FRAGMENT, and silently fragmenting behind the client's back (the
    // old behavior) defeats the attribute's PMTU purpose. When off, an
    // Allocate carrying DONT-FRAGMENT is rejected with 420 (treated as an
    // unknown comprehension-required attribute per the RFC).
    void set_df_supported(bool supported) noexcept { df_supported_ = supported; }
    void set_supports_ipv6(bool v) noexcept { supports_ipv6_ = v; }
    void set_default_lifetime(std::uint32_t s) noexcept {
        default_lifetime_ = std::max(1u, s);
        maximum_lifetime_ = std::max(maximum_lifetime_, default_lifetime_);
    }
    void set_maximum_lifetime(std::uint32_t s) noexcept {
        maximum_lifetime_ = std::max(s, default_lifetime_);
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
    struct ChannelBinding {
        TransportAddress peer;
        TimePoint expiry;
    };
    struct Allocation {
        TransportAddress client;
        std::optional<std::string> username;
        TransportAddress relayed;
        std::uint32_t lifetime = 0;
        TimePoint expiry;
        std::map<TransportAddress, TimePoint> permissions;  // peer -> expiry
        std::map<std::uint16_t, ChannelBinding> channels;   // ch -> {peer, expiry}
    };
    struct PendingAllocate {
        TxnId txn_id;
        bool had_integrity = false;
        std::optional<std::string> username;
        std::optional<std::string> realm;
        std::optional<Bytes> request_key;
        std::uint8_t family = kFamilyIpv4;
        std::uint32_t lifetime = 600;
        TimePoint created_at{};
        std::uint32_t generation = 0;  // matches the emitted action's token
        bool had_fingerprint = false;  // echo FINGERPRINT on deferred responses
    };
    // If the adapter never reports the relay-bind result, the pending entry
    // (which 437-locks the 5-tuple, suppresses retransmissions via in_flight_
    // and counts against the quota) is expired with a 508 after one full
    // client retransmission window.
    static constexpr Duration pending_allocate_ttl_{std::chrono::seconds{40}};
    struct CacheEntry {
        Bytes response;
        TimePoint expiry;
    };

    CredentialPolicy* creds_ = nullptr;
    std::map<TransportAddress, Allocation> allocations_;
    // Retirements triggered by use-time checks (peer traffic, non-Allocate
    // requests, admission, quota) rather than the timer sweep; the
    // seed-reachability gate distinguishes the two so a corpus that only
    // ever sweeps cannot pass as use-time coverage.
    unsigned use_time_retirements = 0;
    // Declared BEFORE nonces_: the nonce validator seeds its secret from
    // this object in the member-init list, and members initialize in
    // declaration order.
    CP crypto_{};
    byoio::stun::ServerNonces<CP> nonces_{crypto_};  // default member init: never mis-ordered
    std::map<TransportAddress, PendingAllocate> pending_allocates_;
    std::set<std::pair<TransportAddress, TxnId>> in_flight_;
    // Size-capped retransmission cache (see finish_response).
    void cache_response(const std::pair<TransportAddress, TxnId>& key, CacheEntry entry) {
        if (txn_cache_.size() >= cache_capacity_) {
            for (auto it = txn_cache_.begin(); it != txn_cache_.end();) {
                it = now() >= it->second.expiry ? txn_cache_.erase(it) : std::next(it);
            }
            while (txn_cache_.size() >= cache_capacity_) {
                auto victim = txn_cache_.begin();
                for (auto it = txn_cache_.begin(); it != txn_cache_.end(); ++it) {
                    if (it->second.expiry < victim->second.expiry) victim = it;
                }
                txn_cache_.erase(victim);
            }
        }
        txn_cache_[key] = std::move(entry);
    }
    static constexpr std::size_t cache_capacity_ = 1024;

    // Live allocations + pending allocates attributed to one username (the
    // per-user bucket of the §7.2 quota; nullopt = anonymous).
    [[nodiscard]] std::size_t username_allocations(
        const std::optional<std::string>& username) const {
        std::size_t n = 0;
        for (const auto& [addr, alloc] : allocations_) {
            if (alloc.username == username && allocation_live(alloc, now())) ++n;
        }
        for (const auto& [addr, pa] : pending_allocates_) {
            if (pa.username == username) ++n;
        }
        return n;
    }

    std::map<std::pair<TransportAddress, TxnId>, CacheEntry> txn_cache_;
    std::deque<ServerAction> actions_;
    std::deque<TurnServerOutbound> outbound_;

    std::uint32_t allocation_quota_{1000};
    std::uint32_t global_allocation_limit_{10000};
    std::uint32_t relay_generation_{0};  // AllocateRelaySocket correlation tokens
    bool df_supported_ = false;
    bool supports_ipv6_{false};
    std::uint32_t default_lifetime_{600};
    std::uint32_t maximum_lifetime_{3600};
    std::uint32_t permission_lifetime_{300};
    std::uint32_t channel_lifetime_{600};
    std::string default_realm_{"example.org"};
    std::chrono::seconds cache_ttl_{40};

    TimePoint now_{seed_now()};  // last-seen time (handle_timeout advances)

    // ---- helpers ----
    TxnId new_txn() noexcept {
        // Transaction ids for server-originated Data indications: random per
        // RFC 8489 §6.2.2 ("SHOULD be cryptographically secure... uniform"),
        // not the old predictable 1,2,3... sequence (harmless functionally,
        // but trivially distinguishable and never colliding-proof).
        return byoio::stun::random_txn_id(crypto_);
    }

    void emit_action(ServerAction a) { actions_.push_back(std::move(a)); }

    // Build a ServerAction with all fields initialized.  Positional aggregate
    // init with every field present avoids -Wmissing-field-initializers (-Wextra).
    static ServerAction act(ServerAction::Kind k, TransportAddress client = {},
                            TransportAddress relayed = {}, TransportAddress peer = {},
                            std::uint16_t channel = 0, std::uint8_t family = 0, Bytes data = {},
                            std::uint32_t lifetime = 0, bool df = false,
                            std::uint32_t operation = 0) {
        return {k,      client,          relayed,  peer, channel,
                family, std::move(data), lifetime, df,   operation};
    }

    [[nodiscard]] bool supports_family(std::uint8_t f) const noexcept {
        return f == kFamilyIpv4 || (f == kFamilyIpv6 && supports_ipv6_);
    }

    static bool peer_family_mismatch(const TransportAddress& peer,
                                     const TransportAddress& relayed) noexcept {
        return peer.family != relayed.family;
    }

    // RFC 8656 §9: permissions are installed per peer *IP address*, independent
    // of port -- a permission for 203.0.113.5:1 also covers 203.0.113.5:2.
    // `Allocation::permissions` is therefore keyed by this port-zeroed form,
    // never the literal peer address a request/indication carried.
    static bool req_had_integrity(const TurnMessage& m) noexcept {
        for (const auto& a : m.attrs) {
            if (a.type == kAttrMessageIntegrity || a.type == kAttrMessageIntegritySha256) {
                return true;
            }
        }
        return false;
    }

    // Use-time allocation liveness: the allocation map is only swept on
    // timer drives, so a request or indication arriving between drives
    // must not act on (or resurrect) an expired allocation.
    [[nodiscard]] static bool allocation_live(const Allocation& alloc, TimePoint now) {
        return now < alloc.expiry;
    }

    // One-shot retirement, shared by the timer sweep and every use-time
    // check (client methods, peer datagrams, ICMP, admission, quota):
    // emits AllocationExpired + FreeRelaySocket exactly once and removes
    // the allocation, so an expired-but-unswept entry can neither forward,
    // block a fresh Allocate, nor count against a quota.
    std::map<TransportAddress, Allocation>::iterator retire_allocation(
        std::map<TransportAddress, Allocation>::iterator it, bool use_time = false) {
        if (use_time) ++use_time_retirements;  // observed by seed_reachability_turn
        emit_action(act(ServerAction::Kind::AllocationExpired, it->first, it->second.relayed));
        emit_action(act(ServerAction::Kind::FreeRelaySocket, it->first, it->second.relayed));
        return allocations_.erase(it);
    }

    [[nodiscard]] std::size_t live_allocation_count() const {
        std::size_t n = 0;
        for (const auto& [addr, alloc] : allocations_) {
            if (allocation_live(alloc, now())) ++n;
        }
        return n;
    }

    // Defense in depth: the permission map is only swept on timer drives;
    // comparing the expiry at use time keeps an adapter that delivers
    // datagrams between drives from being authorized by a permission
    // already past its deadline.
    [[nodiscard]] static bool permission_live(
        const std::map<TransportAddress, TimePoint>& permissions, const TransportAddress& key,
        TimePoint now) {
        auto it = permissions.find(key);
        return it != permissions.end() && now < it->second;
    }

    static bool req_had_fingerprint(const TurnMessage& m) noexcept {
        for (const auto& a : m.attrs) {
            if (a.type == kAttrFingerprint) return true;
        }
        return false;
    }

    static bool req_integrity_is_sha256(const TurnMessage& m) noexcept {
        for (const auto& a : m.attrs) {
            if (a.type == kAttrMessageIntegritySha256) return true;
        }
        return false;
    }

    static std::optional<std::string> text_attr(const TurnMessage& m, std::uint16_t type) {
        for (const auto& a : m.attrs) {
            if (a.type == type) {
                if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                    if (const auto* t = std::get_if<TextAttr>(sv)) return t->s;
                }
            }
        }
        return std::nullopt;
    }

    static TurnAttr make_xor_mapped(TransportAddress a) {
        AttrValue av(std::in_place_type<XorMappedAddr>, XorMappedAddr{a});
        return TurnAttr{kAttrXorMappedAddress, TurnAttrValue{std::move(av)}};
    }
    static TurnAttr make_error_code(std::uint16_t code, std::string reason) {
        AttrValue av(std::in_place_type<ErrorCode>, ErrorCode{code, std::move(reason)});
        return TurnAttr{kAttrErrorCode, TurnAttrValue{std::move(av)}};
    }
    static TurnAttr make_text(std::uint16_t type, std::string s) {
        AttrValue av(std::in_place_type<TextAttr>, TextAttr{std::move(s)});
        return TurnAttr{type, TurnAttrValue{std::move(av)}};
    }

    static bool is_known_attr(std::uint16_t type) noexcept {
        // Shared RFC 8489 + RFC 8445 table (see attr.hpp) plus the
        // comprehension-required TURN attributes (RFC 8656).
        if (byoio::stun::is_known_stun_attr(type)) return true;
        switch (type) {
            case kAttrChannelNumber:
            case kAttrLifetime:
            case kAttrXorPeerAddress:
            case kAttrData:
            case kAttrXorRelayedAddress:
            case kAttrRequestedAddressFamily:
            case kAttrEvenPort:
            case kAttrRequestedTransport:
            case kAttrDontFragment:
            case kAttrReservationToken:
            case kAttrConnectionId:
            case kAttrAdditionalAddressFamily:
            case kAttrAddressErrorCode:
            case kAttrIcmp:
                return true;
            default:
                return false;
        }
    }

    // ---- request dispatch ----
    result<void, Error> dispatch_request(const TurnMessage& req, TransportAddress src,
                                         ByteSpan raw) {
        std::optional<Bytes> authenticated_key;
        // Long-term authentication for request methods (RFC 8656 §2.2).
        if (creds_ != nullptr) {
            if (!req_had_integrity(req)) {
                return send_error(req, src, 401, "Unauthenticated");
            }
            auto username = text_attr(req, kAttrUsername);
            auto realm = text_attr(req, kAttrRealm);
            if (!username || !realm || !text_attr(req, kAttrNonce)) {
                return send_error(req, src, 400, "Bad Request");
            }
            if (*realm != default_realm_) return send_error(req, src, 401, "Unauthenticated");
            auto key = creds_->long_term_key(*username, default_realm_);
            if (!key) {
                return send_error(req, src, 401, "Unauthenticated");
            }
            // RFC 8489 §9.2.4 (inherited via RFC 8656 §5): verify using
            // MESSAGE-INTEGRITY-SHA256 when present, else MESSAGE-INTEGRITY --
            // previously this always checked SHA1 alone, so a request with a
            // valid SHA1 MAC but an *invalid* SHA256 one was wrongly accepted.
            const bool has_sha256 = req_integrity_is_sha256(req);
            auto v = has_sha256 ? verify_message_integrity_sha256(raw, to_span(*key), crypto_)
                                : verify_message_integrity(raw, to_span(*key), crypto_);
            if (!v || !v.value()) {
                return send_error(req, src, 401, "Unauthenticated");
            }
            const auto nonce = text_attr(req, kAttrNonce);
            if (!nonce || !nonces_.valid(*nonce, src, now(), crypto_))
                return send_error(req, src, 438, "Stale Nonce");
            authenticated_key = std::move(key);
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
        // unknown comprehension-required attribute (420) too.
        const auto attr_unsupported = [this](std::uint16_t type) {
            return (attr_comprehension_required(type) && !is_known_attr(type)) ||
                   (type == kAttrDontFragment && !df_supported_);
        };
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
                return handle_allocate(req, src, std::move(authenticated_key));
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

    // ---- TURN method handlers ----

    // Allocate (RFC 8656 §7).  The relayed address is not known until the
    // adapter binds a relay socket, so the success response is deferred:
    // we emit AllocateRelaySocket and stash a PendingAllocate; the response is
    // sent from handle_relay_bound().  Retransmissions are suppressed via
    // in_flight_ until then, and cached afterwards.
    std::uint32_t desired_lifetime(const TurnMessage& req, bool allow_delete) const {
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

    result<void, Error> handle_allocate(const TurnMessage& req, TransportAddress src,
                                        std::optional<Bytes> request_key) {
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
        // Relay actions cannot provision reservations, even ports or dual allocations.
        if (token || even || aaf) return send_error(req, src, 508, "Insufficient Capacity");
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
            return send_error(req, src, kErrAddressFamilyNotSupported,
                              "Address Family Not Supported");
        }
        // 486 Allocation Quota Reached. RFC 8656 §7.2 step 10: the server
        // "SHOULD define this allocation quota ... based on the username used
        // to authenticate the request and not on the client's transport
        // address" -- one heavy (or hostile) user must not exhaust the quota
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
        pa.lifetime = desired_lifetime(req, false);
        pa.created_at = now();
        pa.had_fingerprint = req_had_fingerprint(req);
        pa.generation = ++relay_generation_;
        pending_allocates_[src] = std::move(pa);
        in_flight_.insert({src, req.txn_id});
        emit_action(act(ServerAction::Kind::AllocateRelaySocket, src, {}, {}, 0, family, {}, 0,
                        false, pending_allocates_[src].generation));
        return {};
    }

    result<void, Error> handle_refresh(const TurnMessage& req, TransportAddress src) {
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
            emit_action(act(ServerAction::Kind::RefreshAllocation, src, it->second.relayed, {}, 0,
                            0, {}, lifetime));
        }
        send_response(req, src, resp);
        return {};
    }

    result<void, Error> handle_create_permission(const TurnMessage& req, TransportAddress src) {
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
        send_response(req, src, resp);
        return {};
    }

    result<void, Error> handle_channel_bind(const TurnMessage& req, TransportAddress src) {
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
            return send_error(req, src, kErrPeerAddressFamilyMismatch,
                              "Peer Address Family Mismatch");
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
        send_response(req, src, resp);
        return {};
    }

    // Send indication (client -> peer).  Indications get no response.
    result<void, Error> handle_indication(const TurnMessage& ind, TransportAddress src) {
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
        // Use-time permission check on the client->peer path too.
        if (!permission_live(it->second.permissions, permission_key(peer), now())) return {};
        // RFC 8656 §11.2: a Send indication carrying DONT-FRAGMENT is
        // silently discarded when the server cannot honor DF.
        if (df && !df_supported_) return {};
        // RFC 8656 §11.1: relay only if a permission is installed for the peer.
        if (it->second.permissions.count(permission_key(peer)) == 0) return {};
        emit_action(act(ServerAction::Kind::SendToPeer, src, it->second.relayed, peer, 0, 0,
                        std::move(data), 0, df));
        return {};
    }

    // ChannelData from the client (client -> peer via a bound channel).
    result<void, Error> handle_channel_data(TransportAddress src, ByteSpan sp) {
        auto it = allocations_.find(src);
        if (it == allocations_.end()) return {};
        if (!allocation_live(it->second, now())) return {};  // expired -> discard
        auto r = decode_channel_data(sp);
        if (!r) return {};
        const auto& cd = r.value();
        auto cit = it->second.channels.find(cd.channel);
        if (cit == it->second.channels.end()) return {};  // unbound channel -> discard
        if (now() >= cit->second.expiry) return {};       // expired binding -> discard
        emit_action(act(ServerAction::Kind::SendToPeer, src, it->second.relayed, cit->second.peer,
                        0, 0, cd.data));
        return {};
    }

    // ---- relay event handlers ----

    result<void, Error> handle_relay_bound(TransportAddress client, TransportAddress relayed,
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
                               pa.request_key, pa.had_fingerprint);
    }

    result<void, Error> handle_relay_error(TransportAddress client, std::uint32_t operation) {
        auto it = pending_allocates_.find(client);
        if (it == pending_allocates_.end()) return {};
        if (operation == 0 || it->second.generation != operation) return {};  // stale/untokenized
        PendingAllocate pa = std::move(it->second);
        pending_allocates_.erase(it);
        in_flight_.erase({client, pa.txn_id});
        // 508 Insufficient Capacity: could not bind a relay socket.
        TurnMessage resp;
        resp.method = kMethodAllocate;
        resp.cls = MsgClass::Error;
        resp.txn_id = pa.txn_id;
        resp.attrs.push_back(make_error_code(kErrInsufficientCapacity, "Insufficient Capacity"));
        return finish_response(client, pa.txn_id, pa.had_integrity, pa.username, pa.realm, resp,
                               pa.request_key, pa.had_fingerprint);
    }

    result<void, Error> handle_peer_datagram(TransportAddress relayed, TransportAddress peer,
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

    result<void, Error> handle_peer_icmp(TransportAddress relayed, TransportAddress peer,
                                         Icmp icmp) {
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

    static bool has_channel_for(const Allocation& alloc, const TransportAddress& peer) {
        for (const auto& [ch, binding] : alloc.channels) {
            if (binding.peer == peer) return true;
        }
        return false;
    }

    // ---- timers ----

    void expire_cache(TimePoint now) {
        for (auto it = txn_cache_.begin(); it != txn_cache_.end();) {
            if (now >= it->second.expiry) {
                it = txn_cache_.erase(it);
            } else {
                ++it;
            }
        }
    }

    // A pending Allocate whose relay-bind result never arrived is failed
    // with 508 after pending_allocate_ttl_: without this the entry would
    // 437-lock the client's 5-tuple, silently swallow retransmissions and
    // count against the allocation quota forever.
    result<void, Error> expire_pending_allocates(TimePoint now) {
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
            resp.attrs.push_back(
                make_error_code(kErrInsufficientCapacity, "Insufficient Capacity"));
            // Retire every due entry in one drive: returning after the
            // first left the rest due-but-alive for a tick each, with
            // poll_timeout() reporting a past deadline the whole time.
            if (auto r = finish_response(client, pa.txn_id, pa.had_integrity, pa.username, pa.realm,
                                         resp, pa.request_key, pa.had_fingerprint);
                !r) {
                return r;
            }
        }
        return {};
    }

    void expire_allocations(TimePoint now) {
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

    // ---- response building ----

    result<void, Error> send_response(const TurnMessage& req, TransportAddress src,
                                      const TurnMessage& resp, bool sign = true) {
        return finish_response(src, req.txn_id, sign && req_had_integrity(req),
                               text_attr(req, kAttrUsername), text_attr(req, kAttrRealm), resp,
                               std::nullopt, req_had_fingerprint(req));
    }

    result<void, Error> finish_response(TransportAddress to, const TxnId& txn, bool had_integrity,
                                        const std::optional<std::string>& username,
                                        const std::optional<std::string>& realm,
                                        const TurnMessage& resp,
                                        const std::optional<Bytes>& request_key = std::nullopt,
                                        bool had_fingerprint = false) {
        auto enc_r = byoio::turn::encode(resp);
        if (!enc_r) return enc_r.error();
        Bytes enc = std::move(enc_r.value());
        // RFC 8489 §9.2.4's final paragraph (inherited via RFC 8656 §5): a
        // response MUST use MESSAGE-INTEGRITY-SHA256 unless the request was
        // processed as though PASSWORD-ALGORITHM was MD5 (neither
        // PASSWORD-ALGORITHMS nor PASSWORD-ALGORITHM present) -- in which case
        // MESSAGE-INTEGRITY (SHA1) MUST be used instead. This server never
        // implements that negotiation, so every request falls into the latter
        // case: the response always signs with SHA1, regardless of which
        // algorithm authenticated the request (see dispatch_request()'s
        // separate verification-algorithm selection). The key is the
        // long-term ha1 for the request's username+realm; for
        // short-term/unauthenticated (no creds) we omit it.
        if (had_integrity && (request_key || creds_ != nullptr) && username && realm &&
            *realm == default_realm_) {
            auto key = request_key ? request_key : creds_->long_term_key(*username, default_realm_);
            if (key) (void)add_message_integrity(enc, to_span(*key), crypto_);
        }
        // RFC 8489 §7 (inherited via RFC 8656 §5): echo FINGERPRINT on the
        // response when the request used the extension, so fingerprinting
        // clients can verify responses per §6.3.
        if (had_fingerprint) (void)add_fingerprint(enc, crypto_);
        // RFC 8489 §6.3.1 (inherited via RFC 8656 §5): retransmission
        // caching "is inappropriate for any requests that are not
        // authenticated" -- but a *success* response reflects committed
        // server state and MUST replay for a retransmission (reprocessing
        // an Allocate retransmission would wrongly 437). So: success
        // responses always cache; error responses cache only when the
        // request was authenticated (an unsigned 401 challenge is cheap to
        // rebuild and is the spoof-flood vector). The cache is capped so a
        // flood of unique (source, txn) pairs cannot grow it without bound.
        if (had_integrity || resp.cls == MsgClass::Success) {
            cache_response({to, txn}, {enc, now() + cache_ttl_});
        }
        outbound_.push_back({to, std::move(enc)});
        return {};
    }

    result<void, Error> send_error(const TurnMessage& req, TransportAddress src, std::uint16_t code,
                                   std::string_view reason) {
        TurnMessage resp;
        resp.method = req.method;
        resp.cls = MsgClass::Error;
        resp.txn_id = req.txn_id;
        resp.attrs.push_back(make_error_code(code, std::string{reason}));
        if (code == 401 || code == 438) {
            // Unauthenticated: challenge with REALM + NONCE (RFC 8489 §9.2).
            resp.attrs.push_back(make_text(kAttrRealm, default_realm_));
            resp.attrs.push_back(make_text(kAttrNonce, nonces_.issue(src, now(), crypto_)));
        }
        send_response(req, src, resp, code != 401);
        return {};
    }

    // Extract the REALM from a request (or use the server's default).
    std::string realm_of(const TurnMessage& req) const {
        if (auto r = text_attr(req, kAttrRealm)) return *r;
        return default_realm_;
    }
};

// Compile-time check that the default instantiation satisfies the sans-IO Protocol
// concept.  Clang evaluates the requires-clauses with an incomplete class, so the
// check must be outside the class body.
static_assert(byoio::core::Protocol<TurnServerAgent<byoio::crypto::OpenSSLCrypto>,
                                    TurnServerDatagram, std::monostate, TurnServerEvent>);

}  // namespace byoio::turn
