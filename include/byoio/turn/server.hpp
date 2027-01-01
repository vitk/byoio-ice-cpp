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
// is the one long-term check both servers run, byoio::stun::authenticate_
// term_request() in byoio/stun/auth.hpp, which verifies and signs the
// serialized bytes.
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
using byoio::stun::add_fingerprint;
// The three integrity helpers among the lines below (add_message_integrity and
// the two verify_message_integrity ones) are exported for a consumer that
// includes this header alone, as fuzz/turn_server_stateful_fuzz.cpp does. The
// library itself names them through byoio::stun, so they look like dead code to
// a search of the tree: tests/turn_server_names.cpp names them.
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
    // AllocateRelaySocket: the request asked for an even relayed port (RFC
    // 8656 §7.2, EVEN-PORT with R = 0). One the adapter binds odd is released
    // and the request refused with 508.
    bool even_port = false;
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
            return handle_indication(r.value(), sp, dg.from);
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
    // unknown comprehension-required attribute per the RFC), and the 420
    // lists DONT-FRAGMENT in UNKNOWN-ATTRIBUTES.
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
        // RFC 8489 §9.2.4: the deferred response carries MESSAGE-INTEGRITY-SHA256
        // when the request named a password algorithm, MESSAGE-INTEGRITY when
        // it named neither.
        bool response_sha256 = false;
        bool even_port = false;  // the action asked the adapter for an even port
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
    // Not noexcept: the provider may throw from random_bytes, and the relay
    // paths that call this are not noexcept either, so that exception
    // reaches the application. Declared noexcept it terminated the process.
    TxnId new_txn() {
        // Transaction ids for server-originated Data indications: random per
        // RFC 8489 §5 ("MUST be uniformly and randomly chosen ... and MUST be
        // cryptographically random"), not the old predictable 1,2,3... sequence
        // (harmless functionally, but trivially distinguishable and never
        // colliding-proof).
        return byoio::stun::random_txn_id(crypto_);
    }

    void emit_action(ServerAction a) { actions_.push_back(std::move(a)); }

    // Build a ServerAction with all fields initialized.  Positional aggregate
    // init with every field present avoids -Wmissing-field-initializers (-Wextra).
    static ServerAction act(ServerAction::Kind k, TransportAddress client = {},
                            TransportAddress relayed = {}, TransportAddress peer = {},
                            std::uint16_t channel = 0, std::uint8_t family = 0, Bytes data = {},
                            std::uint32_t lifetime = 0, bool df = false,
                            std::uint32_t operation = 0, bool even_port = false) {
        return {k,        client, relayed,   peer,     channel, family, std::move(data),
                lifetime, df,     operation, even_port};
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
    static TurnAttr make_unknown_attributes(std::vector<std::uint16_t> types) {
        byoio::stun::AttrValue av(std::in_place_type<byoio::stun::UnknownAttrs>,
                                  byoio::stun::UnknownAttrs{std::move(types)});
        return TurnAttr{byoio::stun::kAttrUnknownAttributes, TurnAttrValue{std::move(av)}};
    }

    // What a 420 is about: the unknown comprehension-required attributes
    // of RFC 8489 §6.3.1, and DONT-FRAGMENT on a server that cannot send
    // with the DF bit set, which RFC 8656 §7.2 step 4 has the server treat
    // as an unknown comprehension-required attribute. The request scan and
    // the 420's UNKNOWN-ATTRIBUTES list both ask this one function, so the
    // list cannot name something the scan let through, or miss what it
    // rejected.
    bool attr_unsupported(std::uint16_t type) const noexcept {
        return (attr_comprehension_required(type) && !is_known_attr(type)) ||
               (type == kAttrDontFragment && !df_supported_);
    }

    static bool is_known_attr(std::uint16_t type) noexcept {
        // Shared RFC 8489 + RFC 8445 table (see byoio/stun/attr.hpp) plus the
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
                                         ByteSpan raw);

    // ---- TURN method handlers ----

    // Allocate (RFC 8656 §7).  The relayed address is not known until the
    // adapter binds a relay socket, so the success response is deferred:
    // we emit AllocateRelaySocket and stash a PendingAllocate; the response is
    // sent from handle_relay_bound().  Retransmissions are suppressed via
    // in_flight_ until then, and cached afterwards.
    std::uint32_t desired_lifetime(const TurnMessage& req, bool allow_delete) const;

    result<void, Error> handle_allocate(const TurnMessage& req, TransportAddress src,
                                        std::optional<Bytes> request_key, bool response_sha256);

    result<void, Error> handle_refresh(const TurnMessage& req, TransportAddress src);

    result<void, Error> handle_create_permission(const TurnMessage& req, TransportAddress src);

    result<void, Error> handle_channel_bind(const TurnMessage& req, TransportAddress src);

    // Send indication (client -> peer).  Indications get no response.  `raw` is
    // the datagram the indication was decoded from: what it carries that no
    // layer understands is read there (RFC 8489 §6.3.2).
    result<void, Error> handle_indication(const TurnMessage& ind, ByteSpan raw,
                                          TransportAddress src);

    // ChannelData from the client (client -> peer via a bound channel).
    result<void, Error> handle_channel_data(TransportAddress src, ByteSpan sp);

    // ---- relay event handlers ----

    result<void, Error> handle_relay_bound(TransportAddress client, TransportAddress relayed,
                                           std::uint32_t operation);

    result<void, Error> handle_relay_error(TransportAddress client, std::uint32_t operation);

    // The 508 that ends a pending Allocate the adapter could not satisfy: it
    // reported no socket, or one on an odd port where the request asked for
    // an even one (RFC 8656 §7.2). The pending entry is gone before this.
    result<void, Error> refuse_pending(TransportAddress client, const PendingAllocate& pa);

    result<void, Error> handle_peer_datagram(TransportAddress relayed, TransportAddress peer,
                                             Bytes data);

    result<void, Error> handle_peer_icmp(TransportAddress relayed, TransportAddress peer,
                                         Icmp icmp);

    // ---- timers ----

    void expire_cache(TimePoint now);

    // A pending Allocate whose relay-bind result never arrived is failed
    // with 508 after pending_allocate_ttl_: without this the entry would
    // 437-lock the client's 5-tuple, silently swallow retransmissions and
    // count against the allocation quota forever.
    result<void, Error> expire_pending_allocates(TimePoint now);

    void expire_allocations(TimePoint now);

    // ---- response building ----

    result<void, Error> send_response(const TurnMessage& req, TransportAddress src,
                                      const TurnMessage& resp, bool sign = true);

    result<void, Error> finish_response(TransportAddress to, const TxnId& txn, bool had_integrity,
                                        const std::optional<std::string>& username,
                                        const std::optional<std::string>& realm,
                                        const TurnMessage& resp,
                                        const std::optional<Bytes>& request_key = std::nullopt,
                                        bool had_fingerprint = false,
                                        std::uint16_t request_algorithm = byoio::stun::kPwdAlgMd5,
                                        bool response_sha256 = false);

    result<void, Error> send_error(const TurnMessage& req, TransportAddress src, std::uint16_t code,
                                   std::string_view reason);

    // Extract the REALM from a request (or use the server's default).
    std::string realm_of(const TurnMessage& req) const;

    // The password algorithms a challenge lists (RFC 8489 §9.2.4); an agent
    // with no policy offers none.
    [[nodiscard]] std::vector<std::uint16_t> offered_algorithms() const {
        return creds_ ? byoio::stun::offered_password_algorithms(*creds_)
                      : std::vector<std::uint16_t>{};
    }
};

// Compile-time check that the default instantiation satisfies the sans-IO Protocol
// concept.  Clang evaluates the requires-clauses with an incomplete class, so the
// check must be outside the class body.
static_assert(byoio::core::Protocol<TurnServerAgent<byoio::crypto::OpenSSLCrypto>,
                                    TurnServerDatagram, std::monostate, TurnServerEvent>);

}  // namespace byoio::turn

// The definitions of the private members declared above, one header per
// concern. They need the class to be complete, so they cannot go with the
// other includes at the top; include this header, not them.
#include "byoio/turn/detail/server_handlers.hpp"
#include "byoio/turn/detail/server_relay.hpp"
#include "byoio/turn/detail/server_responses.hpp"
#include "byoio/turn/detail/server_timers.hpp"
