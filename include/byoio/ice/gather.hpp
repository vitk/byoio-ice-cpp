// byoio::ice — ICE candidate gathering (RFC 8445 §5.1.1).
//
// CandidateGatherer turns local interfaces, and configured STUN/TURN
// servers, into ICE Candidates. It composes the existing
// StunClientTransaction/TurnClient machinery rather than duplicating protocol
// logic; it does not itself touch a socket or the OS interface list -- that's
// the adapter's job via the InterfaceEnumerator concept below, following the
// exact same "sans-IO core emits a request event, adapter does the real I/O,
// pushes the result back" shape as StunDiscovery/DnsResolver
// (byoio/stun/uri.hpp).
//
// See README.md (this directory), "Candidate gathering", for the full
// host/srflx/relay sourcing pipeline as a diagram, the IceAgent-decoupling
// rationale, and the mDNS (mDNS candidates draft) opt-in.
#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/concepts.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/candidate.hpp"
#include "byoio/ice/mdns.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/retx.hpp"  // TimePoint: shared clock type across stun/turn/ice
#include "byoio/turn/client.hpp"

namespace byoio::ice {

using byoio::core::Bytes;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::result;
using byoio::core::TransportAddress;
using byoio::stun::kDefaultRetxPolicy;
using byoio::stun::RetxPolicy;
using byoio::stun::TimePoint;

// ---- Interface enumeration (adapter-satisfied) ----
//
// The adapter owns the real enumeration (getifaddrs()/GetAdaptersAddresses());
// the sans-IO core never calls this directly. CandidateGatherer emits an
// EnumerateInterfacesRequest and the adapter calls enumerate() then pushes the
// result back via handle_write(supply_interfaces(...)).
struct InterfaceAddress {
    TransportAddress address;
    bool operator==(const InterfaceAddress&) const = default;
};

template <class R>
concept InterfaceEnumerator = requires(R& r) {
    { r.enumerate() } -> std::same_as<result<std::vector<InterfaceAddress>, Error>>;
};

// ---- Address filtering helpers ----
//
// Loopback/link-local interfaces are almost never useful ICE host candidates
// (a peer outside the host/subnet can't reach them); GatherConfig lets a
// caller opt back in for loopback-only test/dev setups.
[[nodiscard]] inline bool is_loopback(const TransportAddress& a) noexcept {
    if (a.family == byoio::core::Family::IPv4) {
        const auto* ip = std::get_if<byoio::core::Ipv4>(&a.ip);
        return ip != nullptr && ip->octets[0] == 127;
    }
    const auto* ip = std::get_if<byoio::core::Ipv6>(&a.ip);
    static constexpr std::array<std::uint8_t, 16> kLoopback{0, 0, 0, 0, 0, 0, 0, 0,
                                                            0, 0, 0, 0, 0, 0, 0, 1};
    return ip != nullptr && ip->octets == kLoopback;
}

[[nodiscard]] inline bool is_link_local(const TransportAddress& a) noexcept {
    if (a.family == byoio::core::Family::IPv4) {
        const auto* ip = std::get_if<byoio::core::Ipv4>(&a.ip);
        return ip != nullptr && ip->octets[0] == 169 && ip->octets[1] == 254;  // 169.254.0.0/16
    }
    const auto* ip = std::get_if<byoio::core::Ipv6>(&a.ip);
    return ip != nullptr && ip->octets[0] == 0xfe && (ip->octets[1] & 0xc0) == 0x80;  // fe80::/10
}

// RFC 8445 §5.1.2.2: "When there is only a single IP address, this value
// SHOULD be set to 65535" -- the local preference for the common case of one
// candidate of a given type.
inline constexpr std::uint16_t kDefaultLocalPreference = 65535;

// ---- Gatherer configuration ----

// A STUN server to query for a server-reflexive candidate per interface.
struct StunServerConfig {
    TransportAddress address;
    bool operator==(const StunServerConfig&) const = default;
};

// A TURN server to allocate a relay candidate from, per interface. Realm and
// nonce are learned automatically from the server's 401 challenge (see
// TurnClient::Credentials), so only username/password are needed here.
struct TurnServerConfig {
    TransportAddress address;
    std::string username;
    std::string password;
};

struct GatherConfig {
    std::uint16_t component = kComponentRtp;
    bool include_loopback = false;
    bool include_link_local = false;
    std::vector<StunServerConfig> stun_servers;
    std::vector<TurnServerConfig> turn_servers;
    // Applied to every internal StunClientTransaction/TurnClient Allocate;
    // override for a tighter/looser gathering deadline than the RFC 8489
    // §6.2.1 default (mainly useful for tests).
    RetxPolicy retx_policy = kDefaultRetxPolicy;
    // mDNS candidates draft §3.1: obfuscate each host candidate's address
    // behind a random "<uuid>.local" mDNS name (see mdns.hpp) instead of
    // exposing the literal address in SDP. The gatherer only assigns the
    // name and emits a RegisterMdnsName request for the adapter to publish;
    // resolving a *remote* ".local" candidate is the application's job (see
    // mdns.hpp).
    bool mdns = false;
};

// A datagram received from a STUN/TURN server, tagged with which local
// interface received it -- CandidateGatherer runs one check/allocation per
// (interface, server) pair and needs to know which local socket a response
// arrived on to demultiplex it (mirrors IceInboundDatagram's `local` field).
struct GatherInboundDatagram {
    TransportAddress local;
    TransportAddress from;
    Bytes data;
};

// An outbound datagram this gatherer wants sent, and which local
// interface/socket to send it from.
struct GatherOutboundDatagram {
    Bytes bytes;
    TransportAddress local;
    TransportAddress to;
};

// ---- Application/adapter commands ----

struct GatherCmd {
    enum class Kind {
        Start,               // begin gathering; triggers EnumerateInterfacesRequest
        SuppliedInterfaces,  // adapter's answer to EnumerateInterfacesRequest
        Cancel,
    } kind;
    std::vector<InterfaceAddress> interfaces;  // SuppliedInterfaces only
};
[[nodiscard]] inline GatherCmd start_gathering() {
    return {GatherCmd::Kind::Start, {}};
}
[[nodiscard]] inline GatherCmd supply_interfaces(std::vector<InterfaceAddress> ifaces) {
    return {GatherCmd::Kind::SuppliedInterfaces, std::move(ifaces)};
}
[[nodiscard]] inline GatherCmd cancel_gathering() {
    return {GatherCmd::Kind::Cancel, {}};
}

// Emitted via poll_event() for the adapter to fulfill: EnumerateInterfaces
// once, right after Start(); RegisterMdnsName once per host candidate when
// GatherConfig::mdns is set (mdns_name/mdns_address valid for that kind).
struct GatherRequest {
    enum class Kind { EnumerateInterfaces, RegisterMdnsName } kind;
    std::string mdns_name;          // RegisterMdnsName only
    TransportAddress mdns_address;  // RegisterMdnsName only: the real address
    bool operator==(const GatherRequest&) const = default;
};

// Pulled out via poll_read(): either a freshly gathered candidate, or the
// one-shot signal that every source (host today; STUN/TURN from M11b) has
// finished, so the caller knows it's safe to call
// IceAgent::local_candidates_done().
struct GatheredCandidate {
    enum class Kind { Candidate, Complete } kind;
    Candidate candidate{};  // valid when kind == Candidate
};

// Protocol<Rin=GatherInboundDatagram, Win=GatherCmd, Ein=std::monostate,
//   Rout=GatheredCandidate, Wout=GatherOutboundDatagram,
//   Eout=GatherRequest, Error=Error, Time=TimePoint>.
template <class CP = byoio::crypto::OpenSSLCrypto>
class CandidateGatherer {
public:
    using StunTxn = byoio::stun::StunClientTransaction<CP>;
    using TurnClientT = byoio::turn::TurnClient<CP>;

    // P3-3 handoff: after gathering, move the (interface, server)'s
    // TurnClient out so the application can keep driving that allocation
    // (permissions, channels, data) -- e.g. through ice::RelayBridge --
    // instead of the gatherer silently dropping its DataFromPeer events.
    // Returns nullopt if no such allocation exists, it already moved, or
    // its Allocate is still in flight: an unresolved slot must stay in the
    // gatherer's bookkeeping, or its eventual outcome would be nobody's
    // job and completion could be signaled over a slot that never resolved.
    // Call again after the allocation reports Allocated/Error.
    [[nodiscard]] std::optional<TurnClientT> release_turn_client(std::size_t iface_idx,
                                                                 std::size_t server_idx) {
        const Key key{iface_idx, server_idx};
        auto it = turn_allocs_.find(key);
        if (it == turn_allocs_.end()) return std::nullopt;
        if (turn_finished_.count(key) == 0) return std::nullopt;
        TurnClientT client = std::move(it->second);
        turn_allocs_.erase(it);
        return client;
    }

    using rin_type = GatherInboundDatagram;
    using win_type = GatherCmd;
    using ein_type = std::monostate;
    using rout_type = GatheredCandidate;
    using wout_type = GatherOutboundDatagram;
    using eout_type = GatherRequest;
    using error_type = Error;
    using time_type = TimePoint;

    explicit CandidateGatherer(GatherConfig cfg = {}) : cfg_(std::move(cfg)) {}

    result<void, Error> handle_write(GatherCmd cmd) {
        switch (cmd.kind) {
            case GatherCmd::Kind::Start:
                if (state_ != State::Idle) {
                    return Error{ErrorCategory::Invalid, 0, "gathering already started"};
                }
                state_ = State::EnumeratingInterfaces;
                requests_.push_back(
                    GatherRequest{GatherRequest::Kind::EnumerateInterfaces, {}, {}});
                return {};
            case GatherCmd::Kind::SuppliedInterfaces:
                if (state_ != State::EnumeratingInterfaces) {
                    return Error{ErrorCategory::Invalid, 0, "interfaces supplied out of order"};
                }
                // Arming time: the STUN checks and TURN allocations created
                // by on_interfaces() schedule from gather_now_ -- the
                // adapter's set_now() (per the README clock contract) has
                // already advanced it to real arrival time, so an
                // enumeration that took longer than the RTO still arms a
                // fresh deadline. (v0.6.0 armed from the construction-time
                // clock; v0.7.0 briefly read Clock::now() here, which broke
                // virtual-time operation by silently switching clock
                // domains mid-session.)
                on_interfaces(std::move(cmd.interfaces));
                return {};
            case GatherCmd::Kind::Cancel:
                cancel_all();
                state_ = State::Done;
                return {};
        }
        return {};
    }

    result<void, Error> handle_read(GatherInboundDatagram dg) {
        // One endpoint can host both STUN and TURN -- coturn does exactly
        // this on :3478 -- so deliver the datagram to *every* machine whose
        // (interface, server) matches and let transaction-id correlation
        // sort out ownership: each machine silently ignores responses for
        // transactions it did not create. The old first-match-return
        // routing starved TURN whenever both configurations shared an
        // endpoint.
        result<void, Error> out = {};
        bool matched = false;
        for (auto& [key, txn] : stun_checks_) {
            if (interfaces_[key.iface_idx] != dg.local) continue;
            if (cfg_.stun_servers[key.server_idx].address != dg.from) continue;
            matched = true;
            byoio::stun::RawDatagram inner{dg.from, dg.data};
            auto r = txn.handle_read(std::move(inner));
            drain_stun(key);
            if (!r) out = r;
        }
        for (auto& [key, txn] : turn_allocs_) {
            if (interfaces_[key.iface_idx] != dg.local) continue;
            if (cfg_.turn_servers[key.server_idx].address != dg.from) continue;
            matched = true;
            byoio::turn::RawDatagram inner{dg.from, dg.data};
            auto r = txn.handle_read(std::move(inner));
            drain_turn(key);
            if (!r) out = r;
        }
        if (matched) maybe_signal_complete();
        return out;
    }

    result<void, Error> handle_event(std::monostate) { return {}; }

    result<void, Error> handle_timeout(TimePoint now) {
        // Per-gatherer clock: the embedded STUN/TURN machines read
        // gather_now_ instead of the process-wide statics -- two gatherers
        // (or a gatherer next to an agent) no longer race on them.
        gather_now_ = now;
        for (auto& [key, txn] : stun_checks_) {
            (void)txn.handle_timeout(now);
            drain_stun(key);
        }
        for (auto& [key, txn] : turn_allocs_) {
            (void)txn.handle_timeout(now);
            drain_turn(key);
        }
        maybe_signal_complete();
        return {};
    }

    // The README clock contract for composite machines: adapters call this
    // before every input (reads included), like they do for the plain
    // STUN/TURN machines. Sets the gatherer's clock and propagates it to
    // every embedded STUN check and TURN client; never dispatches timeouts
    // or emits output. Virtual-time drivers anchor the gatherer wherever
    // their fake clock lives -- no hidden real-clock reads exist after
    // construction.
    void set_now(TimePoint t) {
        gather_now_ = t;
        for (auto& [key, txn] : stun_checks_) txn.set_now(t);
        for (auto& [key, txn] : turn_allocs_) txn.set_now(t);
    }

    std::optional<GatherRequest> poll_event() {
        if (requests_.empty()) return std::nullopt;
        auto r = std::move(requests_.front());
        requests_.pop_front();
        return r;
    }
    std::optional<GatheredCandidate> poll_read() {
        if (results_.empty()) return std::nullopt;
        auto r = std::move(results_.front());
        results_.pop_front();
        return r;
    }
    std::optional<GatherOutboundDatagram> poll_write() {
        if (outbound_.empty()) return std::nullopt;
        auto o = std::move(outbound_.front());
        outbound_.pop_front();
        return o;
    }
    std::optional<TimePoint> poll_timeout() {
        std::optional<TimePoint> best;
        for (auto& [key, txn] : stun_checks_) {
            auto t = txn.poll_timeout();
            if (t && (!best || *t < *best)) best = t;
        }
        for (auto& [key, txn] : turn_allocs_) {
            auto t = txn.poll_timeout();
            if (t && (!best || *t < *best)) best = t;
        }
        return best;
    }

    result<void, Error> close() {
        cancel_all();
        state_ = State::Done;
        return {};
    }

    [[nodiscard]] bool done() const noexcept { return state_ == State::Done; }

private:
    // Identifies one (interface, server) gathering attempt; `server_idx`
    // indexes into cfg_.stun_servers for stun_checks_ and cfg_.turn_servers
    // for turn_allocs_ (the two maps use independent server-index spaces).
    struct Key {
        std::size_t iface_idx = 0;
        std::size_t server_idx = 0;
        bool operator==(const Key&) const = default;
        bool operator<(const Key& o) const {
            if (iface_idx != o.iface_idx) return iface_idx < o.iface_idx;
            return server_idx < o.server_idx;
        }
    };

    void on_interfaces(std::vector<InterfaceAddress> ifaces) {
        for (auto& iface : ifaces) {
            if (!cfg_.include_loopback && is_loopback(iface.address)) continue;
            if (!cfg_.include_link_local && is_link_local(iface.address)) continue;
            Candidate c;
            c.type = CandidateType::Host;
            c.address = iface.address;
            c.base = iface.address;
            c.component = cfg_.component;
            c.foundation = foundations_.assign(CandidateType::Host, c.base, std::nullopt);
            c.priority = compute_priority(c.type, kDefaultLocalPreference, c.component);
            interfaces_.push_back(iface.address);
            if (cfg_.mdns) {
                std::string name = generate_mdns_name(crypto_);
                requests_.push_back(
                    GatherRequest{GatherRequest::Kind::RegisterMdnsName, name, c.address});
                c.mdns_name = std::move(name);
            }
            results_.push_back(GatheredCandidate{GatheredCandidate::Kind::Candidate, std::move(c)});
        }
        state_ = State::Gathering;
        start_stun_checks();
        start_turn_allocs();
        // Covers the case of zero configured servers (or zero interfaces):
        // nothing left to wait for, so signal completion right away.
        maybe_signal_complete();
    }

    void start_stun_checks() {
        for (std::size_t i = 0; i < interfaces_.size(); ++i) {
            for (std::size_t s = 0; s < cfg_.stun_servers.size(); ++s) {
                const Key key{i, s};
                byoio::stun::StunClientCmd cmd;
                cmd.server = cfg_.stun_servers[s].address;
                StunTxn txn{byoio::stun::StunClientCmd{}, cfg_.retx_policy, gather_now_};
                (void)txn.handle_write(cmd);
                stun_checks_.emplace(key, std::move(txn));
                drain_stun(key);
            }
        }
    }

    void start_turn_allocs() {
        for (std::size_t i = 0; i < interfaces_.size(); ++i) {
            for (std::size_t s = 0; s < cfg_.turn_servers.size(); ++s) {
                const Key key{i, s};
                const auto& server = cfg_.turn_servers[s];
                typename TurnClientT::Credentials creds{server.username, /*realm=*/"",
                                                        server.password, /*nonce=*/""};
                TurnClientT client{server.address, creds, cfg_.retx_policy, gather_now_};
                byoio::turn::TurnClientCmd cmd;
                cmd.kind = byoio::turn::TurnClientCmd::Kind::Allocate;
                (void)client.handle_write(cmd);
                turn_allocs_.emplace(key, std::move(client));
                drain_turn(key);
            }
        }
    }

    void drain_stun(const Key& key) {
        auto it = stun_checks_.find(key);
        if (it == stun_checks_.end()) return;
        while (auto out = it->second.poll_write()) {
            outbound_.push_back(GatherOutboundDatagram{out->bytes, interfaces_[key.iface_idx],
                                                       cfg_.stun_servers[key.server_idx].address});
        }
        while (auto ev = it->second.poll_read()) {
            // Only the first terminal event counts -- StunClientTransaction
            // is one-shot, but guard against acting twice regardless.
            if (!stun_finished_.insert(key).second) continue;
            if (ev->kind != byoio::stun::StunClientEvent::Kind::Success) continue;
            // RFC 8445 §5.1.3: "Frequently, a server-reflexive candidate
            // and a host candidate will be redundant" (no NAT between the
            // interface and the STUN server -- the mapping equals the base).
            // The redundant srflx candidate (lower priority than its host
            // twin) is eliminated here instead of being signaled and paired
            // remotely for nothing.
            if (ev->srflx == interfaces_[key.iface_idx]) continue;
            Candidate c;
            c.type = CandidateType::ServerReflexive;
            c.address = ev->srflx;
            c.base = interfaces_[key.iface_idx];
            c.related_address = c.base;
            c.component = cfg_.component;
            c.foundation = foundations_.assign(CandidateType::ServerReflexive, c.base,
                                               cfg_.stun_servers[key.server_idx].address);
            c.priority = compute_priority(c.type, kDefaultLocalPreference, c.component);
            results_.push_back(GatheredCandidate{GatheredCandidate::Kind::Candidate, std::move(c)});
        }
    }

    void drain_turn(const Key& key) {
        auto it = turn_allocs_.find(key);
        if (it == turn_allocs_.end()) return;
        while (auto out = it->second.poll_write()) {
            outbound_.push_back(GatherOutboundDatagram{out->bytes, interfaces_[key.iface_idx],
                                                       cfg_.turn_servers[key.server_idx].address});
        }
        while (auto ev = it->second.poll_read()) {
            if (ev->kind == byoio::turn::TurnClientEvent::Kind::Allocated) {
                if (!turn_finished_.insert(key).second) continue;
                Candidate c;
                c.type = CandidateType::Relay;
                c.address = ev->relayed;
                // RFC 8445 §4 ("Base"): a relay candidate is its own base. Keep the
                // physical TURN transport in the gatherer's interface key.
                c.base = c.address;
                c.related_address = ev->srflx;
                c.component = cfg_.component;
                c.foundation = foundations_.assign(CandidateType::Relay, c.base,
                                                   cfg_.turn_servers[key.server_idx].address);
                c.priority = compute_priority(c.type, kDefaultLocalPreference, c.component);
                results_.push_back(
                    GatheredCandidate{GatheredCandidate::Kind::Candidate, std::move(c)});
            } else if (ev->kind == byoio::turn::TurnClientEvent::Kind::Error) {
                // Covers both an outright Allocate failure and a 300 Try
                // Alternate -- gathering doesn't chase alternate servers,
                // to keep the (interface, server) key space simple.
                turn_finished_.insert(key);
            }
            // Other event kinds (AllocationRefreshed, PermissionOk, ...)
            // never occur here: gathering only ever issues Allocate.
        }
    }

    void maybe_signal_complete() {
        if (state_ != State::Gathering) return;
        // Per-key membership, not set sizes: a released allocation is
        // erased from turn_allocs_ but stays in turn_finished_, and size
        // comparison alone cannot tell that every *remaining* slot
        // resolved (the v0.6 draft could signal Complete over an
        // in-flight slot whose key happened to be swapped out).
        for (const auto& [key, txn] : stun_checks_) {
            if (stun_finished_.count(key) == 0) return;
        }
        for (const auto& [key, txn] : turn_allocs_) {
            if (turn_finished_.count(key) == 0) return;
        }
        state_ = State::Done;
        results_.push_back(GatheredCandidate{GatheredCandidate::Kind::Complete, {}});
    }

    void cancel_all() {
        for (auto& [key, txn] : stun_checks_) (void)txn.close();
        for (auto& [key, txn] : turn_allocs_) (void)txn.close();
        stun_checks_.clear();
        turn_allocs_.clear();
        stun_finished_.clear();
        turn_finished_.clear();
        // Cancellation is terminal like close(): previously queued
        // candidates, requests and datagrams must not remain observable.
        results_.clear();
        outbound_.clear();
        requests_.clear();
    }

    enum class State { Idle, EnumeratingInterfaces, Gathering, Done } state_{State::Idle};
    GatherConfig cfg_;
    // Randomness source for the mDNS obfuscation names (GatherConfig::mdns);
    // the embedded STUN/TURN machines are parameterized on the same CP.
    CP crypto_{};
    std::deque<GatherRequest> requests_;
    FoundationTable foundations_;
    std::vector<TransportAddress> interfaces_;  // post-filter interfaces, index-stable
    // Gatherer-owned clock pushed into the embedded STUN/TURN machines.
    TimePoint gather_now_{byoio::stun::Clock::now()};  // seeded: arming before the first
                                                       // handle_timeout is on the real clock
    std::map<Key, StunTxn> stun_checks_;
    std::map<Key, TurnClientT> turn_allocs_;
    std::set<Key> stun_finished_;
    std::set<Key> turn_finished_;
    std::deque<GatherOutboundDatagram> outbound_;
    std::deque<GatheredCandidate> results_;
};

static_assert(byoio::core::Protocol<CandidateGatherer<byoio::crypto::OpenSSLCrypto>,
                                    GatherInboundDatagram, GatherCmd, std::monostate>);

}  // namespace byoio::ice
