// byoio::ice — ICE candidate gathering (RFC 8445 §5.1.1).
//
// CandidateGatherer turns local interfaces (M11a) and, starting in M11b,
// configured STUN/TURN servers into ICE Candidates. It composes the existing
// StunClientTransaction/TurnClient machinery rather than duplicating protocol
// logic; it does not itself touch a socket or the OS interface list -- that's
// the adapter's job via the InterfaceEnumerator concept below, following the
// exact same "sans-IO core emits a request event, adapter does the real I/O,
// pushes the result back" shape as StunDiscovery/DnsResolver
// (byoio/stun/uri.hpp).
//
// CandidateGatherer is deliberately decoupled from IceAgent: the application
// drains poll_read() and calls agent.handle_write(add_local_candidate(...))
// itself, the same way it already drives a resolved StunDiscovery result into
// whatever needs a server address. A trickle-enabled IceAgent
// (IceAgentConfig::trickle = true) is the natural pairing, since gathering
// produces candidates incrementally; the GatheredCandidate::Kind::Complete
// event tells the caller when to call IceAgent::local_candidates_done()
// (RFC 8838 §13).
//
// M11a scope: host candidates only, from an adapter-supplied interface list.
// Server-reflexive (StunClientTransaction) and relay (TurnClient) gathering
// land in M11b; mDNS-obfuscated host candidates (RFC 8828) land in M11c.
#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

#include "byoio/core/concepts.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/ice/candidate.hpp"
#include "byoio/stun/retx.hpp"  // TimePoint: shared clock type across stun/turn/ice

namespace byoio::ice {

using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::result;
using byoio::core::TransportAddress;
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

// RFC 8445 §4.1.1.1: 65535 is the RECOMMENDED local preference when there is
// only one interface/candidate of a given type -- the common gathering case.
inline constexpr std::uint16_t kDefaultLocalPreference = 65535;

// ---- Gatherer configuration ----

struct GatherConfig {
    std::uint16_t component = kComponentRtp;
    bool include_loopback = false;
    bool include_link_local = false;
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

// Emitted once, right after Start(), so the adapter knows to enumerate.
struct EnumerateInterfacesRequest {
    bool operator==(const EnumerateInterfacesRequest&) const = default;
};

// Pulled out via poll_read(): either a freshly gathered candidate, or the
// one-shot signal that every source (host today; STUN/TURN from M11b) has
// finished, so the caller knows it's safe to call
// IceAgent::local_candidates_done().
struct GatheredCandidate {
    enum class Kind { Candidate, Complete } kind;
    Candidate candidate{};  // valid when kind == Candidate
};

// Protocol<Rin=std::monostate (M11a; wire datagrams land in M11b),
//   Win=GatherCmd, Ein=std::monostate, Rout=GatheredCandidate,
//   Wout=std::monostate (M11a), Eout=EnumerateInterfacesRequest, Error=Error,
//   Time=TimePoint>.
class CandidateGatherer {
public:
    using rin_type = std::monostate;
    using win_type = GatherCmd;
    using ein_type = std::monostate;
    using rout_type = GatheredCandidate;
    using wout_type = std::monostate;
    using eout_type = EnumerateInterfacesRequest;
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
                return {};
            case GatherCmd::Kind::SuppliedInterfaces:
                if (state_ != State::EnumeratingInterfaces) {
                    return Error{ErrorCategory::Invalid, 0, "interfaces supplied out of order"};
                }
                on_interfaces(std::move(cmd.interfaces));
                return {};
            case GatherCmd::Kind::Cancel:
                state_ = State::Done;
                return {};
        }
        return {};
    }

    result<void, Error> handle_read(std::monostate) { return {}; }
    result<void, Error> handle_event(std::monostate) { return {}; }
    result<void, Error> handle_timeout(TimePoint /*now*/) { return {}; }

    std::optional<EnumerateInterfacesRequest> poll_event() {
        if (state_ == State::EnumeratingInterfaces && !request_emitted_) {
            request_emitted_ = true;
            return EnumerateInterfacesRequest{};
        }
        return std::nullopt;
    }
    std::optional<GatheredCandidate> poll_read() {
        if (results_.empty()) return std::nullopt;
        auto r = std::move(results_.front());
        results_.pop_front();
        return r;
    }
    std::optional<std::monostate> poll_write() { return std::nullopt; }
    std::optional<TimePoint> poll_timeout() { return std::nullopt; }

    result<void, Error> close() {
        state_ = State::Done;
        return {};
    }

    [[nodiscard]] bool done() const noexcept { return state_ == State::Done; }

private:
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
            results_.push_back(GatheredCandidate{GatheredCandidate::Kind::Candidate, std::move(c)});
        }
        // M11a: host candidates are the only source, so gathering is
        // complete as soon as the interface list has been processed.
        // M11b adds STUN/TURN sources that must also finish first.
        state_ = State::Done;
        results_.push_back(GatheredCandidate{GatheredCandidate::Kind::Complete, {}});
    }

    enum class State { Idle, EnumeratingInterfaces, Done } state_{State::Idle};
    GatherConfig cfg_;
    bool request_emitted_ = false;
    FoundationTable foundations_;
    std::deque<GatheredCandidate> results_;
};

static_assert(byoio::core::Protocol<CandidateGatherer, std::monostate, GatherCmd, std::monostate>);

}  // namespace byoio::ice
