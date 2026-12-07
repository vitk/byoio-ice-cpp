// byoio::netsim — NatBox: a configurable NAT modeled on RFC 4787's precise
// behavioral taxonomy (M12b).
//
// RFC 4787 treats a NAT's behavior as several independent axes rather than a
// single "NAT type" label:
//   * Mapping behavior (§4.1): whether the external (addr, port) a NAT
//     assigns to one internal (addr, port) is reused for every destination
//     (Endpoint-Independent), reused per destination IP (Address-Dependent),
//     or unique per destination (addr, port) pair (Address-and-Port-
//     Dependent, i.e. "symmetric").
//   * Filtering behavior (§5): independently, how permissive the NAT is
//     about *inbound* packets arriving at a mapping it already has --
//     Endpoint-Independent (anyone), Address-Dependent (only an IP the
//     internal host has sent to before), or Address-and-Port-Dependent
//     (only an exact (addr, port) the internal host has sent to before).
//   * Port assignment (§4.2.1), mapping refresh (§4.3), and hairpinning
//     (§6), each independently configurable too.
// The classic RFC 3489 names -- Full Cone, Restricted Cone, Port-Restricted
// Cone and Symmetric -- are specific (mapping, filtering) combinations, exposed
// below as presets -- but any combination is representable, including
// unusual real-world-observed ones RFC 4787 explicitly anticipates (e.g.
// symmetric mapping with endpoint-independent filtering).
//
// See README.md (this directory), `Finding: the precise symmetric-vs-
// symmetric mechanism`, for why the common explanation of the classic
// symmetric-vs-symmetric ICE failure -- that the peer's check arrives at a
// port with no mapping at all -- is imprecise, and what NatBox::peek_internal() /
// NatBox::permits() actually do about it, together with SimNetwork::send().
#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include "byoio/core/transport_address.hpp"
#include "byoio/netsim/detail/xorshift64.hpp"
#include "byoio/netsim/time.hpp"

namespace byoio::netsim {

using byoio::core::Ipv4;
using byoio::core::TransportAddress;

enum class MappingBehavior {
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
};

enum class FilteringBehavior {
    EndpointIndependent,
    AddressDependent,
    AddressAndPortDependent,
};

// RFC 4787 §4.2.1. PortOverloading is explicitly non-conformant (REQ-3: "A
// NAT MUST NOT have a 'Port assignment' behavior of 'Port overloading'") --
// modeled anyway so a test can demonstrate exactly why: it always assigns
// the *same* fixed external port regardless of which internal host is
// mapping through it, so a second internal host's mapping silently steals
// the first's port (last-writer-wins), and the first host's inbound traffic
// is misdirected to the second from that point on.
enum class PortAssignment {
    Preservation,
    NoPreservationSequential,
    NoPreservationRandom,
    PortOverloading,
};

// RFC 4787 §4.3: whether an inbound-only packet (no matching outbound
// traffic since) also refreshes a mapping's idle timer, or only outbound
// traffic does (the stricter, more common real-world default).
enum class MappingRefresh {
    OutboundOnly,
    OutboundAndInbound,
};

struct NatBoxConfig {
    MappingBehavior mapping = MappingBehavior::EndpointIndependent;
    FilteringBehavior filtering = FilteringBehavior::EndpointIndependent;
    PortAssignment port_assignment = PortAssignment::Preservation;
    MappingRefresh mapping_refresh = MappingRefresh::OutboundOnly;
    // RFC 4787 §6. When true, a packet addressed to one of this NAT's own
    // live external mappings loops back internally instead of being
    // forwarded out (and almost certainly dropped as unroutable); see
    // SimNetwork::send()'s hairpin-exclusion logic for how this is applied.
    bool hairpinning = true;
    // RFC 4787 §4.3 REQ-5: a NAT's mapping timer "MUST NOT expire in less than
    // two minutes" (unless REQ-5a applies). The simulator shortens it freely,
    // for fast tests that want to exercise expiry explicitly.
    Duration binding_timeout{std::chrono::minutes(2)};
    std::uint64_t rng_seed = 1;
};

namespace NatPresets {

// RFC 3489-style "Full Cone": one external mapping per internal endpoint,
// reused for any destination; any external peer may use it.
[[nodiscard]] inline NatBoxConfig full_cone() {
    NatBoxConfig cfg;
    cfg.mapping = MappingBehavior::EndpointIndependent;
    cfg.filtering = FilteringBehavior::EndpointIndependent;
    return cfg;
}

// "(Address) Restricted Cone": same reusable mapping, but only a peer IP the
// internal host has already sent to may reach it.
[[nodiscard]] inline NatBoxConfig restricted_cone() {
    NatBoxConfig cfg;
    cfg.mapping = MappingBehavior::EndpointIndependent;
    cfg.filtering = FilteringBehavior::AddressDependent;
    return cfg;
}

// "Port-Restricted Cone": same reusable mapping, but only the exact
// (addr, port) the internal host has already sent to may reach it.
[[nodiscard]] inline NatBoxConfig port_restricted_cone() {
    NatBoxConfig cfg;
    cfg.mapping = MappingBehavior::EndpointIndependent;
    cfg.filtering = FilteringBehavior::AddressAndPortDependent;
    return cfg;
}

// "Symmetric": a fresh external mapping per destination (addr, port), and
// only that exact destination may use it -- see README.md for precisely why
// this is the combination that breaks unassisted ICE.
[[nodiscard]] inline NatBoxConfig symmetric() {
    NatBoxConfig cfg;
    cfg.mapping = MappingBehavior::AddressAndPortDependent;
    cfg.filtering = FilteringBehavior::AddressAndPortDependent;
    return cfg;
}

}  // namespace NatPresets

// NatBox reuses network.hpp's byoio::netsim::detail::Xorshift64 directly
// (same namespace, already visible via the #include above) for its own
// port-assignment randomness -- no need to redeclare it here.
class NatBox {
public:
    NatBox(NatBoxConfig cfg, Ipv4 external_ip)
        : cfg_(cfg), external_ip_(external_ip), rng_(cfg.rng_seed) {}

    // Outbound: an internal endpoint at `internal` sends to `dest`. Creates a
    // fresh mapping or reuses an existing live one (per mapping_behavior),
    // refreshes its activity timestamp, records `dest` as a permitted peer
    // for future filtering decisions, and returns the external address the
    // destination will observe as this packet's source.
    [[nodiscard]] TransportAddress translate_outbound(const TransportAddress& internal,
                                                      const TransportAddress& dest, TimePoint now) {
        const Key key{internal, normalize_dest(dest)};
        auto it = mappings_.find(key);
        const bool live = it != mappings_.end() && !expired(it->second, now);
        if (!live) {
            if (it != mappings_.end()) by_external_.erase(it->second.external);  // stale: replace
            const TransportAddress external = assign_external(internal.port, now);
            it = mappings_.insert_or_assign(key, Mapping{internal, external, now, {}}).first;
            by_external_[it->second.external] = key;
        }
        it->second.last_activity = now;
        auto& permitted = it->second.permitted;
        if (std::find(permitted.begin(), permitted.end(), dest) == permitted.end()) {
            permitted.push_back(dest);
        }
        return it->second.external;
    }

    // Read-only mapping-table lookup by external address, used while
    // searching for a route: does *some* live mapping currently translate
    // `external` back to an internal address? Expired mappings are treated
    // as absent (not actively evicted here -- see the class comment in
    // network.hpp's SimNetwork for why lazy expiry is sufficient for a test
    // harness). Performs no filtering decision and no side effects.
    [[nodiscard]] std::optional<TransportAddress> peek_internal(const TransportAddress& external,
                                                                TimePoint now) const {
        auto bit = by_external_.find(external);
        if (bit == by_external_.end()) return std::nullopt;
        auto mit = mappings_.find(bit->second);
        if (mit == mappings_.end() || expired(mit->second, now)) return std::nullopt;
        return mit->second.internal;
    }

    // Pure filtering decision (RFC 4787 §5) for a packet addressed to one of
    // this NAT's external addresses, with apparent source `from`. Must only
    // be called once peek_internal() has already confirmed a live mapping
    // exists at `external` -- returns false (reject) if it doesn't.
    [[nodiscard]] bool permits(const TransportAddress& external, const TransportAddress& from,
                               TimePoint now) const {
        auto bit = by_external_.find(external);
        if (bit == by_external_.end()) return false;
        auto mit = mappings_.find(bit->second);
        // An expired mapping authorizes nothing -- the same rule
        // peek_internal() applies; without it a caller invoking permits()
        // first could be admitted by a dead mapping's filter table.
        if (mit == mappings_.end() || expired(mit->second, now)) return false;
        const auto& permitted = mit->second.permitted;
        switch (cfg_.filtering) {
            case FilteringBehavior::EndpointIndependent:
                return true;
            case FilteringBehavior::AddressDependent:
                return std::any_of(permitted.begin(), permitted.end(),
                                   [&](const auto& p) { return same_ip(p, from); });
            case FilteringBehavior::AddressAndPortDependent:
                return std::find(permitted.begin(), permitted.end(), from) != permitted.end();
        }
        return false;
    }

    // Commits the side effect of an *accepted* inbound packet: refreshes the
    // mapping's idle timer if (and only if) mapping_refresh is configured to
    // consider inbound traffic. Call only after permits() has returned true.
    void note_inbound_accepted(const TransportAddress& external, TimePoint now) {
        if (cfg_.mapping_refresh != MappingRefresh::OutboundAndInbound) return;
        auto bit = by_external_.find(external);
        if (bit == by_external_.end()) return;
        auto mit = mappings_.find(bit->second);
        if (mit != mappings_.end()) mit->second.last_activity = now;
    }

    [[nodiscard]] Ipv4 external_ip() const noexcept { return external_ip_; }
    [[nodiscard]] const NatBoxConfig& config() const noexcept { return cfg_; }

private:
    using Key = std::pair<TransportAddress, TransportAddress>;  // (internal, normalized dest)

    struct Mapping {
        TransportAddress internal;
        TransportAddress external;
        TimePoint last_activity;
        std::vector<TransportAddress> permitted;  // peers sent to, for filtering
    };

    [[nodiscard]] bool expired(const Mapping& m, TimePoint now) const {
        return now - m.last_activity >= cfg_.binding_timeout;
    }

    [[nodiscard]] static bool same_ip(const TransportAddress& a, const TransportAddress& b) {
        TransportAddress a2 = a;
        TransportAddress b2 = b;
        a2.port = 0;
        b2.port = 0;
        return a2 == b2;
    }

    [[nodiscard]] TransportAddress normalize_dest(const TransportAddress& dest) const {
        switch (cfg_.mapping) {
            case MappingBehavior::EndpointIndependent:
                return TransportAddress{};  // same sentinel key regardless of destination
            case MappingBehavior::AddressDependent: {
                TransportAddress d = dest;
                d.port = 0;
                return d;
            }
            case MappingBehavior::AddressAndPortDependent:
                return dest;
        }
        return dest;
    }

    [[nodiscard]] bool port_in_use(std::uint16_t port) const {
        return by_external_.count(TransportAddress::ipv4(external_ip_.octets, port)) != 0;
    }

    // Erase every mapping (and its by_external_ index entry) that is
    // currently expired. Called before assigning a fresh port so a
    // sustained-churn workload can reclaim capacity instead of exhausting the
    // ephemeral range with dead entries that are expired but were never
    // touched again at their exact (internal, dest) key (see
    // peek_internal()'s comment on lazy expiry).
    void reclaim_expired(TimePoint now) {
        for (auto it = mappings_.begin(); it != mappings_.end();) {
            if (expired(it->second, now)) {
                by_external_.erase(it->second.external);
                it = mappings_.erase(it);
            } else {
                ++it;
            }
        }
    }

    [[nodiscard]] TransportAddress assign_external(std::uint16_t internal_port, TimePoint now) {
        if (cfg_.port_assignment == PortAssignment::PortOverloading) {
            // Deliberately non-conformant: always the same port, so a second
            // mapping created here silently overwrites the by_external_
            // index entry for the first (see translate_outbound's
            // insert_or_assign) -- the REQ-3 demux ambiguity, reproduced.
            return TransportAddress::ipv4(external_ip_.octets, kOverloadPort);
        }
        reclaim_expired(now);
        if (cfg_.port_assignment == PortAssignment::Preservation && !port_in_use(internal_port)) {
            return TransportAddress::ipv4(external_ip_.octets, internal_port);
        }
        std::uint16_t port{};
        constexpr std::uint16_t kRangeLo = 49152u;  // RFC 6335 dynamic/private range
        // Inclusive of port 65535: the dynamic/private range is
        // [kRangeLo, 65535], i.e. 65535 - kRangeLo + 1 ports.
        constexpr std::uint32_t kRangeSize = 65535u - kRangeLo + 1u;
        for (std::uint32_t attempt = 0; attempt < kRangeSize; ++attempt) {
            if (cfg_.port_assignment == PortAssignment::NoPreservationRandom) {
                // Visit each candidate port in the range at most once: pick a
                // random starting offset and scan sequentially with
                // wraparound, rather than sampling with replacement (which
                // can report false exhaustion while free ports remain, since
                // repeats are possible well before every port has actually
                // been tried).
                if (attempt == 0) random_scan_offset_ = rng_.next() % kRangeSize;
                const std::uint32_t offset = (random_scan_offset_ + attempt) % kRangeSize;
                port = static_cast<std::uint16_t>(kRangeLo + offset);
            } else {
                port = next_port_++;
                if (next_port_ == 0) next_port_ = kRangeLo;  // wrap away from 0
            }
            if (!port_in_use(port)) return TransportAddress::ipv4(external_ip_.octets, port);
        }
        throw std::runtime_error(
            "NatBox::assign_external: ephemeral port range exhausted on this external IP");
    }

    static constexpr std::uint16_t kOverloadPort = 40000;

    NatBoxConfig cfg_;
    Ipv4 external_ip_;
    detail::Xorshift64 rng_;
    std::uint16_t next_port_ = 49152u;
    std::uint32_t random_scan_offset_ = 0;  // NoPreservationRandom: scan start, set per call
    std::map<Key, Mapping> mappings_;
    std::map<TransportAddress, Key> by_external_;
};

}  // namespace byoio::netsim
