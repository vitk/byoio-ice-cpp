// byoio::ice — ICE candidate model (RFC 8445 §5.1).
//
// A Candidate is a transport address that is a potential point of contact
// for receiving data, together with the metadata ICE needs to prioritize,
// pair, and group it: its type, its base (the local address it was derived
// from), an optional related address (populated for reflexive/relayed
// candidates per RFC 8839 §5.1's raddr/rport), its component id, its
// RFC 8445 §5.1.1.3 foundation, and its RFC 8445 §5.1.2.1 priority.
//
// This header is pure data + arithmetic: no sockets, no STUN/TURN, no
// gathering. Gathering (turning a local interface into a host Candidate, a
// StunClientTransaction result into a srflx Candidate, a TurnClient
// allocation into a relay Candidate) is `CandidateGatherer`'s job
// (gather.hpp).
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>

#include "byoio/core/transport_address.hpp"

namespace byoio::ice {

using byoio::core::TransportAddress;

// RFC 8445 §5.1.1: the four candidate types a full ICE implementation uses.
enum class CandidateType : std::uint8_t {
    Host,             // directly bound to a local interface
    ServerReflexive,  // learned from a STUN Binding response (srflx)
    PeerReflexive,    // learned from an unexpected connectivity check (prflx)
    Relay,            // allocated on a TURN server
};

// RFC 8445 §5.1.2.2 RECOMMENDED type preferences (range 0-126; higher wins
// when candidates of different types are compared).
[[nodiscard]] constexpr std::uint32_t type_preference(CandidateType t) noexcept {
    switch (t) {
        case CandidateType::Host:
            return 126;
        case CandidateType::PeerReflexive:
            return 110;
        case CandidateType::ServerReflexive:
            return 100;
        case CandidateType::Relay:
            return 0;
    }
    return 0;
}

// Component ids by media convention (ICE itself is component-agnostic;
// RFC 8445 just requires a consistent numbering scheme across the session).
inline constexpr std::uint16_t kComponentRtp = 1;
inline constexpr std::uint16_t kComponentRtcp = 2;

// RFC 8445 §5.1.2: each candidate's priority "MUST be a positive integer
// between 1 and (2**31 - 1)". compute_priority() stays below it; the SDP
// parser refuses a candidate line whose priority is outside the range.
inline constexpr std::uint32_t kMaxCandidatePriority = 0x7FFFFFFFu;

// RFC 8445 §5.1.2.1 "Recommended Formula":
//   priority = (2^24)*(type preference) + (2^8)*(local preference)
//              + (2^0)*(256 - component ID)
// `local_preference` (0-65535) breaks ties among same-type candidates (e.g.
// multihomed interfaces, or IPv6-over-IPv4 ordering per RFC 8421 §4). RFC 8445
// §5.1.2.2: "When there is only a single IP address, this value SHOULD be set
// to 65535." `component_id` is expected to be in [1, 256].
[[nodiscard]] constexpr std::uint32_t compute_priority(CandidateType type,
                                                       std::uint16_t local_preference,
                                                       std::uint16_t component_id) noexcept {
    const std::uint32_t type_pref = type_preference(type);
    const std::uint32_t comp = component_id > 256 ? 256u : static_cast<std::uint32_t>(component_id);
    return (type_pref << 24) + (static_cast<std::uint32_t>(local_preference) << 8) + (256u - comp);
}

// The formula's largest value -- host candidate, local preference 65535,
// component 1 -- is inside the range.
static_assert(compute_priority(CandidateType::Host, 65535, 1) <= kMaxCandidatePriority);

// RFC 8445 §5.1.1: one candidate. `base` is the local address the candidate
// was derived from (itself, for a host candidate; the local socket used to
// reach the STUN/TURN server, for srflx/relay). `related_address` is the
// RFC 8839 §5.1 raddr/rport: equal to `base` for srflx/prflx candidates, the
// client's externally observed address for relay candidates, and unset for
// host candidates.
struct Candidate {
    CandidateType type{CandidateType::Host};
    TransportAddress address;
    TransportAddress base;
    std::optional<TransportAddress> related_address;
    std::uint16_t component = kComponentRtp;
    std::string foundation;  // RFC 8445 §5.1.1.3; ABNF 1*32ice-char (RFC 8839 §5.1)
    std::uint32_t priority = 0;
    // mDNS-obfuscated host candidates (mDNS candidates draft §3.1.1; see
    // mdns.hpp): when set, SDP formatting
    // (sdp_candidate.hpp's format_candidate_attribute()) writes this
    // "<uuid>.local" name in place of `address`'s literal IP, hiding the
    // real host address from the signaling channel. `address`/`base` still
    // hold the real address for local use (pairing, sending checks from);
    // only the wire representation is obfuscated. For a *remote* candidate
    // parsed from an unresolved ".local" name (parse_candidate_attribute()
    // with mDNS parsing enabled), the IP part of `address`/`base` is left
    // as an all-zero sentinel, with the advertised port, until the
    // application resolves this name via an MdnsResolver (mdns.hpp) and
    // fills in the real address itself -- IceAgent never sees an unresolved
    // candidate.
    std::optional<std::string> mdns_name;

    bool operator==(const Candidate&) const = default;
};

// ---- Foundations (RFC 8445 §5.1.1.3) ----
//
// "Two candidates have the same foundation when all of the following are
// true: [...] They have the same type [...]. Their bases have the same IP
// address (the ports can be different). [...] For reflexive and relayed
// candidates, the STUN or TURN servers used to obtain them have the same IP
// address [...]. They were obtained using the same transport protocol (TCP,
// UDP)." (This project only gathers UDP candidates, so protocol is not part
// of the key below; add it if TCP candidates are ever supported.)
//
// FoundationTable hands out a stable foundation string for each unique
// (type, base, server) key seen so far during gathering, so equivalent
// candidates reuse the same foundation instead of minting a new one — which
// is what the frozen algorithm (RFC 8445 §6.1.4) depends on to unfreeze
// same-foundation pairs together once one of them succeeds.
class FoundationTable {
public:
    // `server` is the STUN/TURN server address used to obtain a srflx/relay
    // candidate; pass std::nullopt for host candidates (no server involved).
    [[nodiscard]] std::string assign(CandidateType type, const TransportAddress& base,
                                     std::optional<TransportAddress> server) {
        auto base_ip = base;
        base_ip.port = 0;
        if (server) server->port = 0;
        if (type == CandidateType::Host) server.reset();
        Key key{type, base_ip, server};
        auto it = ids_.find(key);
        if (it != ids_.end()) return it->second;
        std::string id = std::to_string(next_id_++);
        ids_.emplace(key, id);
        return id;
    }

private:
    struct Key {
        CandidateType type;
        TransportAddress base;
        std::optional<TransportAddress> server;
        bool operator==(const Key&) const = default;
    };
    struct KeyHash {
        [[nodiscard]] std::size_t operator()(const Key& k) const noexcept {
            // Family gives a coarse hash at gathering scale (dozens of
            // candidates, not millions); operator== still discriminates
            // exactly, so a coarse hash only costs extra probes, never
            // correctness.
            std::size_t h = std::hash<int>{}(static_cast<int>(k.type));
            h = h * 31 + addr_hash(k.base);
            if (k.server) h = h * 31 + addr_hash(*k.server);
            return h;
        }
        [[nodiscard]] static std::size_t addr_hash(const TransportAddress& a) noexcept {
            return (static_cast<std::size_t>(a.family) << 16) ^ a.port;
        }
    };

    std::unordered_map<Key, std::string, KeyHash> ids_;
    unsigned next_id_ = 1;
};

}  // namespace byoio::ice
