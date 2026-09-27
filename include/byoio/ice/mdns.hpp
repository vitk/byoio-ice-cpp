// byoio::ice — RFC 8828 mDNS-obfuscated host candidates: adapter concepts +
// name generation.
//
// Real host addresses can leak sensitive information (e.g. a VPN's private
// address, or simply an extra fingerprinting vector) when carried in
// plaintext SDP. RFC 8828 lets an agent instead publish a random
// "<name>.local" mDNS name for each host candidate; a receiver on the same
// physical/virtual link that supports mDNS resolves it back to the real
// address itself, while the signaling channel (and anyone relaying it)
// never sees the literal IP.
//
// Publishing that name (registering "<name>.local -> real address" so
// on-link peers can resolve it) and resolving one (the receiving side
// turning a ".local" name from a remote candidate back into a usable
// address) both touch a real mDNS responder/multicast socket, so -- like
// STUN URI DNS resolution via StunDiscovery/DnsResolver (byoio/stun/uri.hpp)
// -- they are adapter concerns, not sans-IO core concerns. This header only
// defines the two adapter-satisfied concepts and a name generator.
// CandidateGatherer (gather.hpp) is the sans-IO caller that decides *when*
// to register a name (opt-in via GatherConfig::mdns) and emits a
// registration request for the adapter to fulfill; resolving a remote
// ".local" candidate is entirely the application's job, symmetric to how
// STUN URI hostname resolution is the application's job rather than baked
// into IceAgent -- add_remote_candidate() is only ever called with an
// already-resolved address.
#pragma once

#include <cctype>
#include <cstdint>
#include <cstdio>
#include <random>
#include <string>
#include <string_view>
#include <type_traits>

#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"

namespace byoio::ice {

using byoio::core::Error;
using byoio::core::result;
using byoio::core::TransportAddress;

// ---- Adapter-satisfied concepts (mirror DnsResolver's shape) ----

// Publishes an mDNS record advertising `name` (a "<uuid>.local" string) as
// resolving to `address`, so on-link peers can resolve it. Called once per
// local host candidate when CandidateGatherer's `mdns` config is set.
template <class R>
concept MdnsRegistrar = requires(R& r, const std::string& name, const TransportAddress& address) {
    { r.register_name(name, address) } -> std::same_as<result<void, Error>>;
};

// Resolves a "<uuid>.local" name (learned from a remote candidate's SDP
// string) to a real address via mDNS. Called by the application before
// calling IceAgent::add_remote_candidate() with the resolved address --
// IceAgent itself never sees an unresolved ".local" candidate.
template <class R>
concept MdnsResolver = requires(R& r, const std::string& name) {
    { r.resolve(name) } -> std::same_as<result<TransportAddress, Error>>;
};

// ---- Name generation (RFC 8828 §3.1) ----

// Generates a random "<32 hex chars>.local" name using the supplied RNG.
// Exposed with an explicit RNG parameter so tests can seed it for
// reproducibility; real callers should use the no-argument overload below,
// which seeds from std::random_device (predictable names would defeat the
// whole point of obfuscating the address).
template <class RNG>
[[nodiscard]] std::string generate_mdns_name(RNG& rng) {
    std::uniform_int_distribution<std::uint64_t> dist;
    const std::uint64_t hi = dist(rng);
    const std::uint64_t lo = dist(rng);
    char buf[33];
    std::snprintf(buf, sizeof(buf), "%016llx%016llx", static_cast<unsigned long long>(hi),
                  static_cast<unsigned long long>(lo));
    return std::string(buf, 32) + ".local";
}

[[nodiscard]] inline std::string generate_mdns_name() {
    std::random_device rd;
    std::mt19937_64 rng{(static_cast<std::uint64_t>(rd()) << 32) ^
                        static_cast<std::uint64_t>(rd())};
    return generate_mdns_name(rng);
}

// True for a case-insensitive ".local" suffix (RFC 8828 candidate names).
[[nodiscard]] inline bool has_mdns_suffix(std::string_view host) noexcept {
    constexpr std::string_view kSuffix = ".local";
    if (host.size() <= kSuffix.size()) return false;
    const auto tail = host.substr(host.size() - kSuffix.size());
    for (std::size_t i = 0; i < kSuffix.size(); ++i) {
        const char a = static_cast<char>(std::tolower(static_cast<unsigned char>(tail[i])));
        if (a != kSuffix[i]) return false;
    }
    return true;
}

}  // namespace byoio::ice
