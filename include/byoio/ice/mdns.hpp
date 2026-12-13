// byoio::ice — mDNS-obfuscated host candidates: adapter concepts + name
// generation, per the mDNS candidates draft (see below).
//
// Real host addresses can leak sensitive information (e.g. a VPN's private
// address, or simply an extra fingerprinting vector) when carried in
// plaintext SDP. RFC 8828 ("WebRTC IP Address Handling Requirements") asks
// for a way to withhold them but does not give one: "there is no currently
// defined mechanism", it says. In practice the mechanism is the
// Internet-Draft draft-ietf-mmusic-mdns-ice-candidates-03, "Using Multicast
// DNS to protect privacy when exposing ICE candidates" (December 2021). It
// expired in June 2022 without becoming an RFC, and it is what Chromium
// implements. Below, "the draft" is that document.
//
// The draft lets an agent publish a random "<uuid>.local" mDNS name for each
// host candidate (§3.1.1); a receiver on the same physical/virtual link that
// supports mDNS resolves it back to the real address itself (§3.2.1), while
// the signaling channel (and anyone relaying it) never sees the literal IP.
//
// Publishing that name (registering `<name>.local -> real address` so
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

#include <array>
#include <cctype>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <random>
#include <string>
#include <string_view>
#include <type_traits>

#include "byoio/core/error.hpp"
#include "byoio/core/ints.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/crypto_provider.hpp"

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

// ---- Name generation (the draft's §3.1.1, step 3) ----

namespace detail {

// A version 4 UUID (RFC 4122 §4.4) as its canonical lowercase string, made
// from 16 random bytes. That section has the version (0100) go in the four
// most significant bits of time_hi_and_version, which is the high nibble of
// octet 6, and the variant (10) in the two most significant bits of
// clock_seq_hi_and_reserved, which is the top of octet 8. Octet 7 is the low
// half of time_hi_and_version and stays random.
inline std::string uuid_v4_string(std::array<std::byte, 16> raw) {
    raw[6] = static_cast<std::byte>((std::to_integer<std::uint8_t>(raw[6]) & 0x0Fu) | 0x40u);
    raw[8] = static_cast<std::byte>((std::to_integer<std::uint8_t>(raw[8]) & 0x3Fu) | 0x80u);
    constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(36);
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out.push_back('-');
        const auto v = std::to_integer<std::uint8_t>(raw[i]);
        out.push_back(kHex[v >> 4]);
        out.push_back(kHex[v & 0xFu]);
    }
    return out;
}

}  // namespace detail

// Generates a random "<uuid>.local" name using the supplied RNG. The mDNS
// candidates draft (draft-ietf-mmusic-mdns-ice-candidates-03) says, §3.1.1
// step 3: "The unique name MUST consist of a version 4 UUID as defined in
// [RFC4122], followed by '.local'." This RNG overload exists so
// tests can seed it for reproducibility, and for callers that already hold a
// suitable generator. For security-relevant use prefer the CryptoProvider
// overload below: the draft's obfuscation is only as good as the name's
// unpredictability, and a seeded Mersenne Twister is trivially recovered
// from its output.
//
// Constrained to real uniform random bit generators so it cannot swallow a
// CryptoProvider argument: both overloads take one parameter, and without
// the constraint the non-const RNG& binding beat const CP& for a non-const
// provider. A type that models both is not taken here: the constraint keeps
// this overload from it, the provider's takes it, and its names come from
// its random_bytes.
template <class RNG>
    requires std::uniform_random_bit_generator<std::remove_cvref_t<RNG>> &&
             (!byoio::crypto::CryptoProvider<std::remove_cvref_t<RNG>>)
[[nodiscard]] std::string generate_mdns_name(RNG& rng) {
    std::uniform_int_distribution<std::uint64_t> dist;
    std::array<std::byte, 16> raw{};
    byoio::core::store_be64(byoio::core::as_u8(raw.data()), dist(rng));
    byoio::core::store_be64(byoio::core::as_u8(raw.data()) + 8, dist(rng));
    return detail::uuid_v4_string(raw) + ".local";
}

// Security-relevant overload: 128 bits straight from the provider's CSPRNG,
// formatted as the same "<uuid>.local". This replaces the former
// no-argument overload, which seeded a std::mt19937_64 from std::random_device
// -- a Twister's entire state is recoverable from 312 outputs, so one
// observed name would let an attacker predict every later name. No RNG is
// involved here, so there is nothing to recover.
template <class CP>
[[nodiscard]] inline std::string generate_mdns_name(const CP& crypto) {
    std::array<std::byte, 16> raw{};
    crypto.random_bytes(byoio::core::MutByteSpan{raw.data(), raw.size()});
    return detail::uuid_v4_string(raw) + ".local";
}

// True for a name the draft has resolved with mDNS (§3.2.1, step 1): it
// ends in ".local", case-insensitively, and contains no other dot. A value
// with more than one dot is processed as an ordinary candidate instead.
// Whether the name has the §3.1 UUID shape is not checked here: §3.2.2 has
// the *resolving* agent decline such names, and resolving is the
// application's job (see the file comment).
[[nodiscard]] inline bool has_mdns_suffix(std::string_view host) noexcept {
    constexpr std::string_view kSuffix = ".local";
    if (host.size() <= kSuffix.size()) return false;
    if (host.find('.') != host.size() - kSuffix.size()) return false;
    const auto tail = host.substr(host.size() - kSuffix.size());
    for (std::size_t i = 0; i < kSuffix.size(); ++i) {
        const char a = static_cast<char>(std::tolower(static_cast<unsigned char>(tail[i])));
        if (a != kSuffix[i]) return false;
    }
    return true;
}

}  // namespace byoio::ice
