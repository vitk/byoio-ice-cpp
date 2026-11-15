// byoio::stun — STUN URI parsing and sans-IO DNS discovery (RFC 8489 §8 / RFC 7064).
//
// RFC 8489 §8 (via RFC 7064) defines the `stun:` and `stuns:` URI schemes for
// discovering a STUN server by hostname:
//
//   stun-uri  = "stun:"  host [ ":" port ]     (default port 3478, UDP)
//   stuns-uri = "stuns:" host [ ":" port ]     (default port 5349, TLS/TCP)
//
// The host may be a hostname, an IPv4 literal, or a bracketed IPv6 literal.
// The scheme is case-insensitive (RFC 3986 §3.1).
//
// DNS discovery (SRV _stun._udp / _stuns._tcp + A/AAAA) is *not* a protocol
// concern — it touches the network — so it stays out of the sans-IO core.  This
// header defines the interface: a `DnsResolver` concept the adapter satisfies
// and a `StunDiscovery` sans-IO Protocol that, given a URI, emits a
// `ResolveRequest` action for the adapter and yields the resolved
// `TransportAddress`es via `poll_read()`.  The adapter does the real resolution
// (getaddrinfo / SRV) and pushes the results back through `handle_read()`.
//
// Everything here is pure: no sockets, no DNS library, fully unit-testable with
// a fake resolver.
#pragma once

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "byoio/core/concepts.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/stun/retx.hpp"  // TimePoint/Clock used by StunDiscovery

namespace byoio::stun {

using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::result;
using byoio::core::TransportAddress;

// ---- STUN URI ----

struct StunUri {
    bool secure = false;  // stuns: (TLS) vs stun: (plain UDP)
    std::string host;
    std::uint16_t port = 0;

    bool operator==(const StunUri&) const = default;
};

// Default ports (RFC 7064 §3.1 / §3.2).
inline constexpr std::uint16_t kStunDefaultPort = 3478;
inline constexpr std::uint16_t kStunsDefaultPort = 5349;

// Parse a `stun:` / `stuns:` URI.  Returns an error on an unknown scheme, an
// empty host, a missing/malformed port, or trailing garbage.
inline result<StunUri, Error> parse_stun_uri(std::string_view s) {
    auto lower = [](char c) noexcept {
        return static_cast<char>(static_cast<unsigned char>(std::tolower(static_cast<int>(c))));
    };
    auto starts_with_ci = [&](std::string_view scheme) noexcept {
        if (s.size() < scheme.size()) return false;
        for (std::size_t i = 0; i < scheme.size(); ++i) {
            if (lower(s[i]) != scheme[i]) return false;
        }
        return true;
    };

    bool secure = false;
    std::size_t off = 0;
    if (starts_with_ci("stuns:")) {
        secure = true;
        off = 6;
    } else if (starts_with_ci("stun:")) {
        secure = false;
        off = 5;
    } else {
        return Error{ErrorCategory::Parse, 0, "not a stun:/stuns: URI"};
    }
    if (off >= s.size()) {
        return Error{ErrorCategory::Parse, 0, "URI host is empty"};
    }

    // host: bracketed IP-literal, or reg-name/IPv4 up to ':' (port) or end.
    // RFC 7064 STUN URIs carry no path/query/fragment, so a '/' after the host
    // is trailing garbage.
    std::string host;
    if (s[off] == '[') {
        // IPv6 literal: [ ... ] ; find the closing bracket.
        const std::size_t end = s.find(']', off + 1);
        if (end == std::string_view::npos) {
            return Error{ErrorCategory::Parse, 0, "unterminated IPv6 literal in URI"};
        }
        host = std::string(s.substr(off + 1, end - off - 1));
        off = end + 1;
    } else {
        const std::size_t colon = s.find(':', off);
        const std::size_t slash = s.find('/', off);
        std::size_t host_end = s.size();
        if (colon != std::string_view::npos && colon < host_end) host_end = colon;
        if (slash != std::string_view::npos && slash < host_end) host_end = slash;
        host = std::string(s.substr(off, host_end - off));
        off = host_end;
    }

    if (host.empty()) {
        return Error{ErrorCategory::Parse, 0, "URI host is empty"};
    }

    std::uint16_t port = secure ? kStunsDefaultPort : kStunDefaultPort;
    if (off < s.size() && s[off] == ':') {
        ++off;
        if (off >= s.size()) {
            return Error{ErrorCategory::Parse, 0, "URI port is empty"};
        }
        std::uint32_t p = 0;
        for (std::size_t i = off; i < s.size(); ++i) {
            const char c = s[i];
            if (c < '0' || c > '9') {
                return Error{ErrorCategory::Parse, 0, "URI port is not a number"};
            }
            p = p * 10 + static_cast<std::uint32_t>(c - '0');
            if (p > 65535) {
                return Error{ErrorCategory::Parse, 0, "URI port out of range"};
            }
        }
        port = static_cast<std::uint16_t>(p);
    } else if (off < s.size()) {
        // A '/' (or any non-port trailing char) after the host is invalid.
        return Error{ErrorCategory::Parse, 0, "unexpected trailing characters in URI"};
    }

    return StunUri{secure, std::move(host), port};
}

// ---- DNS resolver concept (the adapter satisfies this) ----
//
// The adapter owns the real resolution (getaddrinfo A/AAAA, optionally SRV
// _stun._udp / _stuns._tcp).  `resolve` returns the candidate server
// `TransportAddress`es for the URI, in preference order.  A sans-IO core
// never calls this directly; the StunDiscovery machine emits a ResolveRequest
// and the adapter calls resolve() then pushes the ResolveResult back.
template <class R>
concept DnsResolver = requires(R& r, const StunUri& uri) {
    { r.resolve(uri) } -> std::same_as<result<std::vector<TransportAddress>, Error>>;
};

// ---- sans-IO discovery machine ----
//
// Protocol<Rin=ResolveResult, Win=StunDiscoveryCmd, Ein=std::monostate,
//   Rout=Discovered, Wout=std::monostate, Eout=ResolveRequest, Error=Error,
//   Time=TimePoint>.
//
// Flow:
//   handle_write(Start{uri}) -> state=Resolving, stash uri
//   poll_event()             -> ResolveRequest{uri}   (adapter resolves)
//   handle_read(ResolveResult) -> state=Done, stash Discovered
//   poll_read()              -> Discovered{addresses}  (final result)
//
// No timers; poll_timeout() is always nullopt.

struct ResolveRequest {
    StunUri uri;
    bool operator==(const ResolveRequest&) const = default;
};

// Pushed back by the adapter after resolving the URI.  `addresses` may be empty
// (e.g. NXDOMAIN); carry the resolution error in `error` then.
struct ResolveResult {
    std::vector<TransportAddress> addresses;
    Error error;
};

struct StunDiscoveryCmd {
    enum class Kind { Start, Cancel } kind;
    StunUri uri;
};

struct Discovered {
    std::vector<TransportAddress> addresses;
    Error error;
};

class StunDiscovery {
public:
    using rin_type = ResolveResult;
    using win_type = StunDiscoveryCmd;
    using ein_type = std::monostate;
    using rout_type = Discovered;
    using wout_type = std::monostate;
    using eout_type = ResolveRequest;
    using error_type = Error;
    using time_type = TimePoint;

    StunDiscovery() = default;

    result<void, Error> handle_read(ResolveResult r) {
        if (state_ != State::Resolving) return {};
        discovered_ = Discovered{std::move(r.addresses), r.error};
        state_ = State::Done;
        return {};
    }

    result<void, Error> handle_write(StunDiscoveryCmd cmd) {
        switch (cmd.kind) {
            case StunDiscoveryCmd::Kind::Start:
                if (state_ != State::Idle) {
                    return Error{ErrorCategory::Invalid, 0, "discovery already started"};
                }
                uri_ = std::move(cmd.uri);
                request_emitted_ = false;
                state_ = State::Resolving;
                return {};
            case StunDiscoveryCmd::Kind::Cancel:
                state_ = State::Idle;
                uri_ = {};
                discovered_.reset();
                request_emitted_ = false;
                return {};
        }
        return {};
    }

    result<void, Error> handle_event(std::monostate) { return {}; }
    result<void, Error> handle_timeout(TimePoint /*now*/) { return {}; }

    std::optional<ResolveRequest> poll_event() {
        if (state_ == State::Resolving && !request_emitted_) {
            request_emitted_ = true;
            return ResolveRequest{uri_};
        }
        return std::nullopt;
    }

    std::optional<Discovered> poll_read() {
        if (state_ == State::Done && discovered_) {
            auto d = std::move(*discovered_);
            discovered_.reset();
            return d;
        }
        return std::nullopt;
    }

    std::optional<std::monostate> poll_write() { return std::nullopt; }
    std::optional<TimePoint> poll_timeout() { return std::nullopt; }

    result<void, Error> close() {
        state_ = State::Idle;
        uri_ = {};
        discovered_.reset();
        request_emitted_ = false;
        return {};
    }

    [[nodiscard]] bool done() const noexcept { return state_ == State::Done; }

private:
    enum class State { Idle, Resolving, Done } state_{State::Idle};
    StunUri uri_;
    bool request_emitted_ = false;
    std::optional<Discovered> discovered_;
};

static_assert(
    byoio::core::Protocol<StunDiscovery, ResolveResult, StunDiscoveryCmd, std::monostate>);

}  // namespace byoio::stun
