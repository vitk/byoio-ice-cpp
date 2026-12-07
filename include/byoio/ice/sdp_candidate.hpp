// byoio::ice — SDP "candidate" attribute parse/format (RFC 8839 §5.1).
//
// RFC 8445 candidates are exchanged out of band; RFC 8839 §5.1 defines the
// textual "candidate-attribute" syntax SDP uses to carry one candidate:
//
//   candidate-attribute = "candidate" ":" foundation SP component-id SP
//                          transport SP priority SP
//                          connection-address SP port SP
//                          "typ" SP cand-type
//                          [SP "raddr" SP connection-address]
//                          [SP "rport" SP port]
//                          *(SP extension-att-name SP extension-att-value)
//
//   e.g. candidate:1 1 UDP 2130706431 192.168.1.5 54321 typ host
//
// This header only converts between that string and byoio::ice::Candidate --
// no networking, no full SDP document parsing (no "m="/"c=" lines, no media
// sections). ice-ufrag/ice-pwd are separate bare-token SDP attributes, not
// part of the candidate line, so they need no dedicated parser here.
//
// Scope limits (documented, not silently guessed at):
//   * Only UDP candidates are represented (this library only gathers UDP);
//     a non-UDP `transport` token is a parse error.
//   * `connection-address` must be an IPv4 or IPv6 literal, or (opt-in via
//     parse_candidate_attribute's `allow_mdns` parameter) an mDNS name --
//     one that ends in ".local" and contains no other dot (the mDNS
//     candidates draft's §3.2.1, step 1) -- returned unresolved in
//     Candidate::mdns_name, with the IP part of `address`/`base` left as an
//     all-zero sentinel until the application resolves it (see mdns.hpp).
//     The port is real and is kept, so the candidate formats back with the
//     port it arrived with. Any other FQDN is rejected as unsupported, and
//     so is a name with more than one dot ("printer.example.local"): the
//     draft has it processed as an ordinary candidate, which here is a
//     non-literal. Whether the name has the §3.1 UUID shape is not
//     checked; §3.2.2 leaves that to the agent doing the resolving.
//   * `raddr` is always a literal. The draft sends the server-reflexive
//     candidate of an obfuscated host candidate with raddr "0.0.0.0"/"::"
//     and rport 9 (§3.1.2.2), and there is no unresolved form for a related
//     address: an mDNS name in raddr is rejected even when `allow_mdns` is
//     set.
//   * The IPv6 literal parser supports "::" compression but not an embedded
//     IPv4 tail (e.g. "::ffff:192.0.2.1") -- rare in practice for candidates.
//   * Unknown extension attributes (anything after `raddr`/`rport`) are
//     accepted and ignored, per the *(SP name SP value) grammar tail.
#pragma once

#include <cctype>
#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/ice/candidate.hpp"
#include "byoio/ice/mdns.hpp"

namespace byoio::ice {

using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::Family;
using byoio::core::Ipv4;
using byoio::core::Ipv6;
using byoio::core::result;
using byoio::core::TransportAddress;

namespace detail {

[[nodiscard]] inline bool equals_ci(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        const char ca = static_cast<char>(std::tolower(static_cast<unsigned char>(a[i])));
        const char cb = static_cast<char>(std::tolower(static_cast<unsigned char>(b[i])));
        if (ca != cb) return false;
    }
    return true;
}

// RFC 8839 §5.1: "ice-char = ALPHA / DIGIT / \"+\" / \"/\"". RFC 8839 §5 builds
// its syntax on the ABNF of RFC 5234, whose core rules (Appendix B.1) make
// ALPHA the 52 ASCII letters and DIGIT the ten digits.
[[nodiscard]] inline bool is_ice_char(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' ||
           c == '/';
}

// RFC 8839 §5.1: "foundation = 1*32ice-char". The length is checked by
// the caller.
[[nodiscard]] inline bool is_ice_chars(std::string_view s) noexcept {
    if (s.empty()) return false;
    for (const char c : s) {
        if (!is_ice_char(c)) return false;
    }
    return true;
}

template <class T>
[[nodiscard]] result<T, Error> parse_uint(std::string_view s, T max_value) {
    if (s.empty()) return Error{ErrorCategory::Parse, 0, "expected a number"};
    T val{};
    const auto res = std::from_chars(s.data(), s.data() + s.size(), val);
    if (res.ec != std::errc() || res.ptr != s.data() + s.size()) {
        return Error{ErrorCategory::Parse, 0, "invalid number"};
    }
    if (val > max_value) return Error{ErrorCategory::Parse, 0, "number out of range"};
    return val;
}

[[nodiscard]] inline result<Ipv4, Error> parse_ipv4_literal(std::string_view s) {
    Ipv4 ip{};
    std::size_t start = 0;
    int part = 0;
    while (true) {
        const std::size_t dot = s.find('.', start);
        const std::string_view g =
            dot == std::string_view::npos ? s.substr(start) : s.substr(start, dot - start);
        if (g.empty() || g.size() > 3 || part >= 4) {
            return Error{ErrorCategory::Parse, 0, "invalid IPv4 literal"};
        }
        int val = 0;
        for (char c : g) {
            if (c < '0' || c > '9') return Error{ErrorCategory::Parse, 0, "invalid IPv4 literal"};
            val = val * 10 + (c - '0');
        }
        if (val > 255) return Error{ErrorCategory::Parse, 0, "invalid IPv4 literal"};
        ip.octets[static_cast<std::size_t>(part++)] = static_cast<std::uint8_t>(val);
        if (dot == std::string_view::npos) break;
        start = dot + 1;
    }
    if (part != 4) return Error{ErrorCategory::Parse, 0, "invalid IPv4 literal"};
    return ip;
}

// RFC 4291 textual representation, "::" compression only (no embedded IPv4
// tail -- see file comment).
[[nodiscard]] inline result<Ipv6, Error> parse_ipv6_literal(std::string_view s) {
    const std::size_t dbl = s.find("::");
    const bool has_double = dbl != std::string_view::npos;
    const std::string_view head = has_double ? s.substr(0, dbl) : s;
    const std::string_view tail = has_double ? s.substr(dbl + 2) : std::string_view{};
    if (has_double && tail.find("::") != std::string_view::npos) {
        return Error{ErrorCategory::Parse, 0, "multiple '::' in IPv6 literal"};
    }

    auto split_groups = [](std::string_view str, std::vector<std::string_view>& out) -> bool {
        if (str.empty()) return true;
        std::size_t start = 0;
        while (true) {
            const std::size_t colon = str.find(':', start);
            const std::string_view g = colon == std::string_view::npos
                                           ? str.substr(start)
                                           : str.substr(start, colon - start);
            if (g.empty()) return false;
            out.push_back(g);
            if (colon == std::string_view::npos) break;
            start = colon + 1;
        }
        return true;
    };

    std::vector<std::string_view> head_groups, tail_groups;
    if (!split_groups(head, head_groups)) {
        return Error{ErrorCategory::Parse, 0, "invalid IPv6 literal"};
    }
    if (has_double && !split_groups(tail, tail_groups)) {
        return Error{ErrorCategory::Parse, 0, "invalid IPv6 literal"};
    }
    const std::size_t total = head_groups.size() + tail_groups.size();
    if (has_double ? total > 8 : total != 8) {
        return Error{ErrorCategory::Parse, 0, "invalid IPv6 literal (wrong group count)"};
    }

    std::vector<std::string_view> groups = head_groups;
    if (has_double) {
        groups.insert(groups.end(), 8 - total, "0");
        groups.insert(groups.end(), tail_groups.begin(), tail_groups.end());
    }
    if (groups.size() != 8) return Error{ErrorCategory::Parse, 0, "invalid IPv6 literal"};

    Ipv6 ip{};
    for (std::size_t i = 0; i < 8; ++i) {
        const auto g = groups[i];
        if (g.empty() || g.size() > 4) return Error{ErrorCategory::Parse, 0, "invalid IPv6 group"};
        std::uint32_t val = 0;
        for (char c : g) {
            int d = 0;
            if (c >= '0' && c <= '9') {
                d = c - '0';
            } else if (c >= 'a' && c <= 'f') {
                d = c - 'a' + 10;
            } else if (c >= 'A' && c <= 'F') {
                d = c - 'A' + 10;
            } else {
                return Error{ErrorCategory::Parse, 0, "invalid IPv6 group"};
            }
            val = val * 16 + static_cast<std::uint32_t>(d);
        }
        if (val > 0xFFFF) return Error{ErrorCategory::Parse, 0, "invalid IPv6 group"};
        ip.octets[i * 2] = static_cast<std::uint8_t>(val >> 8);
        ip.octets[i * 2 + 1] = static_cast<std::uint8_t>(val & 0xFF);
    }
    return ip;
}

[[nodiscard]] inline result<TransportAddress, Error> parse_connection_address(std::string_view host,
                                                                              std::uint16_t port) {
    if (host.find(':') != std::string_view::npos) {
        auto r = parse_ipv6_literal(host);
        if (!r) return r.error();
        return TransportAddress::ipv6(r.value().octets, port);
    }
    bool looks_ipv4 = !host.empty();
    for (char c : host) {
        if ((c < '0' || c > '9') && c != '.') {
            looks_ipv4 = false;
            break;
        }
    }
    if (!looks_ipv4) {
        return Error{ErrorCategory::Parse, 0,
                     "unsupported non-literal candidate address (FQDN/mDNS not supported)"};
    }
    auto r = parse_ipv4_literal(host);
    if (!r) return r.error();
    return TransportAddress::ipv4(r.value().octets, port);
}

// The result of parsing a connection-address when mDNS names are allowed:
// either a literal address, or an unresolved ".local" name (mDNS candidates
// draft §3.2.1).
// Exactly one of the two is set. `mdns_name` carries no address, so `port`
// is reported beside it.
struct ParsedConnectionAddress {
    std::optional<TransportAddress> address;
    std::optional<std::string> mdns_name;
    std::uint16_t port = 0;  // with mdns_name: the port the candidate was advertised on
};

// Like parse_connection_address(), but when `allow_mdns` is set, an mDNS
// name (has_mdns_suffix: ends in ".local", no other dot) is accepted and
// returned unresolved rather than rejected. Any other non-literal host is
// still an error.
[[nodiscard]] inline result<ParsedConnectionAddress, Error> parse_connection_address_mdns(
    std::string_view host, std::uint16_t port, bool allow_mdns) {
    if (allow_mdns && host.find(':') == std::string_view::npos && has_mdns_suffix(host)) {
        return ParsedConnectionAddress{std::nullopt, std::string(host), port};
    }
    auto r = parse_connection_address(host, port);
    if (!r) return r.error();
    return ParsedConnectionAddress{r.value(), std::nullopt, port};
}

[[nodiscard]] inline std::string format_connection_address(const TransportAddress& a) {
    if (a.family == Family::IPv4) {
        const auto& ip = std::get<Ipv4>(a.ip);
        return std::to_string(ip.octets[0]) + "." + std::to_string(ip.octets[1]) + "." +
               std::to_string(ip.octets[2]) + "." + std::to_string(ip.octets[3]);
    }
    const auto& ip = std::get<Ipv6>(a.ip);
    std::string out;
    char buf[5];
    for (std::size_t i = 0; i < 8; ++i) {
        if (i != 0) out += ':';
        const auto v = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(ip.octets[i * 2]) << 8) | ip.octets[i * 2 + 1]);
        const auto res = std::to_chars(buf, buf + sizeof(buf), v, 16);
        out.append(buf, res.ptr);
    }
    return out;
}

[[nodiscard]] inline std::optional<CandidateType> type_from_token(std::string_view t) noexcept {
    if (t == "host") return CandidateType::Host;
    if (t == "srflx") return CandidateType::ServerReflexive;
    if (t == "prflx") return CandidateType::PeerReflexive;
    if (t == "relay") return CandidateType::Relay;
    return std::nullopt;
}

[[nodiscard]] inline std::string_view token_from_type(CandidateType t) noexcept {
    switch (t) {
        case CandidateType::Host:
            return "host";
        case CandidateType::PeerReflexive:
            return "prflx";
        case CandidateType::ServerReflexive:
            return "srflx";
        case CandidateType::Relay:
            return "relay";
    }
    return "host";
}

}  // namespace detail

// Parse one SDP "candidate" attribute (RFC 8839 §5.1). Accepts either the
// bare attribute value ("candidate:...") or a full SDP attribute line
// ("a=candidate:..."). Returns an error on a malformed attribute, an
// unsupported transport (non-UDP), an unsupported candidate type, or a
// non-literal, non-mDNS address. When `allow_mdns` is set (mDNS candidates
// draft §3.2.1), a ".local" connection-address with no other dot is
// accepted and returned unresolved: the IP part of the candidate's
// `address`/`base` is left as an all-zero sentinel with the advertised port,
// and the name is stashed in Candidate::mdns_name; the application must
// resolve it via an MdnsResolver before handing the candidate to
// IceAgent::add_remote_candidate(). `raddr` is not: it is always a literal
// (see the file comment).
[[nodiscard]] inline result<Candidate, Error> parse_candidate_attribute(std::string_view s,
                                                                        bool allow_mdns = false) {
    if (s.size() >= 2 && s[0] == 'a' && s[1] == '=') s.remove_prefix(2);
    constexpr std::string_view kPrefix = "candidate:";
    if (s.size() < kPrefix.size() || s.substr(0, kPrefix.size()) != kPrefix) {
        return Error{ErrorCategory::Parse, 0, "not a candidate attribute"};
    }
    s.remove_prefix(kPrefix.size());

    std::vector<std::string_view> tok;
    std::size_t start = 0;
    while (start <= s.size()) {
        const std::size_t sp = s.find(' ', start);
        if (sp == std::string_view::npos) {
            tok.push_back(s.substr(start));
            break;
        }
        tok.push_back(s.substr(start, sp - start));
        start = sp + 1;
    }
    if (tok.size() < 8) {
        return Error{ErrorCategory::Parse, 0, "candidate attribute has too few fields"};
    }

    const std::string_view foundation = tok[0];
    if (foundation.size() > 32 || !detail::is_ice_chars(foundation)) {
        return Error{ErrorCategory::Parse, 0, "invalid foundation"};
    }
    auto component = detail::parse_uint<std::uint32_t>(tok[1], 256);
    if (!component) return component.error();
    if (component.value() < 1) return Error{ErrorCategory::Parse, 0, "component id must be >= 1"};
    if (!detail::equals_ci(tok[2], "UDP")) {
        return Error{ErrorCategory::Parse, 0, "unsupported transport (only UDP is supported)"};
    }
    // RFC 8839 §5.1: the priority "is a positive integer between 1 and
    // (2**31 - 1) inclusive".
    auto priority = detail::parse_uint<std::uint32_t>(tok[3], kMaxCandidatePriority);
    if (!priority) return priority.error();
    if (priority.value() < 1) return Error{ErrorCategory::Parse, 0, "priority must be >= 1"};
    auto port = detail::parse_uint<std::uint32_t>(tok[5], 65535);
    if (!port) return port.error();
    const auto port_value = static_cast<std::uint16_t>(port.value());
    auto addr = detail::parse_connection_address_mdns(tok[4], port_value, allow_mdns);
    if (!addr) return addr.error();
    if (tok[6] != "typ") return Error{ErrorCategory::Parse, 0, "expected 'typ'"};
    auto type = detail::type_from_token(tok[7]);
    if (!type) return Error{ErrorCategory::Parse, 0, "unsupported candidate type"};

    std::size_t idx = 8;
    std::optional<std::string_view> raddr_tok;
    std::optional<std::uint16_t> rport_val;
    if (idx + 1 < tok.size() && tok[idx] == "raddr") {
        raddr_tok = tok[idx + 1];
        idx += 2;
    }
    if (idx + 1 < tok.size() && tok[idx] == "rport") {
        auto rp = detail::parse_uint<std::uint32_t>(tok[idx + 1], 65535);
        if (!rp) return rp.error();
        rport_val = static_cast<std::uint16_t>(rp.value());
        idx += 2;
    }
    if (raddr_tok.has_value() != rport_val.has_value()) {
        return Error{ErrorCategory::Parse, 0,
                     "raddr and rport must both be present or both absent"};
    }

    Candidate c;
    c.type = *type;
    if (addr.value().address) {
        c.address = *addr.value().address;
        c.base =
            *addr.value().address;  // wire format carries no base; harmless for remote candidates
    } else {
        // mDNS candidates draft §3.2.1: unresolved mDNS name. The IP part of
        // address/base stays an all-zero sentinel until the application
        // resolves it (see mdns.hpp / the file comment). The port is real:
        // a published candidate carries it beside the name (§3.1.2.4), and
        // dropping it here made the candidate format back with port 0.
        c.mdns_name = addr.value().mdns_name;
        c.address.port = port_value;
        c.base.port = port_value;
    }
    c.component = static_cast<std::uint16_t>(component.value());
    c.foundation = std::string(foundation);
    c.priority = priority.value();
    if (raddr_tok && rport_val) {
        auto raddr = detail::parse_connection_address(*raddr_tok, *rport_val);
        if (!raddr) return raddr.error();
        c.related_address = raddr.value();
    }
    return c;
}

// Format a Candidate as an SDP "candidate" attribute value (no "a=" prefix).
// mDNS candidates draft §3.1.2.4: when `c.mdns_name` is set, that name is
// written in place of the literal connection-address (the port is still the
// real port -- only the host is obfuscated); `related_address`, if present,
// is always written literally.
[[nodiscard]] inline std::string format_candidate_attribute(const Candidate& c) {
    const std::string connection_address =
        c.mdns_name ? *c.mdns_name : detail::format_connection_address(c.address);
    std::string out = "candidate:" + c.foundation + " " + std::to_string(c.component) + " UDP " +
                      std::to_string(c.priority) + " " + connection_address + " " +
                      std::to_string(c.address.port) + " typ " +
                      std::string(detail::token_from_type(c.type));
    if (c.related_address) {
        out += " raddr " + detail::format_connection_address(*c.related_address) + " rport " +
               std::to_string(c.related_address->port);
    }
    return out;
}

}  // namespace byoio::ice
