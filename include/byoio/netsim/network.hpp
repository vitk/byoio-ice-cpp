// byoio::netsim — a simulated UDP network fabric for deterministic NAT-traversal
// testing (M12a: topology + routing + impairment; NAT translation lands in M12b).
//
// This is an *adapter-layer* library, symmetrical to byoio::transport: nothing
// in byoio::core/stun/turn/ice includes this header or knows it exists, and
// this header never includes stun/turn/ice either (it only moves opaque byte
// payloads between endpoints) -- the same dependency discipline documented in
// byoio/transport/blocking_udp.hpp. A sans-IO Protocol (StunClientTransaction,
// TurnClient, CandidateGatherer, IceAgent, ...) cannot tell whether the bytes
// it's handed came from a real socket or from here.
//
// ---- Model ----
// A SimNetwork is a forest of named Segments (e.g. "alice-lan", "public"),
// each with its own address pool. A segment optionally has a *parent* segment
// it's `connect()`-ed to (an uplink); a segment with no parent is a tree root.
// M12a's `connect()` is a plain bidirectional link (no address rewriting) with
// configurable impairment (latency/jitter/loss/duplication); M12b will extend
// this with a NatBoxConfig that rewrites/filters traffic crossing the edge.
//
// Endpoints (one per SimSocket -- see socket.hpp) bind a concrete address
// within one segment's pool. `sendto()` resolves the destination address to
// an endpoint by walking both sides' segments up to their lowest common
// ancestor (dropping the packet if they belong to disjoint trees, i.e. are
// genuinely unroutable -- just like a private address being unreachable from
// outside its own network), accumulates every crossed edge's impairment, and
// schedules delivery into the destination endpoint's inbox at `now() +
// latency (+ jitter)`.
//
// ---- Virtual clock ----
// `now()` only ever changes via `advance(Duration)`/`advance_to(TimePoint)`,
// never real wall time -- the same fake-clock idiom already used by
// StunClientTransaction::now()/TurnClient::now() in this codebase's existing
// tests, just centralized once per simulated network instead of duplicated
// per protocol object. TimePoint/Duration below are intentionally the exact
// same underlying type as byoio::stun::TimePoint/Duration (both are plain
// aliases for std::chrono::steady_clock::time_point/duration) so a test can
// freely pass SimNetwork::now() to any Protocol's handle_timeout() without a
// link dependency on byoio::stun from this library.
#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"

namespace byoio::netsim {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Family;
using byoio::core::Ipv4;
using byoio::core::TransportAddress;

// Deliberately the same underlying type as byoio::stun::{Clock,TimePoint,Duration}
// (see the file comment) without depending on byoio::stun.
using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;
using Duration = Clock::duration;

using SegmentId = std::size_t;
using EndpointId = std::size_t;

// ---- Address pools ----
//
// Deliberately simple (not real CIDR math): each segment owns a /24-ish IPv4
// base, and hands out successive host addresses on `allocate_host()`, plus an
// independent ephemeral-port counter (IANA dynamic/private range, RFC 6335)
// for auto-assigned ports. Good for the <255-hosts-per-segment scale any NAT
// test needs; not a general address-planning tool.
class AddressPool {
public:
    explicit AddressPool(Ipv4 base) noexcept : base_(base) {}

    // Hands out the next unused host address on this segment (port 0; the
    // caller/SimSocket assigns a port separately via allocate_port()).
    [[nodiscard]] Ipv4 allocate_host() {
        Ipv4 ip = base_;
        ip.octets[3] = static_cast<std::uint8_t>(ip.octets[3] + next_host_++);
        return ip;
    }

    [[nodiscard]] std::uint16_t allocate_port() noexcept { return next_port_++; }

private:
    Ipv4 base_;
    std::uint8_t next_host_ = 1;        // .0 reserved (network address)
    std::uint16_t next_port_ = 49152u;  // RFC 6335 dynamic/private range start
};

// Per-edge impairment applied to every packet crossing a `connect()` link, in
// both directions. Loss/duplication are independent per-packet coin flips;
// jitter is added on top of the fixed latency and is also what produces
// reordering for free when several packets are in flight close together (a
// dedicated reorder-queue mechanism would be redundant with that).
struct LinkConfig {
    Duration latency{std::chrono::milliseconds(0)};
    Duration jitter{std::chrono::milliseconds(0)};  // uniform in [0, jitter)
    double loss_probability = 0.0;                  // [0, 1)
    double duplication_probability = 0.0;           // [0, 1)
};

namespace detail {

// Small deterministic xorshift64* PRNG, mirroring the style already used for
// IceAgent's consent-jitter PRNG (see agent.hpp) -- determinism matters far
// more than cryptographic quality for a test harness.
class Xorshift64 {
public:
    explicit Xorshift64(std::uint64_t seed) noexcept
        : state_(seed != 0 ? seed : 0x9E3779B97F4A7C15ull) {}

    std::uint64_t next() noexcept {
        state_ ^= state_ << 13;
        state_ ^= state_ >> 7;
        state_ ^= state_ << 17;
        return state_;
    }

    // Uniform double in [0, 1).
    double next_unit() noexcept {
        return static_cast<double>(next() >> 11) * (1.0 / 9007199254740992.0);  // 2^-53
    }

private:
    std::uint64_t state_;
};

}  // namespace detail

// One endpoint's arrived-but-not-yet-drained datagram.
struct InboundPacket {
    TransportAddress from;
    Bytes data;
};

class SimNetwork {
public:
    explicit SimNetwork(std::uint64_t seed = 1) : rng_(seed) {}

    // ---- Topology ----

    [[nodiscard]] SegmentId add_segment(std::string name, Ipv4 pool_base) {
        const SegmentId id = segments_.size();
        segments_.push_back(Segment{std::move(name), AddressPool{pool_base}, std::nullopt, {}});
        return id;
    }

    // Wires `child`'s uplink to `parent` with the given (bidirectional)
    // impairment. M12a performs no address translation on this edge -- see
    // the file comment; M12b adds a NAT-aware variant.
    void connect(SegmentId child, SegmentId parent, LinkConfig link = {}) {
        segments_[child].parent = parent;
        segments_[child].link_to_parent = link;
    }

    [[nodiscard]] const std::string& segment_name(SegmentId id) const { return segments_[id].name; }

    // ---- Endpoints ----

    // Registers a fresh endpoint on `segment` with no address yet (SimSocket
    // calls bind() to claim one). Returns the new endpoint's id.
    [[nodiscard]] EndpointId create_endpoint(SegmentId segment) {
        const EndpointId id = endpoints_.size();
        endpoints_.push_back(Endpoint{segment, std::nullopt, {}});
        return id;
    }

    // Claims `requested` for `id` if given and free, otherwise auto-allocates
    // a fresh host+port from the endpoint's segment pool. Mirrors a real
    // socket's bind(specific-port) vs bind(INADDR_ANY, 0) duality. Returns the
    // concrete address assigned.
    [[nodiscard]] TransportAddress bind(EndpointId id, std::optional<TransportAddress> requested) {
        Segment& seg = segments_[endpoints_[id].segment];
        TransportAddress addr;
        if (requested && requested->port != 0 && has_nonzero_host(*requested)) {
            addr = *requested;
        } else if (requested && has_nonzero_host(*requested)) {
            // Fixed host, ephemeral port.
            addr = *requested;
            addr.port = seg.pool.allocate_port();
        } else {
            addr =
                TransportAddress::ipv4(seg.pool.allocate_host().octets, seg.pool.allocate_port());
        }
        endpoints_[id].address = addr;
        address_table_[addr] = id;
        return addr;
    }

    void destroy_endpoint(EndpointId id) {
        if (endpoints_[id].address) address_table_.erase(*endpoints_[id].address);
        endpoints_[id].address.reset();
    }

    [[nodiscard]] SegmentId segment_of(EndpointId id) const { return endpoints_[id].segment; }

    // ---- I/O ----

    // Enqueues `data` from endpoint `from` toward `to`. Silently drops if `to`
    // isn't bound by any live endpoint reachable from `from`'s segment, or if
    // the link's loss roll says so -- exactly as a real unroutable/lossy
    // network would, with no error surfaced to the sender (matches UDP).
    void send(EndpointId from, TransportAddress to, ByteSpan data) {
        auto it = address_table_.find(to);
        if (it == address_table_.end()) return;  // no such host anywhere: unroutable
        const EndpointId dest = it->second;
        const TransportAddress from_addr = *endpoints_[from].address;

        auto path = path_between(endpoints_[from].segment, endpoints_[dest].segment);
        if (!path) return;  // disjoint trees: unroutable

        Duration total_latency{};
        double survive_prob = 1.0;
        double duplicate_prob = 0.0;
        for (const LinkConfig* link : *path) {
            total_latency += link->latency;
            survive_prob *= (1.0 - link->loss_probability);
            // Composed as "at least one hop duplicates" rather than
            // multiplying independent per-hop chances into near-zero for long
            // paths -- keeps duplication observable even across a NAT444 chain.
            duplicate_prob = 1.0 - (1.0 - duplicate_prob) * (1.0 - link->duplication_probability);
        }
        if (rng_.next_unit() >= survive_prob) return;  // lost

        schedule(dest, from_addr, Bytes{data.begin(), data.end()}, total_latency, *path);
        if (rng_.next_unit() < duplicate_prob) {
            schedule(dest, from_addr, Bytes{data.begin(), data.end()}, total_latency, *path);
        }
    }

    // Pops the next arrived datagram for `id`, if any (non-blocking, mirrors
    // UdpSocket::recvfrom() after a successful wait_readable()).
    [[nodiscard]] std::optional<InboundPacket> poll_recv(EndpointId id) {
        auto& inbox = endpoints_[id].inbox;
        if (inbox.empty()) return std::nullopt;
        auto pkt = std::move(inbox.front());
        inbox.pop_front();
        return pkt;
    }

    // ---- Virtual clock ----

    [[nodiscard]] TimePoint now() const noexcept { return now_; }

    void advance(Duration d) { advance_to(now_ + d); }

    void advance_to(TimePoint t) {
        if (t < now_) return;  // never move backwards
        now_ = t;
        deliver_due();
    }

private:
    struct Segment {
        std::string name;
        AddressPool pool;
        std::optional<SegmentId> parent;
        LinkConfig link_to_parent;
    };
    struct Endpoint {
        SegmentId segment;
        std::optional<TransportAddress> address;
        std::deque<InboundPacket> inbox;
    };
    struct ScheduledDelivery {
        EndpointId to;
        TransportAddress from;
        Bytes data;
    };

    [[nodiscard]] static bool has_nonzero_host(const TransportAddress& a) noexcept {
        if (a.family != Family::IPv4) return true;  // only IPv4 pools exist today; don't reject v6
        const auto* ip = std::get_if<Ipv4>(&a.ip);
        return ip != nullptr &&
               (ip->octets[0] | ip->octets[1] | ip->octets[2] | ip->octets[3]) != 0;
    }

    // Segment ids from `seg` up to (and including) its root.
    [[nodiscard]] std::vector<SegmentId> path_to_root(SegmentId seg) const {
        std::vector<SegmentId> path{seg};
        while (segments_[path.back()].parent) path.push_back(*segments_[path.back()].parent);
        return path;
    }

    // Every LinkConfig crossed walking from `from_seg` up to the lowest
    // common ancestor shared with `to_seg`, then back down to `to_seg`.
    // nullopt if the two segments belong to disjoint trees (no shared root).
    [[nodiscard]] std::optional<std::vector<const LinkConfig*>> path_between(
        SegmentId from_seg, SegmentId to_seg) const {
        if (from_seg == to_seg) return std::vector<const LinkConfig*>{};
        auto up_from = path_to_root(from_seg);
        auto up_to = path_to_root(to_seg);
        if (up_from.back() != up_to.back()) return std::nullopt;  // different trees

        // Trim the common suffix (shared ancestors) to find the LCA index in
        // each path, keeping only the strictly-below-LCA hops on each side.
        std::size_t i = up_from.size();
        std::size_t j = up_to.size();
        while (i > 0 && j > 0 && up_from[i - 1] == up_to[j - 1]) {
            --i;
            --j;
        }
        std::vector<const LinkConfig*> links;
        for (std::size_t k = 0; k < i; ++k) links.push_back(&segments_[up_from[k]].link_to_parent);
        for (std::size_t k = j; k > 0; --k)
            links.push_back(&segments_[up_to[k - 1]].link_to_parent);
        return links;
    }

    void schedule(EndpointId to, TransportAddress from, Bytes data, Duration latency,
                  const std::vector<const LinkConfig*>& path) {
        Duration jitter{};
        for (const LinkConfig* link : path) {
            if (link->jitter.count() > 0) {
                const auto jitter_ns = static_cast<Clock::rep>(
                    rng_.next_unit() *
                    static_cast<double>(
                        std::chrono::duration_cast<Duration>(link->jitter).count()));
                jitter += Duration{jitter_ns};
            }
        }
        const TimePoint deliver_at = now_ + latency + jitter;
        pending_.emplace(deliver_at, ScheduledDelivery{to, from, std::move(data)});
    }

    void deliver_due() {
        while (!pending_.empty() && pending_.begin()->first <= now_) {
            auto node = pending_.extract(pending_.begin());
            ScheduledDelivery& d = node.mapped();
            endpoints_[d.to].inbox.push_back(InboundPacket{d.from, std::move(d.data)});
        }
    }

    std::vector<Segment> segments_;
    std::vector<Endpoint> endpoints_;
    // TransportAddress has no std::hash specialization (only operator<=>), so
    // this is an ordered map rather than unordered_map -- mirrors how
    // TurnServerAgent keys its permission map the same way (see its header).
    std::map<TransportAddress, EndpointId> address_table_;
    std::multimap<TimePoint, ScheduledDelivery> pending_;
    detail::Xorshift64 rng_;
    TimePoint now_{};
};

}  // namespace byoio::netsim
