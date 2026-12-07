// byoio::netsim — a simulated UDP network fabric for deterministic NAT-traversal
// testing (M12a: topology + routing + impairment; M12b: NatBox translation +
// filtering, below).
//
// This is an *adapter-layer* library, symmetrical to byoio::transport: nothing
// in byoio::core/stun/turn/ice includes this header or knows it exists, and
// this header never includes stun/turn/ice either (it only moves opaque byte
// payloads between endpoints) -- the same dependency discipline documented in
// byoio/transport/blocking_udp.hpp. A sans-IO Protocol (StunClientTransaction,
// TurnClient, CandidateGatherer, IceAgent, ...) cannot tell whether the bytes
// it's handed came from a real socket or from here.
//
// See README.md (this directory) for the topology model, the full two-phase
// ascend/search-downward routing algorithm SimNetwork::send() implements
// below, hairpinning semantics, and diagrams -- kept there instead of here so
// it's one browsable, diagrammed narrative rather than a wall of text atop
// the code.
//
// Virtual clock: now() only ever changes via advance(Duration)/
// advance_to(TimePoint), never real wall time -- the same fake-clock idiom
// already used by StunClientTransaction/TurnClient clocks, just
// centralized once per simulated network instead of duplicated per protocol
// object.
#pragma once

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/netsim/detail/xorshift64.hpp"
#include "byoio/netsim/nat.hpp"
#include "byoio/netsim/time.hpp"

namespace byoio::netsim {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Family;
using byoio::core::Ipv4;
using byoio::core::TransportAddress;

using SegmentId = std::size_t;
using EndpointId = std::size_t;

// RFC 6335's dynamic/private port range, where a segment's auto-assigned
// ports come from.
inline constexpr std::uint16_t kEphemeralPortLo = 49152;
inline constexpr std::uint16_t kEphemeralPortHi = 65535;
inline constexpr std::size_t kEphemeralPortCount = 16384;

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
        // Stop before the broadcast address and never re-issue a host id:
        // a /24 gives .1-.254, then the pool is exhausted. The old uint8
        // counter wrapped at 256, handing out .0/.255 and then duplicates --
        // including to attach_nat() for NAT WAN addresses.
        if (static_cast<unsigned>(base_.octets[3]) + next_host_ > 254u) {
            throw std::invalid_argument("SimNetwork: segment /24 address pool exhausted");
        }
        Ipv4 ip = base_;
        ip.octets[3] = static_cast<std::uint8_t>(ip.octets[3] + next_host_++);
        return ip;
    }

    // The next port of the range: 49152 through 65535, then 49152 again --
    // never 0 or a well-known port. A counter, not a search: after a wrap a
    // port it hands out may be in use, and SimNetwork::bind() is what looks
    // past those.
    [[nodiscard]] std::uint16_t allocate_port() noexcept {
        const std::uint16_t port = next_port_;
        next_port_ =
            port == kEphemeralPortHi ? kEphemeralPortLo : static_cast<std::uint16_t>(port + 1);
        return port;
    }

private:
    Ipv4 base_;
    std::uint8_t next_host_ = 1;  // .0 reserved (network address)
    std::uint16_t next_port_ = kEphemeralPortLo;
};

// Per-edge impairment applied to every packet crossing a `connect()`/
// `attach_nat()` link, in both directions. Loss/duplication are independent
// per-packet coin flips; jitter is added on top of the fixed latency and is
// also what produces reordering for free when several packets are in flight
// close together (a dedicated reorder-queue mechanism would be redundant).
struct LinkConfig {
    Duration latency{std::chrono::milliseconds(0)};
    Duration jitter{std::chrono::milliseconds(0)};  // uniform in [0, jitter)
    double loss_probability = 0.0;                  // [0, 1)
    double duplication_probability = 0.0;           // [0, 1)
};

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
        segments_.push_back(
            Segment{std::move(name), AddressPool{pool_base}, std::nullopt, {}, std::nullopt});
        return id;
    }

    // Wires `child`'s uplink to `parent` with the given (bidirectional)
    // impairment and no address translation at all (see README.md).
    void connect(SegmentId child, SegmentId parent, LinkConfig link = {}) {
        check_acyclic(child, parent);
        segments_[child].parent = parent;
        segments_[child].link_to_parent = link;
        segments_[child].nat.reset();
    }

    // A self-parent or a parent cycle makes send()'s upward walk loop
    // forever and search_downward() recurse unboundedly; reject the topology
    // at construction instead of hanging the simulation.
    void check_acyclic(SegmentId child, SegmentId parent) const {
        if (child == parent) {
            throw std::invalid_argument("SimNetwork: segment cannot be its own parent");
        }
        for (std::optional<SegmentId> cur = parent; cur; cur = segments_[*cur].parent) {
            if (*cur == child) {
                throw std::invalid_argument("SimNetwork: connect would create a segment cycle");
            }
        }
    }

    // Wires `child`'s uplink to `parent` through a NAT box: `cfg` governs its
    // RFC 4787 behavior (nat.hpp); one external host address is auto-
    // allocated from `parent`'s own address pool (a NAT's WAN address is,
    // after all, just one address within its uplink's address space).
    void attach_nat(SegmentId child, SegmentId parent, NatBoxConfig cfg, LinkConfig link = {}) {
        check_acyclic(child, parent);
        const Ipv4 external_ip = segments_[parent].pool.allocate_host();
        segments_[child].parent = parent;
        segments_[child].link_to_parent = link;
        segments_[child].nat.emplace(cfg, external_ip);
    }

    [[nodiscard]] const std::string& segment_name(SegmentId id) const { return segments_[id].name; }

    [[nodiscard]] const NatBox* nat_box(SegmentId child) const {
        return segments_[child].nat ? &*segments_[child].nat : nullptr;
    }
    [[nodiscard]] NatBox* nat_box(SegmentId child) {
        return segments_[child].nat ? &*segments_[child].nat : nullptr;
    }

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
            // Fixed host, ephemeral port: the next port of the range. After a
            // wrap the next ones may belong to live endpoints, so each port
            // of the range is tried once before giving up: one released
            // anywhere is found, even with the ports before it still taken.
            addr = *requested;
            bool free = false;
            for (std::size_t tries = 0; tries < kEphemeralPortCount && !free; ++tries) {
                addr.port = seg.pool.allocate_port();
                const auto existing = address_table_.find(addr);
                free = existing == address_table_.end() || existing->second == id;
            }
            if (!free) {
                throw std::invalid_argument(
                    "SimNetwork::bind: no free port in the ephemeral range");
            }
        } else if (requested && requested->port != 0) {
            // Wildcard host, specific port (real bind(INADDR_ANY, port)):
            // auto-allocate the host, keep the requested port. The old code
            // fell through to full auto-allocation, silently dropping both.
            addr = TransportAddress::ipv4(seg.pool.allocate_host().octets, requested->port);
        } else {
            addr =
                TransportAddress::ipv4(seg.pool.allocate_host().octets, seg.pool.allocate_port());
        }
        // Reject (rather than silently steal) an address already owned by a
        // different live endpoint -- a real bind() on an in-use address fails
        // too, and the alternative (overwriting address_table_[addr] below)
        // would misroute all future traffic meant for the original owner.
        if (auto existing = address_table_.find(addr);
            existing != address_table_.end() && existing->second != id) {
            throw std::invalid_argument("SimNetwork::bind: address already in use");
        }
        // Rebinding this endpoint to a new address must drop its old route, or
        // the old address would keep delivering to it indefinitely.
        if (endpoints_[id].address && *endpoints_[id].address != addr) {
            address_table_.erase(*endpoints_[id].address);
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
    // cannot be resolved to a live endpoint (unroutable: no such host, or a
    // NAT's filtering policy rejects it) -- exactly as a real network would,
    // with no error surfaced to the sender (matches UDP). See README.md for
    // the full two-phase (ascend + downward-search) algorithm and a diagram.
    void send(EndpointId from, const TransportAddress& to, ByteSpan data) {
        // .value() rather than operator*: calling send() before bind() is a
        // precondition violation that should throw a clear
        // std::bad_optional_access, not silently read an engaged-looking but
        // unset optional (UB).
        TransportAddress apparent_src = endpoints_[from].address.value();
        const TransportAddress original_dest = to;
        SegmentId current_seg = endpoints_[from].segment;
        std::vector<const LinkConfig*> impairment;
        std::vector<SegmentId> excluded_segments;

        for (;;) {
            auto found = search_downward(current_seg, original_dest, excluded_segments);
            if (found) {
                auto& [dest_ep, steps] = *found;
                // Each hop's own filter decision (and, if it passes, its own
                // mapping-refresh side effect) is independent of what any
                // *later* hop does -- a NAT closer to the root legitimately
                // accepted and forwarded this packet even if a NAT further
                // down ultimately rejects it, so note_inbound_accepted() must
                // fire per-hop as each one passes, not only once the whole
                // chain succeeds.
                for (const DownwardStep& step : steps) {
                    impairment.push_back(&segments_[step.segment].link_to_parent);
                    NatBox* box =
                        segments_[step.segment].nat ? &*segments_[step.segment].nat : nullptr;
                    if (box == nullptr) continue;
                    if (!box->permits(step.external, apparent_src, now_)) return;  // dropped here
                    box->note_inbound_accepted(step.external, now_);
                }
                deliver(dest_ep, apparent_src, data, impairment);
                return;
            }
            if (!segments_[current_seg].parent) return;  // reached the root: unroutable
            const SegmentId parent = *segments_[current_seg].parent;
            if (segments_[current_seg].nat) {
                const NatBoxConfig cfg = segments_[current_seg].nat->config();
                if (!cfg.hairpinning) excluded_segments.push_back(current_seg);
                apparent_src = segments_[current_seg].nat->translate_outbound(apparent_src,
                                                                              original_dest, now_);
            }
            impairment.push_back(&segments_[current_seg].link_to_parent);
            current_seg = parent;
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
        std::optional<NatBox> nat;  // present only if this segment's uplink is NAT'd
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
    // One hop crossed while searching downward for a destination: `segment`
    // is the child segment entered, `external` is the address as seen
    // arriving at that segment's NAT (if any; equal to the untranslated
    // address for a plain, NAT-less child).
    struct DownwardStep {
        SegmentId segment;
        TransportAddress external;
    };

    [[nodiscard]] static bool has_nonzero_host(const TransportAddress& a) noexcept {
        if (a.family != Family::IPv4) return true;  // only IPv4 pools exist today; don't reject v6
        const auto* ip = std::get_if<Ipv4>(&a.ip);
        return ip != nullptr &&
               (ip->octets[0] | ip->octets[1] | ip->octets[2] | ip->octets[3]) != 0;
    }

    // Searches only *downward* from `seg` for `addr`: true if `addr` is a
    // real bound endpoint on `seg` itself; otherwise recurses into every
    // child of `seg`, consulting that child's NatBox (if any) to translate
    // `addr` first. `excluded_segments` skips every crossed hairpin-disabled NAT
    // (the hairpin-disabled case -- see README.md). Returns the found
    // endpoint plus the top-down chain of hops crossed to reach it.
    [[nodiscard]] std::optional<std::pair<EndpointId, std::vector<DownwardStep>>> search_downward(
        SegmentId seg, const TransportAddress& addr,
        const std::vector<SegmentId>& excluded_segments) const {
        auto it = address_table_.find(addr);
        if (it != address_table_.end() && endpoints_[it->second].segment == seg) {
            return std::make_pair(it->second, std::vector<DownwardStep>{});
        }
        for (SegmentId child = 0; child < segments_.size(); ++child) {
            if (!segments_[child].parent || *segments_[child].parent != seg) continue;
            if (std::find(excluded_segments.begin(), excluded_segments.end(), child) !=
                excluded_segments.end())
                continue;
            TransportAddress next_addr = addr;
            if (segments_[child].nat) {
                auto internal = segments_[child].nat->peek_internal(addr, now_);
                if (!internal) continue;  // this NAT doesn't currently own `addr`
                next_addr = *internal;
            }
            auto sub = search_downward(child, next_addr, excluded_segments);
            if (sub) {
                auto& [endpoint, rest] = *sub;
                std::vector<DownwardStep> steps;
                steps.reserve(rest.size() + 1);
                steps.push_back({child, addr});
                steps.insert(steps.end(), rest.begin(), rest.end());
                return std::make_pair(endpoint, std::move(steps));
            }
        }
        return std::nullopt;
    }

    void deliver(EndpointId to, const TransportAddress& from, ByteSpan data,
                 const std::vector<const LinkConfig*>& path) {
        Duration total_latency{};
        double survive_prob = 1.0;
        double duplicate_prob = 0.0;
        for (const LinkConfig* link : path) {
            total_latency += link->latency;
            survive_prob *= (1.0 - link->loss_probability);
            // Composed as "at least one hop duplicates" rather than
            // multiplying independent per-hop chances into near-zero for long
            // paths -- keeps duplication observable even across a NAT444 chain.
            duplicate_prob = 1.0 - (1.0 - duplicate_prob) * (1.0 - link->duplication_probability);
        }
        if (rng_.next_unit() >= survive_prob) return;  // lost

        schedule(to, from, Bytes{data.begin(), data.end()}, total_latency, path);
        if (rng_.next_unit() < duplicate_prob) {
            schedule(to, from, Bytes{data.begin(), data.end()}, total_latency, path);
        }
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
    // Only ever contains *real* bound endpoint addresses, never a NAT's
    // external mapped addresses (those live only inside that NatBox).
    std::map<TransportAddress, EndpointId> address_table_;
    std::multimap<TimePoint, ScheduledDelivery> pending_;
    detail::Xorshift64 rng_;
    TimePoint now_{};
};

}  // namespace byoio::netsim
