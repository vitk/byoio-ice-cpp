// byoio::netsim — SimSocket: the per-endpoint adapter over a SimNetwork.
//
// Mirrors byoio::transport::UdpSocket's surface (bind/local_addr/sendto --
// construction against a SimNetwork stands in for UdpSocket::open(), since
// there's no real fd to allocate), plus a non-blocking recvfrom() in place of
// wait_readable()+recvfrom(), since there's no real fd to block on either. Test
// code wiring a sans-IO Protocol to a SimSocket looks the same as wiring one
// to a real UdpSocket -- see byoio/transport/blocking_udp.hpp and
// examples/ice_echo.cpp for the real adapter this is deliberately parallel to.
//
// SimInterfaceEnumerator's `enumerate() -> result<vector<InterfaceAddress>,
// Error>` is structurally, but not nominally, the same shape as
// byoio::ice::InterfaceEnumerator's -- this header deliberately does not
// include byoio/ice/gather.hpp or link byoio::ice, keeping this library
// protocol-agnostic (see network.hpp's file comment). Code that wants to
// drive a real byoio::ice::CandidateGatherer against a SimInterfaceEnumerator
// should use the separate include/byoio/netsim/ice_interface_adapter.hpp,
// which bridges the two (and is the one deliberate exception to this
// directory's core-only dependency rule).
#pragma once

#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/netsim/network.hpp"

namespace byoio::netsim {

using byoio::core::ByteSpan;
using byoio::core::Error;
using byoio::core::result;
using byoio::core::TransportAddress;

// A UDP endpoint on a SimNetwork. Move-only RAII, like UdpSocket: construction
// registers an endpoint on the given segment; destruction deregisters it.
// Deliberately does *not* eagerly tear down any NAT mapping a parent NatBox
// was keeping for this endpoint (M12b) -- that mapping instead ages out via
// its own binding_timeout, matching how a real NAT behaves once the internal
// host simply goes away without sending an explicit "I'm leaving" signal.
class SimSocket {
public:
    SimSocket() = default;
    SimSocket(SimNetwork& net, SegmentId segment) : net_(&net), id_(net.create_endpoint(segment)) {}
    ~SimSocket() { close(); }
    SimSocket(const SimSocket&) = delete;
    SimSocket& operator=(const SimSocket&) = delete;
    SimSocket(SimSocket&& o) noexcept : net_(o.net_), id_(o.id_), local_(o.local_) {
        o.net_ = nullptr;
        o.local_.reset();
    }
    SimSocket& operator=(SimSocket&& o) noexcept {
        if (this != &o) {
            close();
            net_ = o.net_;
            id_ = o.id_;
            local_ = o.local_;
            o.net_ = nullptr;
            o.local_.reset();
        }
        return *this;
    }

    // Claims `requested` if given (and free) or auto-allocates a fresh
    // host+port from the segment's pool -- see SimNetwork::bind().
    TransportAddress bind(std::optional<TransportAddress> requested = std::nullopt) {
        if (net_ == nullptr)
            throw std::logic_error("SimSocket::bind on a closed/moved-from socket");
        local_ = net_->bind(id_, requested);
        return *local_;
    }

    [[nodiscard]] TransportAddress local_addr() const {
        if (!local_) throw std::logic_error("SimSocket::local_addr before bind()");
        return *local_;
    }

    void sendto(const TransportAddress& to, ByteSpan data) {
        if (net_ == nullptr)
            throw std::logic_error("SimSocket::sendto on a closed/moved-from socket");
        net_->send(id_, to, data);
    }

    // Non-blocking: returns the next arrived datagram, if any. There's no
    // real fd to wait_readable() on; the test driver's own loop decides when
    // to call this (typically right after SimNetwork::advance()).
    [[nodiscard]] std::optional<std::pair<TransportAddress, byoio::core::Bytes>> recvfrom() {
        if (net_ == nullptr) return std::nullopt;
        auto pkt = net_->poll_recv(id_);
        if (!pkt) return std::nullopt;
        return std::make_pair(pkt->from, std::move(pkt->data));
    }

    [[nodiscard]] EndpointId id() const noexcept { return id_; }

    void close() {
        if (net_ != nullptr) net_->destroy_endpoint(id_);
        net_ = nullptr;
    }

private:
    SimNetwork* net_ = nullptr;
    EndpointId id_ = 0;
    std::optional<TransportAddress> local_;
};

// Structural stand-in for byoio::ice::InterfaceAddress (same single field),
// kept local so this header doesn't depend on byoio::ice. The two types are
// NOT directly interchangeable, despite the identical shape: the
// InterfaceEnumerator concept CandidateGatherer requires matches by exact
// type (std::same_as), so code that wants to drive a real
// byoio::ice::CandidateGatherer against a SimInterfaceEnumerator must bridge
// the two via the separate include/byoio/netsim/ice_interface_adapter.hpp
// (the one deliberate exception to this directory's core-only dependency
// rule) rather than relying on structural similarity alone.
struct InterfaceAddress {
    TransportAddress address;
    bool operator==(const InterfaceAddress&) const = default;
};

// Satisfies byoio::ice::InterfaceEnumerator: wraps a fixed list of a
// simulated host's own SimSocket::local_addr()s, so CandidateGatherer runs
// completely unmodified against simulated interfaces (a simulated "host" with
// one SimSocket is single-homed; give it several SimSockets on the same
// segment, bound to distinct addresses, to model a multi-homed host).
class SimInterfaceEnumerator {
public:
    explicit SimInterfaceEnumerator(std::vector<InterfaceAddress> interfaces)
        : interfaces_(std::move(interfaces)) {}

    [[nodiscard]] result<std::vector<InterfaceAddress>, Error> enumerate() { return interfaces_; }

private:
    std::vector<InterfaceAddress> interfaces_;
};

}  // namespace byoio::netsim
