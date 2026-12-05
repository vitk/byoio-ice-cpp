// Fixtures shared by the IceAgent test executable's translation units.
//
// `ice_agent_tests.cpp` was split into several translation units that link into one
// executable. What their anonymous namespaces held is here, in `byoio::test`. Every
// function and variable says `inline`, because more than one translation unit
// includes this header.
#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/candidate.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::crypto;
using namespace byoio::stun;
using namespace byoio::ice;

namespace byoio::test {

// The checked encoders return result<Bytes, Error>; every test-built message
// is known-small, so unwrap once here.
template <class T>
T unwrap(byoio::core::result<T, byoio::core::Error> r) {
    REQUIRE(r.has_value());
    return std::move(r.value());
}

using Agent = IceAgent<OpenSSLCrypto>;

inline Candidate host_candidate(TransportAddress addr, std::uint16_t component) {
    Candidate c;
    c.type = CandidateType::Host;
    c.address = addr;
    c.base = addr;
    c.component = component;
    c.foundation = "1";
    c.priority = compute_priority(CandidateType::Host, 65535, component);
    return c;
}

// A candidate of arbitrary type/base, for building redundant-pair scenarios
// (e.g. a "no-NAT" srflx candidate sharing a host candidate's base).
inline Candidate candidate_of(CandidateType type, TransportAddress addr, TransportAddress base,
                              std::uint16_t component, std::string foundation) {
    Candidate c;
    c.type = type;
    c.address = addr;
    c.base = base;
    c.component = component;
    c.foundation = std::move(foundation);
    c.priority = compute_priority(type, 65535, component);
    return c;
}

// Drains every outbound datagram `from` has queued and delivers each to
// `to`'s handle_read, tagging the receiver's own local address from the
// sender's recorded destination.
inline void route(Agent& from, Agent& to) {
    while (auto out = from.poll_write()) {
        (void)to.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
    }
}

// Advances a shared fake clock and pumps both agents + routes datagrams
// between them until convergence or `rounds` is exhausted. Each round is a
// full synchronous round-trip: a Ta tick can produce a request, which is
// routed and answered, and the answer routed back, all within one round.
inline void pump(Agent& alice, Agent& bob, int rounds = 40) {
    Agent::time_type now{};
    for (int i = 0; i < rounds; ++i) {
        now += std::chrono::milliseconds(50);
        (void)alice.handle_timeout(now);
        route(alice, bob);
        (void)bob.handle_timeout(now);
        route(bob, alice);
    }
}

inline std::vector<IceAgentEvent> drain_events(Agent& agent) {
    std::vector<IceAgentEvent> out;
    while (auto ev = agent.poll_event()) out.push_back(*ev);
    return out;
}

inline bool has_kind(const std::vector<IceAgentEvent>& events, IceAgentEvent::Kind kind) {
    for (const auto& e : events) {
        if (e.kind == kind) return true;
    }
    return false;
}

}  // namespace byoio::test
