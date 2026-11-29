#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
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

namespace {

// The checked encoders return result<Bytes, Error>; every test-built message
// is known-small, so unwrap once here.
template <class T>
T unwrap(byoio::core::result<T, byoio::core::Error> r) {
    REQUIRE(r.has_value());
    return std::move(r.value());
}
}  // namespace

namespace {

using Agent = IceAgent<OpenSSLCrypto>;

Candidate host_candidate(TransportAddress addr, std::uint16_t component) {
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
Candidate candidate_of(CandidateType type, TransportAddress addr, TransportAddress base,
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
void route(Agent& from, Agent& to) {
    while (auto out = from.poll_write()) {
        (void)to.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
    }
}

// Advances a shared fake clock and pumps both agents + routes datagrams
// between them until convergence or `rounds` is exhausted. Each round is a
// full synchronous round-trip: a Ta tick can produce a request, which is
// routed and answered, and the answer routed back, all within one round.
void pump(Agent& alice, Agent& bob, int rounds = 40) {
    Agent::time_type now{};
    for (int i = 0; i < rounds; ++i) {
        now += std::chrono::milliseconds(50);
        (void)alice.handle_timeout(now);
        route(alice, bob);
        (void)bob.handle_timeout(now);
        route(bob, alice);
    }
}

std::vector<IceAgentEvent> drain_events(Agent& agent) {
    std::vector<IceAgentEvent> out;
    while (auto ev = agent.poll_event()) out.push_back(*ev);
    return out;
}

bool has_kind(const std::vector<IceAgentEvent>& events, IceAgentEvent::Kind kind) {
    for (const auto& e : events) {
        if (e.kind == kind) return true;
    }
    return false;
}

}  // namespace

TEST_SUITE("IceAgent end-to-end convergence (RFC 8445 §7/§8)") {
    TEST_CASE(
        "both sides know each other's candidates: converges to Completed with a Nominated pair") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20000);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20001);

        IceAgentConfig alice_cfg;
        alice_cfg.local = {"aufrag", "apwd"};
        alice_cfg.remote = {"bufrag", "bpwd"};
        alice_cfg.role = IceRole::Controlling;
        alice_cfg.tiebreaker = 100;
        Agent alice{alice_cfg};

        IceAgentConfig bob_cfg;
        bob_cfg.local = {"bufrag", "bpwd"};
        bob_cfg.remote = {"aufrag", "apwd"};
        bob_cfg.role = IceRole::Controlled;
        bob_cfg.tiebreaker = 50;
        Agent bob{bob_cfg};

        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());

        (void)bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)bob.handle_write(start_ice_checks());

        pump(alice, bob);

        CHECK(alice.state() == ChecklistState::Completed);
        CHECK(bob.state() == ChecklistState::Completed);

        auto alice_events = drain_events(alice);
        auto bob_events = drain_events(bob);
        REQUIRE(has_kind(alice_events, IceAgentEvent::Kind::Nominated));
        REQUIRE(has_kind(alice_events, IceAgentEvent::Kind::Completed));
        REQUIRE(has_kind(bob_events, IceAgentEvent::Kind::Nominated));
        REQUIRE(has_kind(bob_events, IceAgentEvent::Kind::Completed));

        for (const auto& e : alice_events) {
            if (e.kind == IceAgentEvent::Kind::Nominated) {
                CHECK(e.local == alice_addr);
                CHECK(e.remote == bob_addr);
            }
        }
        for (const auto& e : bob_events) {
            if (e.kind == IceAgentEvent::Kind::Nominated) {
                CHECK(e.local == bob_addr);
                CHECK(e.remote == alice_addr);
            }
        }
    }

    TEST_CASE(
        "both sides misconfigured as Controlling: role conflict resolves and ICE still completes") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20010);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20011);

        IceAgentConfig alice_cfg;
        alice_cfg.local = {"aufrag", "apwd"};
        alice_cfg.remote = {"bufrag", "bpwd"};
        alice_cfg.role = IceRole::Controlling;
        alice_cfg.tiebreaker = 999;  // higher tiebreaker: alice should keep/win controlling
        Agent alice{alice_cfg};

        IceAgentConfig bob_cfg;
        bob_cfg.local = {"bufrag", "bpwd"};
        bob_cfg.remote = {"aufrag", "apwd"};
        bob_cfg.role = IceRole::Controlling;  // both peers glare as Controlling (§7.3.1.1):
                                              // the tiebreaker breaks the symmetry
        bob_cfg.tiebreaker = 1;
        Agent bob{bob_cfg};

        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());

        (void)bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)bob.handle_write(start_ice_checks());

        pump(alice, bob, /*rounds=*/60);

        CHECK(alice.state() == ChecklistState::Completed);
        CHECK(bob.state() == ChecklistState::Completed);
        // Bob has the lower tiebreaker, so it must have switched to Controlled.
        CHECK(alice.role() == IceRole::Controlling);
        CHECK(bob.role() == IceRole::Controlled);
    }

    TEST_CASE("responder learns the requester as a peer-reflexive remote candidate") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20020);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20021);

        IceAgentConfig alice_cfg;
        alice_cfg.local = {"aufrag", "apwd"};
        alice_cfg.remote = {"bufrag", "bpwd"};
        alice_cfg.role = IceRole::Controlling;
        alice_cfg.tiebreaker = 100;
        Agent alice{alice_cfg};

        IceAgentConfig bob_cfg;
        bob_cfg.local = {"bufrag", "bpwd"};
        bob_cfg.remote = {"aufrag", "apwd"};
        bob_cfg.role = IceRole::Controlled;
        bob_cfg.tiebreaker = 50;
        Agent bob{bob_cfg};

        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());

        // Bob does NOT know alice's candidate ahead of time -- only his own.
        // His checklist starts empty; he must learn alice as peer-reflexive.
        (void)bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)bob.handle_write(start_ice_checks());
        CHECK(bob.checklist().pairs().empty());

        pump(alice, bob, /*rounds=*/60);

        REQUIRE_FALSE(bob.checklist().pairs().empty());
        CHECK(bob.checklist().pairs().front().remote.type == CandidateType::PeerReflexive);
        CHECK(bob.checklist().pairs().front().remote.address == alice_addr);
        CHECK(bob.state() == ChecklistState::Completed);
    }
}

TEST_SUITE("IceAgent trickle ICE (RFC 8838)") {
    TEST_CASE("candidates added after Start still converge to Completed") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20030);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20031);

        IceAgentConfig alice_cfg;
        alice_cfg.local = {"aufrag", "apwd"};
        alice_cfg.remote = {"bufrag", "bpwd"};
        alice_cfg.role = IceRole::Controlling;
        alice_cfg.tiebreaker = 100;
        alice_cfg.trickle = true;
        Agent alice{alice_cfg};

        IceAgentConfig bob_cfg;
        bob_cfg.local = {"bufrag", "bpwd"};
        bob_cfg.remote = {"aufrag", "apwd"};
        bob_cfg.role = IceRole::Controlled;
        bob_cfg.tiebreaker = 50;
        bob_cfg.trickle = true;
        Agent bob{bob_cfg};

        // Start with zero candidates on either side (RFC 8838 "Empty
        // Checklist"): checking begins, but there's nothing to check yet.
        (void)alice.handle_write(start_ice_checks());
        (void)bob.handle_write(start_ice_checks());
        CHECK(alice.checklist().pairs().empty());
        CHECK(alice.state() == ChecklistState::Running);

        // Candidates trickle in after Start.
        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp)));
        CHECK_FALSE(alice.checklist().pairs().empty());
        CHECK_FALSE(bob.checklist().pairs().empty());

        (void)alice.handle_write(local_candidates_done());
        (void)alice.handle_write(remote_candidates_done());
        (void)bob.handle_write(local_candidates_done());
        (void)bob.handle_write(remote_candidates_done());

        pump(alice, bob);

        CHECK(alice.state() == ChecklistState::Completed);
        CHECK(bob.state() == ChecklistState::Completed);
        auto alice_events = drain_events(alice);
        auto bob_events = drain_events(bob);
        CHECK(has_kind(alice_events, IceAgentEvent::Kind::Completed));
        CHECK(has_kind(bob_events, IceAgentEvent::Kind::Completed));
    }

    TEST_CASE("Failed is not declared while candidates might still trickle in") {
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        cfg.role = IceRole::Controlling;
        cfg.tiebreaker = 1;
        cfg.trickle = true;
        Agent agent{cfg};

        (void)agent.handle_write(start_ice_checks());
        Agent::time_type now{};
        for (int i = 0; i < 5; ++i) {
            now += std::chrono::milliseconds(50);
            (void)agent.handle_timeout(now);
        }
        CHECK(agent.state() == ChecklistState::Running);
        CHECK(drain_events(agent).empty());  // no events at all yet

        // Both sides now signal their candidate generation is complete, with
        // nothing ever having been paired: only now can Failed fire.
        (void)agent.handle_write(local_candidates_done());
        auto mid_events = drain_events(agent);
        CHECK(mid_events.empty());  // remote side hasn't signaled done yet

        (void)agent.handle_write(remote_candidates_done());
        // v0.12.0 review behavior change: an EMPTY checklist is
        // peer-reflexive waiting even with both done flags -- inbound
        // checks can still teach remotes (the responder flow), so this
        // stays Running and the application owns any hard deadline. The
        // old expectation here (Failed) was the event-ordering-dependent
        // terminal latch the review flagged; non-empty exhausted
        // checklists still fail (covered by the terminal-failure and
        // failed-pair tests).
        auto final_events = drain_events(agent);
        CHECK(final_events.empty());
        CHECK(agent.state() == ChecklistState::Running);
    }

    TEST_CASE("a redundant trickled pair is pruned in favor of the higher-priority pair") {
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        cfg.role = IceRole::Controlling;
        cfg.tiebreaker = 1;
        cfg.trickle = true;
        Agent agent{cfg};

        const auto base = TransportAddress::ipv4({10, 0, 0, 1}, 5000);
        const auto remote_addr = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        auto srflx = candidate_of(CandidateType::ServerReflexive, base, base, kComponentRtp, "1");
        auto remote =
            candidate_of(CandidateType::Host, remote_addr, remote_addr, kComponentRtp, "2");

        (void)agent.handle_write(add_local_candidate(srflx));
        (void)agent.handle_write(add_remote_candidate(remote));
        (void)agent.handle_write(start_ice_checks());
        REQUIRE(agent.checklist().pairs().size() == 1);
        CHECK(agent.checklist().pairs().front().local.type == CandidateType::ServerReflexive);

        // A host candidate trickles in sharing the same base -- higher
        // priority, so it should replace the redundant srflx-based pair.
        auto host = candidate_of(CandidateType::Host, base, base, kComponentRtp, "3");
        (void)agent.handle_write(add_local_candidate(host));
        REQUIRE(agent.checklist().pairs().size() == 1);
        CHECK(agent.checklist().pairs().front().local.type == CandidateType::Host);

        // A lower-priority candidate sharing the same base must NOT displace
        // the now-higher-priority host-based pair.
        auto relay = candidate_of(CandidateType::Relay, base, base, kComponentRtp, "4");
        (void)agent.handle_write(add_local_candidate(relay));
        REQUIRE(agent.checklist().pairs().size() == 1);
        CHECK(agent.checklist().pairs().front().local.type == CandidateType::Host);
    }

    TEST_CASE("a redundant trickled candidate is dropped when the existing pair is InProgress") {
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        cfg.role = IceRole::Controlling;
        cfg.trickle = true;
        Agent agent{cfg};

        const auto base = TransportAddress::ipv4({10, 0, 0, 1}, 5001);
        const auto remote_addr = TransportAddress::ipv4({203, 0, 113, 5}, 4001);
        auto host = candidate_of(CandidateType::Host, base, base, kComponentRtp, "1");
        auto remote =
            candidate_of(CandidateType::Host, remote_addr, remote_addr, kComponentRtp, "2");

        (void)agent.handle_write(add_local_candidate(host));
        (void)agent.handle_write(add_remote_candidate(remote));
        (void)agent.handle_write(start_ice_checks());
        REQUIRE(agent.checklist().pairs().size() == 1);

        // Advance the pacing tick once so the pair moves to InProgress with
        // a live check, without ever delivering a response.
        Agent::time_type now{};
        now += std::chrono::milliseconds(50);
        (void)agent.handle_timeout(now);
        REQUIRE(agent.checklist().pair(0).state == CandidatePairState::InProgress);

        // A redundant (same base) candidate trickles in with a deliberately
        // higher priority -- it must still be dropped rather than
        // displacing a pair with a live check.
        auto higher = candidate_of(CandidateType::ServerReflexive, base, base, kComponentRtp, "3");
        higher.priority = host.priority + 1000;
        (void)agent.handle_write(add_local_candidate(higher));
        REQUIRE(agent.checklist().pairs().size() == 1);
        CHECK(agent.checklist().pair(0).state == CandidatePairState::InProgress);
        CHECK(agent.checklist().pair(0).local.type == CandidateType::Host);
    }
}

TEST_SUITE("IceAgent ICE-lite (RFC 8445 §4.2/§6.2/§7.3.2)") {
    TEST_CASE("a lite agent is forced Controlled and still converges against a full peer") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20040);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20041);

        IceAgentConfig alice_cfg;
        alice_cfg.local = {"aufrag", "apwd"};
        alice_cfg.remote = {"bufrag", "bpwd"};
        alice_cfg.role = IceRole::Controlling;
        alice_cfg.tiebreaker = 100;
        Agent alice{alice_cfg};

        IceAgentConfig bob_cfg;
        bob_cfg.local = {"bufrag", "bpwd"};
        bob_cfg.remote = {"aufrag", "apwd"};
        bob_cfg.role = IceRole::Controlled;  // redundant: lite forces Controlled (§4.2);
                                             // the bare-default case has its own test
        bob_cfg.tiebreaker = 50;
        bob_cfg.lite = true;
        Agent bob{bob_cfg};
        CHECK(bob.role() == IceRole::Controlled);

        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());

        (void)bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)bob.handle_write(start_ice_checks());

        pump(alice, bob, /*rounds=*/60);

        CHECK(alice.state() == ChecklistState::Completed);
        CHECK(bob.state() == ChecklistState::Completed);
        CHECK(bob.role() == IceRole::Controlled);
    }

    TEST_CASE("a lite agent rejects non-host local candidates") {
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        cfg.lite = true;
        Agent agent{cfg};

        const auto addr = TransportAddress::ipv4({127, 0, 0, 1}, 20042);
        auto relay = candidate_of(CandidateType::Relay, addr, addr, kComponentRtp, "1");
        auto result = agent.handle_write(add_local_candidate(relay));
        CHECK_FALSE(result.has_value());

        auto host = host_candidate(addr, kComponentRtp);
        CHECK(agent.handle_write(add_local_candidate(host)).has_value());
    }
}

TEST_SUITE("IceAgent consent freshness (RFC 7675)") {
    TEST_CASE("maintains consent while the peer answers, and reports ConsentLost once it stops") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20050);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20051);

        IceAgentConfig alice_cfg;
        alice_cfg.local = {"aufrag", "apwd"};
        alice_cfg.remote = {"bufrag", "bpwd"};
        alice_cfg.role = IceRole::Controlling;
        alice_cfg.tiebreaker = 100;
        alice_cfg.consent = true;
        alice_cfg.consent_period = std::chrono::milliseconds(100);
        alice_cfg.consent_timeout = std::chrono::milliseconds(300);
        Agent alice{alice_cfg};

        IceAgentConfig bob_cfg;
        bob_cfg.local = {"bufrag", "bpwd"};
        bob_cfg.remote = {"aufrag", "apwd"};
        bob_cfg.role = IceRole::Controlled;
        bob_cfg.tiebreaker = 50;
        Agent bob{bob_cfg};  // consent is optional per-side; bob just answers normally

        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());
        (void)bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)bob.handle_write(start_ice_checks());

        Agent::time_type now{};
        auto step = [&](bool deliver_bob_response) {
            now += std::chrono::milliseconds(20);
            (void)alice.handle_timeout(now);
            while (auto out = alice.poll_write()) {
                (void)bob.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
            }
            (void)bob.handle_timeout(now);
            if (deliver_bob_response) {
                while (auto out = bob.poll_write()) {
                    (void)alice.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
                }
            } else {
                while (bob.poll_write()) {
                    // Simulate the peer going silent: drop its responses.
                }
            }
        };

        for (int i = 0; i < 100 && alice.state() != ChecklistState::Completed; ++i) step(true);
        REQUIRE(alice.state() == ChecklistState::Completed);
        REQUIRE(bob.state() == ChecklistState::Completed);
        (void)drain_events(alice);

        // Healthy phase: bob keeps answering for well over one consent
        // period (100ms) -- no ConsentLost should fire.
        for (int i = 0; i < 20; ++i) step(true);
        CHECK_FALSE(has_kind(drain_events(alice), IceAgentEvent::Kind::ConsentLost));

        // Bob goes silent; after consent_timeout (300ms) with no valid
        // response, alice must report ConsentLost.
        for (int i = 0; i < 30; ++i) step(false);
        CHECK(has_kind(drain_events(alice), IceAgentEvent::Kind::ConsentLost));
    }
}

TEST_SUITE("IceAgent ICE restart (RFC 8445 §9)") {
    TEST_CASE("restart_ice resets state and a fresh generation converges under new credentials") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20060);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20061);

        IceAgentConfig alice_cfg;
        alice_cfg.local = {"aufrag1", "apwd1"};
        alice_cfg.remote = {"bufrag1", "bpwd1"};
        alice_cfg.role = IceRole::Controlling;
        alice_cfg.tiebreaker = 100;
        Agent alice{alice_cfg};

        IceAgentConfig bob_cfg;
        bob_cfg.local = {"bufrag1", "bpwd1"};
        bob_cfg.remote = {"aufrag1", "apwd1"};
        bob_cfg.role = IceRole::Controlled;
        bob_cfg.tiebreaker = 50;
        Agent bob{bob_cfg};

        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());
        (void)bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)bob.handle_write(start_ice_checks());

        pump(alice, bob);
        REQUIRE(alice.state() == ChecklistState::Completed);
        REQUIRE(bob.state() == ChecklistState::Completed);

        (void)alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"}));
        (void)bob.handle_write(restart_ice({"bufrag2", "bpwd2"}, {"aufrag2", "apwd2"}));

        CHECK(alice.checklist().pairs().empty());
        CHECK(bob.checklist().pairs().empty());
        CHECK(alice.state() == ChecklistState::Running);
        CHECK(bob.state() == ChecklistState::Running);

        // Fresh generation: re-add candidates (the same addresses are fine
        // to reuse -- it's the credentials that changed) and start again.
        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());
        (void)bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)bob.handle_write(start_ice_checks());

        pump(alice, bob);
        CHECK(alice.state() == ChecklistState::Completed);
        CHECK(bob.state() == ChecklistState::Completed);
    }

    TEST_CASE("restart_ice closes an in-flight ordinary check without crashing") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20070);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20071);

        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        cfg.role = IceRole::Controlling;
        Agent alice{cfg};

        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());

        Agent::time_type now{};
        now += std::chrono::milliseconds(50);
        (void)alice.handle_timeout(now);          // dispatches the ordinary check
        REQUIRE(alice.poll_write().has_value());  // leave it hanging -- bob never answers

        (void)alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"}));
        CHECK(alice.checklist().pairs().empty());
        CHECK(alice.state() == ChecklistState::Running);

        // A fresh generation still works after the reset.
        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());
        CHECK(alice.checklist().pairs().size() == 1);
    }

    TEST_CASE("restart_ice closes an in-flight consent check without crashing") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20080);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 20081);

        IceAgentConfig alice_cfg;
        alice_cfg.local = {"aufrag", "apwd"};
        alice_cfg.remote = {"bufrag", "bpwd"};
        alice_cfg.role = IceRole::Controlling;
        alice_cfg.consent = true;
        alice_cfg.consent_period = std::chrono::milliseconds(20);
        Agent alice{alice_cfg};

        IceAgentConfig bob_cfg;
        bob_cfg.local = {"bufrag", "bpwd"};
        bob_cfg.remote = {"aufrag", "apwd"};
        bob_cfg.role = IceRole::Controlled;
        Agent bob{bob_cfg};

        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());
        (void)bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)bob.handle_write(start_ice_checks());

        Agent::time_type now{};
        auto step = [&](bool deliver_bob_response) {
            now += std::chrono::milliseconds(10);
            (void)alice.handle_timeout(now);
            while (auto out = alice.poll_write()) {
                (void)bob.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
            }
            (void)bob.handle_timeout(now);
            if (deliver_bob_response) {
                while (auto out = bob.poll_write()) {
                    (void)alice.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
                }
            } else {
                while (bob.poll_write()) {
                }
            }
        };
        for (int i = 0; i < 20 && alice.state() != ChecklistState::Completed; ++i) step(true);
        REQUIRE(alice.state() == ChecklistState::Completed);

        // Let consent checks go out without bob ever answering, so one is
        // left live in alice's consent tracking at restart time.
        for (int i = 0; i < 5; ++i) step(false);

        (void)alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"}));
        CHECK(alice.checklist().pairs().empty());
        CHECK(alice.state() == ChecklistState::Running);
    }
}

TEST_SUITE("IceAgent robustness to malformed/unexpected datagrams") {
    TEST_CASE("handle_read ignores non-STUN garbage and undecodable STUN-shaped datagrams") {
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        Agent agent{cfg};
        const auto local_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21000);
        const auto from_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21001);

        (void)agent.handle_read(
            IceInboundDatagram{local_addr, from_addr, Bytes{std::byte{0xFF}, std::byte{0x00}}});
        CHECK(drain_events(agent).empty());

        Bytes truncated(20, std::byte{0});
        auto* p = as_u8(truncated.data());
        store_be16(p, 0x0001);
        store_be16(p + 2, 4);  // claims a 4-byte body that isn't present
        store_be32(p + 4, kMagicCookie);
        (void)agent.handle_read(IceInboundDatagram{local_addr, from_addr, truncated});
        CHECK(drain_events(agent).empty());
    }

    TEST_CASE("handle_read ignores a response with an unrecognized transaction id") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21010);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21011);
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        cfg.role = IceRole::Controlling;
        Agent alice{cfg};
        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());

        Agent::time_type now{};
        now += std::chrono::milliseconds(50);
        (void)alice.handle_timeout(now);          // dispatches the one ordinary check
        REQUIRE(alice.poll_write().has_value());  // drain it; not needed for this test

        TxnId unknown_txn{};
        for (auto& b : unknown_txn) b = std::byte{0xAB};
        OpenSSLCrypto crypto;
        auto resp = build_check_success_response(
            unknown_txn, TransportAddress::ipv4({1, 2, 3, 4}, 1), "apwd", crypto);
        REQUIRE(resp);
        (void)alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, resp.value()});
        CHECK(drain_events(alice).empty());
        CHECK(alice.state() == ChecklistState::Running);
    }

    TEST_CASE(
        "a non-role-conflict error response on the only pair concludes the checklist Failed") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21020);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21021);
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        cfg.role = IceRole::Controlling;
        Agent alice{cfg};
        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());

        Agent::time_type now{};
        now += std::chrono::milliseconds(50);
        (void)alice.handle_timeout(now);
        auto out = alice.poll_write();
        REQUIRE(out.has_value());
        auto decoded = byoio::stun::decode(to_span(out->bytes));
        REQUIRE(decoded);

        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Error;
        m.txn_id = decoded.value().txn_id;
        m.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{400, "Bad Request"}});
        Bytes encoded = unwrap(encode(m));
        OpenSSLCrypto crypto;
        // Alice signed her outgoing check with Bob's declared password
        // (cfg.remote.pwd); she must verify this response with that same key.
        REQUIRE(add_message_integrity(encoded, to_span(short_term_key("bpwd")), crypto));
        REQUIRE(add_fingerprint(encoded, crypto));
        (void)alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, encoded});

        // The finished transaction is only swept (and conclusion
        // re-evaluated) on the next timeout tick.
        now += std::chrono::milliseconds(50);
        (void)alice.handle_timeout(now);

        CHECK(alice.state() == ChecklistState::Failed);
        CHECK(has_kind(drain_events(alice), IceAgentEvent::Kind::Failed));
    }

    TEST_CASE("a check that never gets a response times out and fails the pair") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21030);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21031);
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        cfg.role = IceRole::Controlling;
        cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(10),
                                     .max_retrans = 1,
                                     .backoff_factor = 1.0,
                                     .final_wait_multiplier = 1.0};
        Agent alice{cfg};
        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        (void)alice.handle_write(start_ice_checks());

        Agent::time_type now{};
        for (int i = 0; i < 5; ++i) {
            now += std::chrono::milliseconds(10);
            (void)alice.handle_timeout(now);
            while (alice.poll_write()) {
                // Drop everything; bob never answers.
            }
        }
        CHECK(alice.state() == ChecklistState::Failed);
        CHECK(has_kind(drain_events(alice), IceAgentEvent::Kind::Failed));
    }
}

TEST_CASE("a failed nomination fails the pair and the checklist (RFC 8445 §7.2.5.3.4)") {
    const auto local = TransportAddress::ipv4({127, 0, 0, 1}, 26000);
    const auto first = TransportAddress::ipv4({127, 0, 0, 1}, 26001);
    const auto fallback = TransportAddress::ipv4({127, 0, 0, 1}, 26002);
    IceAgentConfig config;
    config.local = {"alice", "alice-password"};
    config.remote = {"bob", "bob-password"};
    config.role = IceRole::Controlling;
    config.consent = false;
    config.retx_policy = RetxPolicy{
        .rto = std::chrono::milliseconds(10), .max_retrans = 1, .final_wait_multiplier = 1.0};
    Agent::time_type now{};
    Agent alice(config);
    auto peer_config = config;
    peer_config.local = config.remote;
    peer_config.remote = config.local;
    peer_config.role = IceRole::Controlled;
    peer_config.lite = true;
    Agent bob(peer_config);
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(local, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(first, kComponentRtp))));
    auto second = host_candidate(fallback, kComponentRtp);
    --second.priority;
    REQUIRE(alice.handle_write(add_remote_candidate(second)));
    REQUIRE(bob.handle_write(add_local_candidate(host_candidate(first, kComponentRtp))));
    REQUIRE(bob.handle_write(add_local_candidate(second)));
    REQUIRE(bob.handle_write(add_remote_candidate(host_candidate(local, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    REQUIRE(bob.handle_write(start_ice_checks()));
    int lost_nominations = 0, fallback_nominations = 0;
    for (int tick = 0; tick < 400; ++tick) {
        now += std::chrono::milliseconds(5);
        REQUIRE(alice.handle_timeout(now));
        while (auto packet = alice.poll_write()) {
            auto message = decode(to_span(packet->bytes));
            REQUIRE(message);
            bool nomination = false;
            for (const auto& attribute : message.value().attrs)
                nomination |= attribute.type == kAttrUseCandidate;
            if (nomination && packet->to == first) {
                ++lost_nominations;
                continue;  // nomination to `first` is always lost
            }
            if (nomination && packet->to == fallback) ++fallback_nominations;
            REQUIRE(bob.handle_read({packet->to, packet->local, packet->bytes}));
        }
        REQUIRE(bob.handle_timeout(now));
        route(bob, alice);
        // §7.2.5.3.4: the checklist is Failed the moment the nomination
        // request fails -- no fallback nomination, no indefinite retries.
        if (alice.state() == ChecklistState::Failed) break;
    }
    CHECK(lost_nominations > 0);
    // The failed nomination is terminal for the whole checklist: the
    // higher-priority pair never gets re-nominated and the (still-valid)
    // fallback pair never gets nominated at all.
    CHECK(fallback_nominations == 0);
    CHECK(alice.state() == ChecklistState::Failed);
    REQUIRE(alice.handle_timeout(now + std::chrono::milliseconds(5)));
    CHECK(has_kind(drain_events(alice), IceAgentEvent::Kind::Failed));
    // The nominated pair itself: out of the valid list (Failed). Other
    // pairs keep their own states (Waiting/Frozen/Succeeded) -- §7.2.5.3.4
    // fails the nominated pair and the checklist, not every pair.
    bool first_failed = false, fallback_failed = false;
    for (const auto& pr : alice.checklist().pairs()) {
        if (pr.remote.address == first && pr.state == CandidatePairState::Failed)
            first_failed = true;
        if (pr.remote.address == fallback && pr.state == CandidatePairState::Failed)
            fallback_failed = true;
    }
    CHECK(first_failed);
    CHECK(!fallback_failed);
}

// §7.2.5.3.4, second paragraph: on the controlled side, a triggered check
// spawned by an inbound USE-CANDIDATE that fails must equally fail the pair
// and the checklist.
TEST_CASE("a failed USE-CANDIDATE-triggered check fails the checklist (controlled side)") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26030);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26031);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.trickle = true;  // candidates may still arrive: only the §7.2.5.3.4
                         // latch -- not derived exhaustion -- may fail this.
    cfg.retx_policy = RetxPolicy{
        .rto = std::chrono::milliseconds(10), .max_retrans = 1, .final_wait_multiplier = 1.0};
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    OpenSSLCrypto crypto;

    // Inbound USE-CANDIDATE check from the peer: creates the pair (or finds
    // it), queues the triggered check and latches the pending nomination.
    // The peer never answers anything in this test.
    const auto req = build_check_request(TxnId{}, /*sender's ufrag=*/"bob", cfg.local,
                                         /*priority=*/100, IceRole::Controlling,
                                         /*tiebreaker=*/7, /*use_candidate=*/true, crypto);
    REQUIRE(req);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, req.value()}));
    // The success RESPONSE to the peer still leaves; only the peer's silence
    // (the triggered check's own timeout) matters below.
    Agent::time_type now{};
    for (int tick = 0; tick < 400 && alice.state() != ChecklistState::Failed; ++tick) {
        now += std::chrono::milliseconds(5);
        REQUIRE(alice.handle_timeout(now));
        while (alice.poll_write()) {
        }
    }
    CHECK(alice.state() == ChecklistState::Failed);
    // (In trickle mode the Failed *event* additionally waits for both
    // sides' end-of-candidates; the §7.2.5.3.4 guarantee is the latch.)
}

// RFC 7675 §5.2: "Consent ... is immediately revoked by an authenticated
// STUN response with error code Forbidden (403)" -- not only by expiry.
TEST_CASE("an authenticated 403 revokes consent immediately (RFC 7675 §5.2)") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26040);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26041);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    cfg.consent = true;
    cfg.consent_period = std::chrono::seconds(5);
    cfg.consent_timeout = std::chrono::seconds(30);
    Agent alice{cfg}, bob{[&] {
        auto pc = cfg;
        pc.local = cfg.remote;
        pc.remote = cfg.local;
        pc.role = IceRole::Controlled;
        pc.lite = true;
        return pc;
    }()};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    REQUIRE(bob.handle_write(start_ice_checks()));
    Agent::time_type now{};
    for (int tick = 0; tick < 400 && alice.state() != ChecklistState::Completed; ++tick) {
        now += std::chrono::milliseconds(5);
        REQUIRE(alice.handle_timeout(now));
        route(alice, bob);
        REQUIRE(bob.handle_timeout(now));
        route(bob, alice);
    }
    REQUIRE(alice.state() == ChecklistState::Completed);
    (void)drain_events(alice);
    OpenSSLCrypto crypto;

    // Advance until the next consent check goes out. The interval is
    // randomized ([0.8, 1.2) x 5s, seeded from the random tiebreaker), so
    // poll for it instead of assuming a schedule.
    auto next_outbound = [&]() -> std::optional<IceOutboundDatagram> {
        for (int tick = 0; tick < 400; ++tick) {
            now += std::chrono::milliseconds(25);
            REQUIRE(alice.handle_timeout(now));
            if (auto o = alice.poll_write()) return o;
        }
        return std::nullopt;
    };
    auto consent_req = next_outbound();
    REQUIRE(consent_req.has_value());
    auto decoded = byoio::stun::decode(to_span(consent_req->bytes));
    REQUIRE(decoded);

    // Unsigned 403: discarded by response validation, consent stands.
    StunMessage forged;
    forged.method = kMethodBinding;
    forged.cls = MsgClass::Error;
    forged.txn_id = decoded.value().txn_id;
    forged.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{403, "Forbidden"}});
    REQUIRE(alice.handle_read(
        IceInboundDatagram{alice_addr, bob_addr, unwrap(byoio::stun::encode(forged))}));
    REQUIRE(alice.handle_timeout(now + std::chrono::milliseconds(5)));
    CHECK(!has_kind(drain_events(alice), IceAgentEvent::Kind::ConsentLost));

    // Authenticated 403: the transaction stays pending after the discarded
    // forgery and retransmits the same request; catch that retransmission
    // (same transaction id) and answer it with a signed 403.
    auto retransmit = next_outbound();
    REQUIRE(retransmit.has_value());
    forged.txn_id = byoio::stun::decode(to_span(retransmit->bytes)).value().txn_id;
    Bytes err_bytes = unwrap(byoio::stun::encode(forged));
    REQUIRE(add_message_integrity(err_bytes, to_span(short_term_key("bob-password")), crypto));
    REQUIRE(add_fingerprint(err_bytes, crypto));
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, std::move(err_bytes)}));
    REQUIRE(alice.handle_timeout(now + std::chrono::milliseconds(10)));
    CHECK(has_kind(drain_events(alice), IceAgentEvent::Kind::ConsentLost));
}

// close() is terminal: no timer drive, inbound packet or command may
// produce traffic or events afterwards.
TEST_CASE("close() is terminal for the agent") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26050);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26051);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    CHECK(alice.poll_write().has_value());  // alive before close

    REQUIRE(alice.close());
    now += std::chrono::milliseconds(500);
    REQUIRE(alice.handle_timeout(now));
    CHECK(!alice.poll_write().has_value());
    CHECK(!alice.poll_event().has_value());
    CHECK(!alice.poll_timeout().has_value());
    REQUIRE(alice.handle_read(IceInboundDatagram{
        alice_addr, bob_addr, Bytes{std::byte{0x00}, std::byte{0x01}, std::byte{0x02}}}));
    CHECK(!alice.poll_write().has_value());
    CHECK(!alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)))
               .has_value());
    REQUIRE(alice.handle_timeout(now + std::chrono::milliseconds(1000)));
    CHECK(!alice.poll_write().has_value());
    CHECK(!alice.poll_event().has_value());
}

// The §7.3.1.1 repair where this agent (Controlled, larger tiebreaker)
// switches to Controlling AFTER its pair already succeeded: no new check
// event can ever fire for a Succeeded pair (Checklist::trigger() no-ops), so
// nomination must be kicked by the role switch itself -- otherwise neither
// side ever nominates and the session deadlocks.
TEST_CASE("a role switch to Controlling on inbound glare nominates already-valid pairs") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26010);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26011);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.tiebreaker = 10;
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    OpenSSLCrypto crypto;

    // Drive alice's own check to success so the pair is valid while she is
    // still Controlled (no nomination can come from her side yet).
    Agent::time_type now{};
    now += std::chrono::milliseconds(50);
    REQUIRE(alice.handle_timeout(now));
    auto out = alice.poll_write();
    REQUIRE(out.has_value());
    auto decoded = byoio::stun::decode(to_span(out->bytes));
    REQUIRE(decoded);
    StunMessage ok;
    ok.method = kMethodBinding;
    ok.cls = MsgClass::Success;
    ok.txn_id = decoded.value().txn_id;
    ok.attrs.push_back(Attr{kAttrXorMappedAddress, XorMappedAddr{alice_addr}});
    Bytes ok_bytes = unwrap(encode(ok));
    REQUIRE(add_message_integrity(ok_bytes, to_span(short_term_key("bob-password")), crypto));
    REQUIRE(add_fingerprint(ok_bytes, crypto));
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, ok_bytes}));
    bool any_use_candidate = false;
    while (auto o = alice.poll_write()) {
        auto m = byoio::stun::decode(to_span(o->bytes));
        if (m) {
            for (const auto& a : m.value().attrs) any_use_candidate |= a.type == kAttrUseCandidate;
        }
    }
    REQUIRE(!any_use_candidate);  // Controlled: nothing nominated yet
    bool pair_valid = false;
    for (const auto& pr : alice.checklist().pairs()) {
        pair_valid |= pr.state == CandidatePairState::Succeeded;
    }
    REQUIRE(pair_valid);

    // Inbound glare: the peer (also Controlled, smaller tiebreaker) sends a
    // check carrying ICE-CONTROLLED. Alice (Controlled, tb 10 >= 5) must
    // switch to Controlling -- and immediately nominate her valid pair.
    const auto glare = build_check_request(TxnId{}, /*sender's ufrag=*/"bob",
                                           /*target creds=*/cfg.local,
                                           /*priority=*/100, IceRole::Controlled,
                                           /*tiebreaker=*/5, /*use_candidate=*/false, crypto);
    REQUIRE(glare);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, glare.value()}));
    CHECK(alice.role() == IceRole::Controlling);
    bool nomination_sent = false;
    while (auto o = alice.poll_write()) {
        auto m = byoio::stun::decode(to_span(o->bytes));
        if (!m) continue;
        for (const auto& a : m.value().attrs) {
            nomination_sent |= a.type == kAttrUseCandidate;
        }
    }
    CHECK(nomination_sent);
}

// Regression: a second start() used to re-run checklist_.initialize(),
// re-sorting and re-indexing pairs_ while nominating_/nominated_pair_/
// pending_nomination_/checked_pairs_ still held indices into the old
// ordering -- Checklist::pair() (pairs_.at) would then throw
// std::out_of_range or act on the wrong pair.
TEST_CASE("a second start is rejected instead of re-initializing the checklist") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26020);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26021);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    const auto again = alice.handle_write(start_ice_checks());
    REQUIRE(!again.has_value());
    CHECK(again.error().message.value_or("").find("already started") != std::string::npos);
}

TEST_CASE("ICE checklist cap retains highest priority initial and trickled pairs") {
    IceAgentConfig cfg;
    cfg.local = {"local", "local-secret"};
    cfg.remote = {"remote", "remote-secret"};
    cfg.trickle = true;
    cfg.max_candidate_pairs = 2;
    Agent agent{cfg};
    const auto local = host_candidate(TransportAddress::ipv4({192, 0, 2, 1}, 1000), 1);
    REQUIRE(agent.handle_write(add_local_candidate(local)));
    for (unsigned i = 1; i <= 5; ++i) {
        auto remote = host_candidate(
            TransportAddress::ipv4({198, 51, 100, 1}, static_cast<std::uint16_t>(2000 + i)), 1);
        remote.priority = i * 100;
        REQUIRE(agent.handle_write(add_remote_candidate(remote)));
    }
    REQUIRE(agent.handle_write(start_ice_checks()));
    REQUIRE(agent.checklist().pairs().size() == 2);
    for (const auto& pair : agent.checklist().pairs()) CHECK(pair.remote.priority >= 400);
    auto remote = host_candidate(TransportAddress::ipv4({198, 51, 100, 1}, 3000), 1);
    remote.priority = 600;
    REQUIRE(agent.handle_write(add_remote_candidate(remote)));
    REQUIRE(agent.checklist().pairs().size() == 2);
    for (const auto& pair : agent.checklist().pairs()) CHECK(pair.remote.priority >= 500);
    REQUIRE(agent.handle_timeout(Agent::time_type{}));
    auto request = agent.poll_write();
    REQUIRE(request.has_value());
    remote.address.port = 4000;
    remote.base = remote.address;
    remote.priority = 700;
    REQUIRE(agent.handle_write(add_remote_candidate(remote)));
    REQUIRE(agent.checklist().pairs().size() == 2);
    bool retained_active = false;
    for (const auto& pair : agent.checklist().pairs()) {
        if (pair.remote.address == request->to) {
            retained_active = true;
            CHECK(pair.state == CandidatePairState::InProgress);
        }
    }
    CHECK(retained_active);
}

TEST_CASE("ICE check response constructs a mapped valid candidate and nominates through its base") {
    IceAgentConfig cfg;
    cfg.local = {"local", "local-secret"};
    cfg.remote = {"remote", "remote-secret"};
    cfg.max_candidate_pairs = 1;
    Agent agent{cfg};
    const auto base = TransportAddress::ipv4({192, 0, 2, 1}, 1000);
    const auto remote = TransportAddress::ipv4({198, 51, 100, 1}, 2000);
    const auto mapped = TransportAddress::ipv4({203, 0, 113, 1}, 3000);
    REQUIRE(agent.handle_write(add_local_candidate(host_candidate(base, 1))));
    auto expected_type = CandidateType::PeerReflexive;
    SUBCASE("new peer-reflexive mapping") {}
    SUBCASE("reuse known server-reflexive mapping") {
        expected_type = CandidateType::ServerReflexive;
        auto known = candidate_of(CandidateType::ServerReflexive, mapped, base, 1, "srflx");
        REQUIRE(agent.handle_write(add_local_candidate(known)));
    }
    REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(remote, 1))));
    REQUIRE(agent.handle_write(start_ice_checks()));
    REQUIRE(agent.handle_timeout(Agent::time_type{}));
    auto request = agent.poll_write();
    REQUIRE(request.has_value());
    const auto decoded = byoio::stun::decode(to_span(request->bytes));
    REQUIRE(decoded.has_value());
    std::uint32_t advertised = 0;
    for (const auto& a : decoded.value().attrs)
        if (a.type == kAttrPriority) advertised = std::get<Priority>(a.value).value;
    CHECK(advertised == compute_priority(CandidateType::PeerReflexive, 65535, 1));
    OpenSSLCrypto crypto;
    const auto response =
        build_check_success_response(decoded.value().txn_id, mapped, cfg.remote.pwd, crypto);
    REQUIRE(response.has_value());
    REQUIRE(agent.handle_read({base, remote, response.value()}));
    REQUIRE(agent.checklist().pairs().size() == 1);
    const auto& valid = agent.checklist().pair(0);
    CHECK(valid.local.address == mapped);
    CHECK(valid.local.base == base);
    CHECK(valid.local.type == expected_type);
    if (valid.local.type == CandidateType::PeerReflexive)
        CHECK(valid.local.priority == advertised);
    else
        CHECK(valid.local.type == CandidateType::ServerReflexive);
    auto nomination = agent.poll_write();
    REQUIRE(nomination.has_value());
    CHECK(nomination->local == base);
    CHECK(nomination->to == remote);
}

TEST_CASE(
    "ICE authenticated inbound peer-reflexive pairs obey the cap but still receive responses") {
    IceAgentConfig cfg;
    cfg.local = {"local", "local-secret"};
    cfg.remote = {"remote", "remote-secret"};
    cfg.role = IceRole::Controlled;
    cfg.max_candidate_pairs = 2;
    cfg.trickle = true;
    Agent agent{cfg};
    const auto base = TransportAddress::ipv4({192, 0, 2, 1}, 1000);
    REQUIRE(agent.handle_write(add_local_candidate(host_candidate(base, 1))));
    REQUIRE(agent.handle_write(start_ice_checks()));
    OpenSSLCrypto crypto;
    for (unsigned i = 1; i <= 5; ++i) {
        const auto peer_addr =
            TransportAddress::ipv4({198, 51, 100, 1}, static_cast<std::uint16_t>(2000 + i));
        const auto request = build_check_request(random_txn_id(crypto), cfg.remote.ufrag, cfg.local,
                                                 i * 100, IceRole::Controlling, 100, false, crypto);
        REQUIRE(request.has_value());
        REQUIRE(agent.handle_read({base, peer_addr, request.value()}));
        auto response = agent.poll_write();
        REQUIRE(response.has_value());
        CHECK(byoio::stun::decode(to_span(response->bytes)).value().cls == MsgClass::Success);
        CHECK(agent.checklist().pairs().size() <= 2);
    }
    for (const auto& pair : agent.checklist().pairs()) CHECK(pair.remote.priority >= 400);
    REQUIRE(agent.handle_timeout(Agent::time_type{}));
    auto check = agent.poll_write();
    REQUIRE(check.has_value());
    // A replaced slot must not retain an old peer's queued trigger.
    CHECK(check->to.port >= 2004);
}

TEST_CASE("ICE defaults to at most 100 pairs and normalizes a zero configured cap") {
    IceAgentConfig cfg;
    std::size_t expected = 100;
    SUBCASE("default cap") {}
    SUBCASE("zero cap") {
        cfg.max_candidate_pairs = 0;
        expected = 1;
    }
    Agent agent{cfg};
    REQUIRE(agent.handle_write(
        add_local_candidate(host_candidate(TransportAddress::ipv4({192, 0, 2, 1}, 1000), 1))));
    for (unsigned i = 0; i < 110; ++i)
        REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(
            TransportAddress::ipv4({198, 51, 100, 1}, static_cast<std::uint16_t>(2000 + i)), 1))));
    REQUIRE(agent.handle_write(start_ice_checks()));
    CHECK(agent.checklist().pairs().size() == expected);
}

// RFC 8445 §7.3.1.4: a triggered check replaces an in-flight one, but the
// agent "retains the ability to accept its response until the transaction
// times out". Regression: the replacement used to discard the old
// transaction outright, so a response to the superseded check was dropped
// and repeated triggers on a slow path could livelock the pair forever.
TEST_CASE("a response to a superseded check still completes the pair") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26060);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26061);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    OpenSSLCrypto crypto;

    auto inbound = [&]() {
        const auto req = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling,
                                             7, false, crypto);
        REQUIRE(req);
        REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, req.value()}));
    };

    // First inbound check -> triggered check #1. The agent also emits its
    // success response to Bob's request, so filter for the Binding
    // *request* (the triggered check itself) when capturing the id.
    inbound();
    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    TxnId first_txn{};
    bool captured = false;
    while (auto out = alice.poll_write()) {
        auto m = byoio::stun::decode(to_span(out->bytes));
        REQUIRE(m);
        if (m.value().cls == MsgClass::Request) {
            first_txn = m.value().txn_id;
            captured = true;
        }
    }
    REQUIRE(captured);

    // Second inbound check re-triggers the pair; the next Ta tick (50ms
    // pacing) dispatches a replacement check that retires transaction #1.
    inbound();
    now += std::chrono::milliseconds(60);
    REQUIRE(alice.handle_timeout(now));
    bool saw_replacement = false;
    while (auto out = alice.poll_write()) {
        auto m = byoio::stun::decode(to_span(out->bytes));
        REQUIRE(m);
        saw_replacement |= m.value().cls == MsgClass::Request && m.value().txn_id != first_txn;
    }
    REQUIRE(saw_replacement);

    // A success answering the *superseded* transaction must still be
    // accepted: the pair becomes valid (Succeeded).
    auto resp = build_check_success_response(first_txn, alice_addr, "bob-password", crypto);
    REQUIRE(resp);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, resp.value()}));
    bool succeeded = false;
    for (const auto& pr : alice.checklist().pairs()) {
        succeeded |= pr.state == CandidatePairState::Succeeded;
    }
    CHECK(succeeded);
}

// ===== Third-review Batch A =====

// P1-1a: a retired transaction must not touch a restarted checklist. Old-
// generation responses would index the new pair ordering (out_of_range or
// wrong-pair success).
TEST_CASE("a retired check's response after restart() is ignored") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26070);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26071);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    OpenSSLCrypto crypto;

    auto inbound = [&]() {
        const auto req = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling,
                                             7, false, crypto);
        REQUIRE(req);
        REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, req.value()}));
    };
    inbound();
    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    TxnId first_txn{};
    bool captured = false;
    while (auto out = alice.poll_write()) {
        auto m = byoio::stun::decode(to_span(out->bytes));
        REQUIRE(m);
        if (m.value().cls == MsgClass::Request) {
            first_txn = m.value().txn_id;
            captured = true;
        }
    }
    REQUIRE(captured);
    inbound();  // supersedes -> first_txn retired
    now += std::chrono::milliseconds(60);
    REQUIRE(alice.handle_timeout(now));
    while (alice.poll_write()) {
    }

    // Restart under fresh credentials; rebuild the checklist.
    REQUIRE(
        alice.handle_write(restart_ice({"alice", "new-password"}, {"bob", "new-peer-password"})));
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));

    // Late authenticated success for the OLD generation's transaction: it
    // must neither throw nor mark the new-generation pair Succeeded. It is
    // signed with the OLD peer password (the retired transaction's key).
    auto resp = build_check_success_response(first_txn, alice_addr, "bob-password", crypto);
    REQUIRE(resp);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, resp.value()}));
    bool any_succeeded = false;
    for (const auto& pr : alice.checklist().pairs()) {
        any_succeeded |= pr.state == CandidatePairState::Succeeded;
    }
    CHECK(!any_succeeded);
}

// P1-1b: a retired success proves the pair; the live replacement's timeout
// must not regress it to Failed (§7.2.5.3.2).
TEST_CASE("a replacement check's timeout does not regress a retired-proven pair") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26080);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26081);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.retx_policy = RetxPolicy{
        .rto = std::chrono::milliseconds(10), .max_retrans = 1, .final_wait_multiplier = 1.0};
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    OpenSSLCrypto crypto;

    auto inbound = [&]() {
        const auto req = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling,
                                             7, false, crypto);
        REQUIRE(req);
        REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, req.value()}));
    };
    inbound();
    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    TxnId first_txn{};
    bool captured = false;
    while (auto out = alice.poll_write()) {
        auto m = byoio::stun::decode(to_span(out->bytes));
        REQUIRE(m);
        if (m.value().cls == MsgClass::Request) {
            first_txn = m.value().txn_id;
            captured = true;
        }
    }
    REQUIRE(captured);
    inbound();  // replacement retires the first transaction
    now += std::chrono::milliseconds(60);
    REQUIRE(alice.handle_timeout(now));
    while (alice.poll_write()) {
    }

    // The superseded transaction's response arrives: pair becomes valid.
    auto resp = build_check_success_response(first_txn, alice_addr, "bob-password", crypto);
    REQUIRE(resp);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, resp.value()}));
    bool succeeded = false;
    for (const auto& pr : alice.checklist().pairs()) {
        succeeded |= pr.state == CandidatePairState::Succeeded;
    }
    REQUIRE(succeeded);

    // The live replacement times out: the proven pair stays valid.
    now += std::chrono::milliseconds(500);
    REQUIRE(alice.handle_timeout(now));
    now += std::chrono::milliseconds(500);
    REQUIRE(alice.handle_timeout(now));
    bool regressed = false;
    for (const auto& pr : alice.checklist().pairs()) {
        regressed |= pr.state == CandidatePairState::Failed;
    }
    CHECK(!regressed);
    CHECK(alice.state() != ChecklistState::Failed);
}

// P2-1: the terminal Failed latch stops scheduling, nominating and consent.
TEST_CASE("after the terminal Failed event the agent emits no further traffic") {
    const auto local = TransportAddress::ipv4({127, 0, 0, 1}, 26090);
    const auto first = TransportAddress::ipv4({127, 0, 0, 1}, 26091);
    const auto second = TransportAddress::ipv4({127, 0, 0, 1}, 26092);
    IceAgentConfig config;
    config.local = {"alice", "alice-password"};
    config.remote = {"bob", "bob-password"};
    config.role = IceRole::Controlling;
    config.consent = false;
    config.retx_policy = RetxPolicy{
        .rto = std::chrono::milliseconds(10), .max_retrans = 1, .final_wait_multiplier = 1.0};
    Agent::time_type now{};
    Agent alice(config);
    auto peer_config = config;
    peer_config.local = config.remote;
    peer_config.remote = config.local;
    peer_config.role = IceRole::Controlled;
    peer_config.lite = true;
    Agent bob(peer_config);
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(local, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(first, kComponentRtp))));
    auto second_c = host_candidate(second, kComponentRtp);
    --second_c.priority;
    REQUIRE(alice.handle_write(add_remote_candidate(second_c)));
    REQUIRE(bob.handle_write(add_local_candidate(host_candidate(first, kComponentRtp))));
    REQUIRE(bob.handle_write(add_local_candidate(second_c)));
    REQUIRE(bob.handle_write(add_remote_candidate(host_candidate(local, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    REQUIRE(bob.handle_write(start_ice_checks()));
    bool failed_seen = false;
    for (int tick = 0; tick < 400 && !failed_seen; ++tick) {
        now += std::chrono::milliseconds(5);
        REQUIRE(alice.handle_timeout(now));
        while (auto packet = alice.poll_write()) {
            auto message = decode(to_span(packet->bytes));
            REQUIRE(message);
            bool nomination = false;
            for (const auto& attribute : message.value().attrs)
                nomination |= attribute.type == kAttrUseCandidate;
            if (nomination && packet->to == first) continue;  // always lost
            REQUIRE(bob.handle_read({packet->to, packet->local, packet->bytes}));
        }
        REQUIRE(bob.handle_timeout(now));
        route(bob, alice);
        failed_seen |= has_kind(drain_events(alice), IceAgentEvent::Kind::Failed);
    }
    REQUIRE(failed_seen);
    (void)alice.poll_write();  // drain anything queued with the event

    // Terminal: no later timer drive may produce checks, nominations or
    // any other traffic (the second pair still has Waiting work to do).
    for (int tick = 0; tick < 20; ++tick) {
        now += std::chrono::milliseconds(50);
        REQUIRE(alice.handle_timeout(now));
        CHECK(!alice.poll_write().has_value());
    }
}

// P2-2: repeat inbound USE-CANDIDATE must not re-emit Nominated nor refresh
// consent (RFC 7675 §5.1: only a matched response refreshes).
TEST_CASE("repeat USE-CANDIDATE does not keep consent alive") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26100);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26101);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.consent = true;
    cfg.consent_period = std::chrono::seconds(2);
    cfg.consent_timeout = std::chrono::seconds(10);
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));

    // Peer nominates: inbound USE-CANDIDATE + answer our triggered check.
    auto nominate = [&]() {
        const auto req = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling,
                                             7, true, crypto);
        REQUIRE(req);
        REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, req.value()}));
    };
    nominate();
    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    auto triggered_req = [&]() -> std::optional<IceOutboundDatagram> {
        while (auto out = alice.poll_write()) {
            auto m = byoio::stun::decode(to_span(out->bytes));
            REQUIRE(m);
            if (m.value().cls == MsgClass::Request) return out;
        }
        return std::nullopt;
    }();
    REQUIRE(triggered_req.has_value());
    auto resp = build_check_success_response(
        byoio::stun::decode(to_span(triggered_req->bytes)).value().txn_id, alice_addr,
        "bob-password", crypto);
    REQUIRE(resp);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, resp.value()}));
    REQUIRE(alice.handle_timeout(now + std::chrono::milliseconds(5)));
    CHECK(has_kind(drain_events(alice), IceAgentEvent::Kind::Nominated));
    REQUIRE(alice.state() == ChecklistState::Completed);

    // 60s of lost consent responses, with the peer re-nominating every 10s.
    // Only a matched response refreshes consent: ConsentLost must fire on
    // schedule and Nominated must not repeat.
    int nominated_events = 0;
    bool consent_lost = false;
    for (int tick = 0; tick < 60 && !consent_lost; ++tick) {
        now += std::chrono::seconds(1);
        REQUIRE(alice.handle_timeout(now));
        while (alice.poll_write()) {
        }  // consent checks go unanswered
        if (tick % 10 == 0) nominate();
        const auto evs = drain_events(alice);
        nominated_events += static_cast<int>(has_kind(evs, IceAgentEvent::Kind::Nominated));
        consent_lost = has_kind(evs, IceAgentEvent::Kind::ConsentLost);
    }
    CHECK(nominated_events == 0);
    CHECK(consent_lost);
}

// P2-4: a USE-CANDIDATE accepted before Start() nominates once the rebuilt
// checklist's reciprocal check succeeds.
TEST_CASE("a pre-Start USE-CANDIDATE survives start()") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26110);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26111);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));

    // Nomination request arrives before start_ice_checks().
    const auto req =
        build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling, 7, true, crypto);
    REQUIRE(req);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, req.value()}));
    REQUIRE(alice.handle_write(start_ice_checks()));

    // Our reciprocal triggered check succeeds -> the pair is valid AND
    // nominated (the pending pre-Start nomination reapplies).
    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    std::optional<IceOutboundDatagram> triggered_req;
    while (auto out = alice.poll_write()) {
        auto m = byoio::stun::decode(to_span(out->bytes));
        REQUIRE(m);
        if (m.value().cls == MsgClass::Request) {
            triggered_req = out;
            break;
        }
    }
    REQUIRE(triggered_req.has_value());
    auto resp = build_check_success_response(
        byoio::stun::decode(to_span(triggered_req->bytes)).value().txn_id, alice_addr,
        "bob-password", crypto);
    REQUIRE(resp);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, resp.value()}));
    REQUIRE(alice.handle_timeout(now + std::chrono::milliseconds(5)));
    CHECK(has_kind(drain_events(alice), IceAgentEvent::Kind::Nominated));
    CHECK(alice.state() == ChecklistState::Completed);
}

// P2-1 (v0.6.0 review): a lite agent that accepted USE-CANDIDATE before
// start() had already concluded; start() then rebuilt the checklist without
// clearing that conclusion or re-anchoring the nominated pair, leaving a
// Running checklist no further event would ever complete (hang).
TEST_CASE("a lite pre-Start USE-CANDIDATE still concludes after start() rebuilds the checklist") {
    const auto lite_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26160);
    const auto peer_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26161);
    IceAgentConfig cfg;
    cfg.local = {"lite", "lite-password"};
    cfg.remote = {"peer", "peer-password"};
    cfg.role = IceRole::Controlled;
    cfg.lite = true;
    Agent lite{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(lite_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(add_remote_candidate(host_candidate(peer_addr, kComponentRtp))));

    // The nomination lands before start_ice_checks().
    const auto req = build_check_request(TxnId{}, "peer", cfg.local, 100, IceRole::Controlling, 7,
                                         /*use_candidate=*/true, crypto);
    REQUIRE(req);
    REQUIRE(lite.handle_read(IceInboundDatagram{lite_addr, peer_addr, req.value()}));
    CHECK(has_kind(drain_events(lite), IceAgentEvent::Kind::Completed));

    REQUIRE(lite.handle_write(start_ice_checks()));
    // start() re-anchors the nomination on the rebuilt checklist (the old
    // indices are meaningless) and restores the conclusion -- WITHOUT
    // replaying Nominated/Completed the consumer already saw for this
    // generation (v0.7.0 re-reviewed the re-emission as a duplicate-event
    // defect). The session is not a hung Running checklist and stays quiet.
    const auto evs = drain_events(lite);
    CHECK(evs.empty());
    CHECK(lite.state() == ChecklistState::Completed);
    CHECK(!lite.poll_timeout().has_value());
}

// P2-5 (v0.7.0 review): an accepted pre-Start nomination must survive the
// pair cap applied by start()'s rebuild. The cap keeps only the
// top-priority pairs, so a nominated-but-lower-priority pair was silently
// evicted and the re-apply had nothing to restore (a hung Running session).
TEST_CASE("an accepted pre-Start nomination survives the candidate-pair cap") {
    const auto local_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26196);
    const auto remote_hi = TransportAddress::ipv4({127, 0, 0, 1}, 26197);
    const auto remote_lo = TransportAddress::ipv4({127, 0, 0, 1}, 26198);
    IceAgentConfig cfg;
    cfg.local = {"lite", "lite-password"};
    cfg.remote = {"peer", "peer-password"};
    cfg.role = IceRole::Controlled;
    cfg.lite = true;
    cfg.max_candidate_pairs = 1;
    Agent lite{cfg};
    OpenSSLCrypto crypto;
    auto remote = [](TransportAddress a, std::uint32_t prio) {
        Candidate c = host_candidate(a, kComponentRtp);
        c.priority = prio;
        return c;
    };
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(local_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(add_remote_candidate(remote(remote_hi, 200))));
    REQUIRE(lite.handle_write(add_remote_candidate(remote(remote_lo, 100))));

    // The peer nominates over the lower-priority remote candidate.
    const auto req = build_check_request(TxnId{}, "peer", cfg.local, 100, IceRole::Controlling, 7,
                                         /*use_candidate=*/true, crypto);
    REQUIRE(req);
    REQUIRE(lite.handle_read(IceInboundDatagram{local_addr, remote_lo, req.value()}));
    (void)drain_events(lite);  // the pre-Start Nominated/Completed

    REQUIRE(lite.handle_write(start_ice_checks()));
    // The accepted pair displaced the higher-priority one: the session is
    // Complete on the *nominated* pair, not hung Running on the survivor.
    CHECK(drain_events(lite).empty());  // no replayed lifecycle events
    CHECK(lite.state() == ChecklistState::Completed);
}

// P2-6 (v0.7.0 review): retired transactions are only removed by timeout
// drives, so poll_timeout() must advertise their deadlines; after
// conclusion with consent off, the agent otherwise reports no wake-up
// while retired state stays live forever.
TEST_CASE("retired transactions keep a cleanup wake-up after conclusion") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26204);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26205);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.consent = false;
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(100),
                                 .max_total_time = std::chrono::milliseconds(1000)};
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));

    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    // Drain and discard the first check's request: once the transaction
    // retires, its retransmissions are drained internally, but this
    // already-queued datagram would otherwise be answered below and
    // complete the retired transaction early (correctly, per §7.3.1.4 --
    // just not what this scheduling test wants).
    while (alice.poll_write()) {
    }

    // An inbound check triggers a replacement for the in-flight one; the
    // original retires (§7.3.1.4).
    auto trigger =
        build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling, 7, false, crypto);
    REQUIRE(trigger);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, trigger.value()}));
    now += std::chrono::milliseconds(50);
    REQUIRE(alice.handle_timeout(now));

    // Answer the (triggered) check, then let the peer nominate us: the
    // session concludes while the retired transaction is still live.
    bool answered = false, nominated = false;
    for (int tick = 0; tick < 20 && !nominated; ++tick) {
        now += std::chrono::milliseconds(50);
        REQUIRE(alice.handle_timeout(now));
        while (auto out = alice.poll_write()) {
            auto m = byoio::stun::decode(to_span(out->bytes));
            REQUIRE(m);
            if (m.value().cls != MsgClass::Request) continue;
            auto resp =
                build_check_success_response(m.value().txn_id, out->local, "bob-password", crypto);
            REQUIRE(resp);
            REQUIRE(alice.handle_read(IceInboundDatagram{out->local, bob_addr, resp.value()}));
            answered = true;
        }
        if (answered) {
            auto nom = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling, 7,
                                           true, crypto);
            REQUIRE(nom);
            REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, nom.value()}));
        }
        while (auto ev = alice.poll_event()) {
            nominated |= ev->kind == IceAgentEvent::Kind::Nominated;
        }
    }
    REQUIRE(nominated);
    REQUIRE(alice.state() == ChecklistState::Completed);

    // Concluded + no consent: the only legitimate wake-up is the retired
    // transaction's expiry. Driving only advertised deadlines must drain
    // it and then leave nothing to wake up for.
    int wakes = 0;
    for (int i = 0; i < 100; ++i) {
        auto wake = alice.poll_timeout();
        if (!wake) break;
        ++wakes;
        now = *wake;
        REQUIRE(alice.handle_timeout(now));
    }
    CHECK(wakes > 0);                          // the retired deadline was reported
    CHECK(!alice.poll_timeout().has_value());  // ... and drained
}

// P2-2 + P2-3 (v0.8.0 review): the pair cap must evict the LOWEST-priority
// unprotected pair (the v0.8.0 displacement scanned forward through the
// descending list and evicted the best unprotected route), and deferred
// (full-agent, pending) nominations deserve the same protection as accepted
// ones. Observable through which pairs still get checks after start().
TEST_CASE(
    "a deferred pre-Start nomination survives the cap and the best unprotected pair is kept") {
    const auto local_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26210);
    const auto r_hi = TransportAddress::ipv4({127, 0, 0, 1}, 26211);
    const auto r_mid = TransportAddress::ipv4({127, 0, 0, 1}, 26212);
    const auto r_lo = TransportAddress::ipv4({127, 0, 0, 1}, 26213);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.max_candidate_pairs = 2;
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(50)};
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    auto remote = [](TransportAddress a, std::uint32_t prio) {
        Candidate c = host_candidate(a, kComponentRtp);
        c.priority = prio;
        return c;
    };
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(local_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(remote(r_hi, 300))));
    REQUIRE(alice.handle_write(add_remote_candidate(remote(r_mid, 200))));
    REQUIRE(alice.handle_write(add_remote_candidate(remote(r_lo, 100))));

    // USE-CANDIDATE arrives pre-Start on the lowest-priority remote: the
    // pair is not Succeeded, so the nomination is deferred (pending).
    const auto req = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling, 7,
                                         /*use_candidate=*/true, crypto);
    REQUIRE(req);
    REQUIRE(alice.handle_read(IceInboundDatagram{local_addr, r_lo, req.value()}));
    REQUIRE(alice.handle_write(start_ice_checks()));

    // Cap 2 of three pairs: the protected r_lo pair plus the BEST
    // unprotected one (r_hi). The v0.8.0 forward scan evicted r_hi instead.
    Agent::time_type now{};
    bool saw_hi_check = false, saw_lo_check = false, nominated_lo = false;
    for (int tick = 0; tick < 60 && !nominated_lo; ++tick) {
        now += std::chrono::milliseconds(50);
        REQUIRE(alice.handle_timeout(now));
        while (auto out = alice.poll_write()) {
            auto m = byoio::stun::decode(to_span(out->bytes));
            REQUIRE(m);
            if (m.value().cls != MsgClass::Request) continue;
            saw_hi_check |= out->to == r_hi;
            saw_lo_check |= out->to == r_lo;
            auto resp =
                build_check_success_response(m.value().txn_id, out->local, "bob-password", crypto);
            REQUIRE(resp);
            REQUIRE(alice.handle_read(IceInboundDatagram{out->local, out->to, resp.value()}));
        }
        while (auto ev = alice.poll_event()) {
            nominated_lo |= ev->kind == IceAgentEvent::Kind::Nominated && ev->remote == r_lo;
        }
    }
    CHECK(saw_hi_check);    // the best unprotected pair survived the cap
    CHECK(saw_lo_check);    // the deferred nomination's pair survived too
    REQUIRE(nominated_lo);  // the deferred nomination completed on its pair
    CHECK(alice.state() == ChecklistState::Completed);
}

// P2-2 (v0.8.0 review, self-review follow-up): multi-component coverage --
// the victim ordering matters most when an incomplete component's best
// route competes with a protected nomination for cap slots.
TEST_CASE("the cap keeps each component's best unprotected pair (multi-component)") {
    const auto c1_local = TransportAddress::ipv4({127, 0, 0, 1}, 26214);
    const auto c2_local = TransportAddress::ipv4({127, 0, 0, 1}, 26215);
    const auto r1_hi = TransportAddress::ipv4({127, 0, 0, 1}, 26216);
    const auto r1_mid = TransportAddress::ipv4({127, 0, 0, 1}, 26217);
    const auto r2 = TransportAddress::ipv4({127, 0, 0, 1}, 26218);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.max_candidate_pairs = 2;
    cfg.components = {1, 2};
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(50)};
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    auto remote = [](TransportAddress a, std::uint32_t prio, std::uint16_t comp) {
        Candidate c = host_candidate(a, comp);
        c.priority = prio;
        return c;
    };
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(c1_local, 1))));
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(c2_local, 2))));
    REQUIRE(alice.handle_write(add_remote_candidate(remote(r1_hi, 300, 1))));
    REQUIRE(alice.handle_write(add_remote_candidate(remote(r1_mid, 200, 1))));
    REQUIRE(alice.handle_write(add_remote_candidate(remote(r2, 100, 2))));

    // Deferred nominations on both components (a Controlled agent only
    // nominates via the peer's USE-CANDIDATE): r1_hi for component 1 and
    // r2 -- the overall lowest priority, the natural eviction victim --
    // for component 2.
    for (auto [local, peer] : {std::pair{c1_local, r1_hi}, std::pair{c2_local, r2}}) {
        const auto req = build_check_request(byoio::stun::random_txn_id(crypto), "bob", cfg.local,
                                             100, IceRole::Controlling, 7,
                                             /*use_candidate=*/true, crypto);
        REQUIRE(req);
        REQUIRE(alice.handle_read(IceInboundDatagram{local, peer, req.value()}));
    }
    REQUIRE(alice.handle_write(start_ice_checks()));

    // Cap 2 of three pairs: {r1_hi, r2}, both carrying deferred
    // nominations here. (Ranking of genuinely unprotected routes is
    // covered by the aliasing-free default-cap test; this one pins the
    // multi-component restoration.) The v0.8.0 forward scan kept r1_mid
    // instead -- component 1 lost its best route.
    Agent::time_type now{};
    bool saw_r1_hi = false, completed = false;
    for (int tick = 0; tick < 80 && !completed; ++tick) {
        now += std::chrono::milliseconds(50);
        REQUIRE(alice.handle_timeout(now));
        while (auto out = alice.poll_write()) {
            auto m = byoio::stun::decode(to_span(out->bytes));
            REQUIRE(m);
            if (m.value().cls != MsgClass::Request) continue;
            saw_r1_hi |= out->to == r1_hi;
            auto resp =
                build_check_success_response(m.value().txn_id, out->local, "bob-password", crypto);
            REQUIRE(resp);
            REQUIRE(alice.handle_read(IceInboundDatagram{out->local, out->to, resp.value()}));
        }
        while (auto ev = alice.poll_event()) {
            completed |= ev->kind == IceAgentEvent::Kind::Completed;
        }
    }
    CHECK(saw_r1_hi);  // component 1's best unprotected pair survived
    CHECK(completed);
}

// P2-1 (v0.9.0 review): nomination identity is component-aware. Two
// components can share a local base and a remote address (the checklist's
// redundancy key includes the component); an address-only identity
// protected/restored the wrong component's pair.
TEST_CASE("a nomination restores onto its own component when addresses alias") {
    const auto base = TransportAddress::ipv4({127, 0, 0, 1}, 26230);
    const auto peer = TransportAddress::ipv4({127, 0, 0, 1}, 26231);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.lite = true;
    cfg.components = {1, 2};
    Agent lite{cfg};
    OpenSSLCrypto crypto;
    // Same base and same peer for both components; component 2's candidates
    // get HIGHER priorities so the rebuilt checklist sorts its pair first
    // (where an address-only restore loop would land).
    auto local = host_candidate(base, 1);
    auto local2 = host_candidate(base, 2);
    local2.priority += 1000;
    auto remote = host_candidate(peer, 1);
    auto remote2 = host_candidate(peer, 2);
    remote2.priority += 1000;
    REQUIRE(lite.handle_write(add_local_candidate(local)));
    REQUIRE(lite.handle_write(add_local_candidate(local2)));
    REQUIRE(lite.handle_write(add_remote_candidate(remote)));
    REQUIRE(lite.handle_write(add_remote_candidate(remote2)));

    // The inbound datagram's `local` is just an address: the nomination
    // lands on the FIRST matching pair, component 1's.
    const auto req = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling, 7,
                                         /*use_candidate=*/true, crypto);
    REQUIRE(req);
    REQUIRE(lite.handle_read(IceInboundDatagram{base, peer, req.value()}));
    const auto pre = drain_events(lite);
    REQUIRE(has_kind(pre, IceAgentEvent::Kind::Nominated));
    REQUIRE(pre.back().component == 1);

    REQUIRE(lite.handle_write(start_ice_checks()));
    // Restoration must nominate ONLY component 1's pair even though
    // component 2's (address-aliased, higher-priority) pair now sorts
    // first. Component 2 stays unnominated: the session is Running.
    bool comp1_nominated = false, comp2_nominated = false;
    for (std::size_t i = 0; i < lite.checklist().pairs().size(); ++i) {
        const auto& p = lite.checklist().pair(i);
        if (p.local.component == 1) comp1_nominated = p.nominated;
        if (p.local.component == 2) comp2_nominated = p.nominated;
    }
    CHECK(comp1_nominated);
    CHECK(!comp2_nominated);
    CHECK(drain_events(lite).empty());  // no replayed lifecycle events
    CHECK(lite.state() == ChecklistState::Running);
}

// P2-2 (v0.9.0 review): admission protects a pair holding a pending
// (deferred) nomination. A higher-priority inbound pair used to replace its
// slot and erase the pending nomination before Start() could snapshot the
// identity -- a loss the Start-time protection cannot recover.
TEST_CASE("admission does not evict a pair holding a deferred nomination") {
    const auto local_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26234);
    const auto r_lo = TransportAddress::ipv4({127, 0, 0, 1}, 26235);
    const auto r_hi = TransportAddress::ipv4({127, 0, 0, 1}, 26236);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.max_candidate_pairs = 1;
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(50)};
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(local_addr, kComponentRtp))));

    // USE-CANDIDATE on the lower-priority remote: creates the pair (cap 1)
    // and holds a deferred nomination on it.
    auto req = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling, 7,
                                   /*use_candidate=*/true, crypto);
    REQUIRE(req);
    REQUIRE(alice.handle_read(IceInboundDatagram{local_addr, r_lo, req.value()}));

    // A higher-priority ordinary inbound check for a different remote would
    // replace the slot under the old admission rules, erasing the pending
    // nomination. It must be rejected instead (bounded, no silent loss).
    auto higher = build_check_request(TxnId{}, "bob", cfg.local, 9000, IceRole::Controlling, 7,
                                      /*use_candidate=*/false, crypto);
    REQUIRE(higher);
    REQUIRE(alice.handle_read(IceInboundDatagram{local_addr, r_hi, higher.value()}));

    REQUIRE(alice.handle_write(start_ice_checks()));
    Agent::time_type now{};
    bool saw_lo_check = false, nominated_lo = false;
    for (int tick = 0; tick < 60 && !nominated_lo; ++tick) {
        now += std::chrono::milliseconds(50);
        REQUIRE(alice.handle_timeout(now));
        while (auto out = alice.poll_write()) {
            auto m = byoio::stun::decode(to_span(out->bytes));
            REQUIRE(m);
            if (m.value().cls != MsgClass::Request) continue;
            saw_lo_check |= out->to == r_lo;
            auto resp =
                build_check_success_response(m.value().txn_id, out->local, "bob-password", crypto);
            REQUIRE(resp);
            REQUIRE(alice.handle_read(IceInboundDatagram{out->local, out->to, resp.value()}));
        }
        while (auto ev = alice.poll_event()) {
            nominated_lo |= ev->kind == IceAgentEvent::Kind::Nominated && ev->remote == r_lo;
        }
    }
    CHECK(saw_lo_check);    // the nominated pair survived admission
    REQUIRE(nominated_lo);  // its deferred nomination completed
    CHECK(alice.state() == ChecklistState::Completed);
}

// P2-1 (v0.9.0 review): the cap holds even when every retained pair would
// be protected -- address-aliased nominations across components could push
// the protected set past the bound, which the old loop appended past.
TEST_CASE("the pair cap holds when every retained pair is protected") {
    const auto base = TransportAddress::ipv4({127, 0, 0, 1}, 26232);
    const auto peer = TransportAddress::ipv4({127, 0, 0, 1}, 26233);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.lite = true;
    cfg.max_candidate_pairs = 1;
    cfg.components = {1, 2};
    Agent lite{cfg};
    OpenSSLCrypto crypto;
    // Two components whose pairs alias on (base, peer): an address-only
    // identity protects BOTH, overflowing the cap of 1.
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(base, 1))));
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(base, 2))));
    REQUIRE(lite.handle_write(add_remote_candidate(host_candidate(peer, 1))));
    REQUIRE(lite.handle_write(add_remote_candidate(host_candidate(peer, 2))));
    const auto req = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling, 7,
                                         /*use_candidate=*/true, crypto);
    REQUIRE(req);
    REQUIRE(lite.handle_read(IceInboundDatagram{base, peer, req.value()}));
    (void)drain_events(lite);

    REQUIRE(lite.handle_write(start_ice_checks()));
    // The component-aware identity protects one pair; the cap of 1 holds
    // (an aliased identity would have appended the second past the bound).
    CHECK(lite.checklist().pairs().size() <= 1);
    // The restored single nomination cannot satisfy both components: the
    // session must terminate LOUDLY -- a Failed event at Start, not a
    // silent Running/Failed state with no event and (for a lite agent,
    // which has no pacing timer) no later drive to conclude (the v0.10.0
    // review's silent-Failed finding).
    CHECK(has_kind(drain_events(lite), IceAgentEvent::Kind::Failed));
    CHECK(lite.state() == ChecklistState::Failed);
    CHECK(!lite.poll_timeout().has_value());  // terminal: no timers either
}

// P2-2 (v0.8.0 review, self-review follow-up): the default cap (100) takes
// the same protection path -- a deferred nomination displaces the lowest
// unprotected pair, not the best.
TEST_CASE("a deferred nomination displaces the lowest pair at the default cap") {
    const auto local_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26220);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(50)};
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(local_addr, kComponentRtp))));
    // 101 remote candidates -> 101 pairs, one over the default cap of 100.
    // r0 is the highest priority; the deferred nomination lands on r100,
    // the lowest.
    const auto remote_addr = [](int i) {
        return TransportAddress::ipv4({127, 0, 0, 2}, static_cast<std::uint16_t>(26000 + i));
    };
    for (int i = 0; i <= 100; ++i) {
        Candidate c = host_candidate(remote_addr(i), kComponentRtp);
        c.priority = static_cast<std::uint32_t>(1000 - i);
        REQUIRE(alice.handle_write(add_remote_candidate(c)));
    }
    const auto req = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling, 7,
                                         /*use_candidate=*/true, crypto);
    REQUIRE(req);
    REQUIRE(alice.handle_read(IceInboundDatagram{local_addr, remote_addr(100), req.value()}));
    REQUIRE(alice.handle_write(start_ice_checks()));

    // The cap must keep {r0 .. r98, r100(protected)}: r99 (the lowest
    // unprotected) is displaced. If r0 were evicted (the forward-scan
    // regression), no check would ever go to r0.
    Agent::time_type now{};
    bool saw_r0 = false;
    for (int tick = 0; tick < 40 && !saw_r0; ++tick) {
        now += std::chrono::milliseconds(50);
        REQUIRE(alice.handle_timeout(now));
        while (auto out = alice.poll_write()) {
            auto m = byoio::stun::decode(to_span(out->bytes));
            REQUIRE(m);
            saw_r0 |= m.value().cls == MsgClass::Request && out->to == remote_addr(0);
        }
        while (alice.poll_event()) {
        }
    }
    CHECK(saw_r0);
}

// P3-12 (v0.7.0 review): a lite agent generates no checks (§2.5) and no
// consent -- an uncompleted lite session must not schedule idle Ta
// wake-ups.
TEST_CASE("an uncompleted lite agent schedules no Ta wake-ups") {
    const auto lite_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26206);
    const auto peer_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26207);
    IceAgentConfig cfg;
    cfg.local = {"lite", "lite-password"};
    cfg.remote = {"peer", "peer-password"};
    cfg.role = IceRole::Controlled;
    cfg.lite = true;
    Agent lite{cfg};
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(lite_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(add_remote_candidate(host_candidate(peer_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(start_ice_checks()));
    Agent::time_type now{};
    now += std::chrono::milliseconds(500);
    REQUIRE(lite.handle_timeout(now));
    CHECK(!lite.poll_timeout().has_value());
}

// P2-1 (v0.6.0 review): the pre-Start nomination snapshot kept only the
// remote address, so with two local candidates reaching one peer the
// re-applied pending nomination landed on whichever pair sorted first --
// the wrong local base.
TEST_CASE("a pre-Start USE-CANDIDATE re-applies to the same local base after start()") {
    const auto base1 = TransportAddress::ipv4({127, 0, 0, 1}, 26162);
    const auto base2 = TransportAddress::ipv4({127, 0, 0, 1}, 26163);
    const auto peer_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26164);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(base1, kComponentRtp))));
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(base2, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(peer_addr, kComponentRtp))));

    // USE-CANDIDATE arrives on base2 before start_ice_checks().
    const auto req = build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlling, 7,
                                         /*use_candidate=*/true, crypto);
    REQUIRE(req);
    REQUIRE(alice.handle_read(IceInboundDatagram{base2, peer_addr, req.value()}));
    REQUIRE(alice.handle_write(start_ice_checks()));

    // Both pairs share a foundation, so the frozen algorithm only starts
    // base2's check once base1's resolves (RFC 8445 §6.1.4.2 step 2);
    // answer both bases' checks as the peer would and keep driving time
    // until base2's appears. The pending nomination must then resolve to
    // base2, not to base1 (which sorts first with equal priorities).
    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    bool saw_base2_check = false;
    for (int drive = 0; drive < 30 && !saw_base2_check; ++drive) {
        now += std::chrono::milliseconds(50);
        REQUIRE(alice.handle_timeout(now));
        while (auto out = alice.poll_write()) {
            auto m = byoio::stun::decode(to_span(out->bytes));
            REQUIRE(m);
            if (m.value().cls != MsgClass::Request) continue;
            saw_base2_check = out->local == base2;
            auto resp =
                build_check_success_response(m.value().txn_id, out->local, "bob-password", crypto);
            REQUIRE(resp);
            REQUIRE(alice.handle_read(IceInboundDatagram{out->local, peer_addr, resp.value()}));
        }
    }
    REQUIRE(saw_base2_check);
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    const auto evs = drain_events(alice);
    REQUIRE(has_kind(evs, IceAgentEvent::Kind::Nominated));
    for (const auto& e : evs) {
        if (e.kind == IceAgentEvent::Kind::Nominated) {
            CHECK(e.local == base2);  // the pair USE-CANDIDATE arrived on
        }
    }
    CHECK(alice.state() == ChecklistState::Completed);
}

// P3-4a: a delayed 487 switches to the opposite of the *request's* role
// (§7.2.5.1), not a toggle of the current role.
TEST_CASE("a delayed 487 switches role per the request's role attribute") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26120);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26121);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlled;  // our checks carry ICE-CONTROLLED
    cfg.tiebreaker = 100;
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    OpenSSLCrypto crypto;

    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    auto out = alice.poll_write();
    REQUIRE(out.has_value());
    auto decoded = byoio::stun::decode(to_span(out->bytes));
    REQUIRE(decoded);
    const auto check_txn = decoded.value().txn_id;

    // Meanwhile the peer's ICE-CONTROLLED glare makes us Controlling
    // (§7.3.1.1: our tiebreaker 100 >= theirs 1).
    const auto glare =
        build_check_request(TxnId{}, "bob", cfg.local, 100, IceRole::Controlled, 1, false, crypto);
    REQUIRE(glare);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, glare.value()}));
    REQUIRE(alice.role() == IceRole::Controlling);

    // The delayed 487 for our old ICE-CONTROLLED check arrives: §7.2.5.1
    // says switch to controlling (the opposite of what the request
    // carried), NOT toggle back to controlled.
    StunMessage err;
    err.method = kMethodBinding;
    err.cls = MsgClass::Error;
    err.txn_id = check_txn;
    err.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{487, "Role Conflict"}});
    Bytes err_bytes = unwrap(encode(err));
    REQUIRE(add_message_integrity(err_bytes, to_span(short_term_key("bob-password")), crypto));
    REQUIRE(add_fingerprint(err_bytes, crypto));
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, std::move(err_bytes)}));
    CHECK(alice.role() == IceRole::Controlling);
}

// P3-4b: responses must arrive on the same local address the check was sent
// from (§7.2.5.2.1 symmetric addresses, both directions).
TEST_CASE("a response on a mismatched local address is discarded") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26130);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26131);
    const auto wrong_local = TransportAddress::ipv4({127, 0, 0, 1}, 26199);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    OpenSSLCrypto crypto;

    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    auto out = alice.poll_write();
    REQUIRE(out.has_value());
    auto decoded = byoio::stun::decode(to_span(out->bytes));
    REQUIRE(decoded);
    auto resp =
        build_check_success_response(decoded.value().txn_id, alice_addr, "bob-password", crypto);
    REQUIRE(resp);
    // Delivered with dg.local = wrong_local: asymmetric, discard.
    REQUIRE(alice.handle_read(IceInboundDatagram{wrong_local, bob_addr, resp.value()}));
    bool succeeded = false;
    for (const auto& pr : alice.checklist().pairs()) {
        succeeded |= pr.state == CandidatePairState::Succeeded;
    }
    CHECK(!succeeded);
}

// P2-3: RFC 8445 §7.3.2 -- a lite agent that accepts an authenticated
// USE-CANDIDATE constructs the valid, nominated pair directly and concludes;
// it must NOT emit a connectivity check of its own (§2.5). The old code ran
// the full-agent algorithm and stayed Running.
TEST_CASE("a lite agent concludes on an accepted USE-CANDIDATE without generating checks") {
    const auto lite_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26140);
    const auto peer_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26141);
    IceAgentConfig cfg;
    cfg.local = {"lite", "lite-password"};
    cfg.remote = {"peer", "peer-password"};
    cfg.role = IceRole::Controlled;
    cfg.lite = true;
    Agent lite{cfg};
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(lite_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(add_remote_candidate(host_candidate(peer_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(start_ice_checks()));
    OpenSSLCrypto crypto;

    const auto req = build_check_request(TxnId{}, "peer", cfg.local, 100, IceRole::Controlling, 7,
                                         /*use_candidate=*/true, crypto);
    REQUIRE(req);
    REQUIRE(lite.handle_read(IceInboundDatagram{lite_addr, peer_addr, req.value()}));

    // Success response to the peer is fine (a response is not a check);
    // a *request* of our own must never appear.
    bool generated_check = false;
    while (auto out = lite.poll_write()) {
        auto m = byoio::stun::decode(to_span(out->bytes));
        REQUIRE(m);
        generated_check |= m.value().cls == MsgClass::Request;
    }
    CHECK(!generated_check);
    CHECK(has_kind(drain_events(lite), IceAgentEvent::Kind::Nominated));
    CHECK(lite.state() == ChecklistState::Completed);
}

// P2-3: RFC 8445 §6.2 -- when both peers are lite, the controlling one
// selects the pair from the candidate exchange at Start (never needed to
// update the peer for IPv4) and both conclude with no STUN at all.
TEST_CASE("both-lite: the controlling side selects the pair at Start (§6.2)") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26150);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26151);
    IceAgentConfig ac;
    ac.local = {"alice", "alice-password"};
    ac.remote = {"bob", "bob-password"};
    ac.role = IceRole::Controlling;
    ac.peer_is_lite = true;  // the both-lite assertion (§6.2)
    ac.lite = true;
    Agent alice{ac};
    IceAgentConfig bc;
    bc.local = {"bob", "bob-password"};
    bc.remote = {"alice", "alice-password"};
    bc.role = IceRole::Controlled;
    bc.lite = true;
    Agent bob{bc};
    CHECK(alice.role() == IceRole::Controlling);
    CHECK(bob.role() == IceRole::Controlled);

    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    REQUIRE(alice.handle_timeout(Agent::time_type{} + std::chrono::milliseconds(5)));
    CHECK(has_kind(drain_events(alice), IceAgentEvent::Kind::Nominated));
    CHECK(alice.state() == ChecklistState::Completed);
    // No datagrams at all between lite agents.
    CHECK(!alice.poll_write().has_value());

    // P2-1 (v0.8.0 review): the BOTH-endpoint contract. The peer also
    // sets peer_is_lite; with one pair per component the selection is
    // identical for either role (nothing to reconcile, §8.2's exchange
    // applies to the multiple-pair case), so the Controlled endpoint
    // completes symmetrically. The v0.8.0 Controlling-only gate left it
    // Running forever and this test used to assert that regression.
    bc.peer_is_lite = true;
    Agent bob2{bc};
    REQUIRE(bob2.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(bob2.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(bob2.handle_write(start_ice_checks()));
    REQUIRE(bob2.handle_timeout(Agent::time_type{} + std::chrono::milliseconds(5)));
    CHECK(has_kind(drain_events(bob2), IceAgentEvent::Kind::Nominated));
    CHECK(bob2.state() == ChecklistState::Completed);
    CHECK(!bob2.poll_write().has_value());
}

// P2-9 (v0.7.0 review): both-lite + trickle cannot converge (the §6.2
// selection runs once at Start; trickled candidates would never re-select),
// so Start() rejects the combination instead of stalling silently.
// P3-2 (v0.11.0 review): Start concludes every finalized path. An
// insufficient NON-EMPTY checklist without pre-Start nominations -- the
// ordinary capped two-component both-lite flow -- must emit its terminal
// Failed at Start (no accepted nomination existed to gate the old
// conclusion, and a lite agent has no pacing timer to conclude later).
TEST_CASE(
    "an insufficient both-lite selection fails loudly at Start without pre-Start nominations") {
    const auto base = TransportAddress::ipv4({127, 0, 0, 1}, 26240);
    const auto peer = TransportAddress::ipv4({127, 0, 0, 1}, 26241);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    cfg.lite = true;
    cfg.peer_is_lite = true;
    cfg.max_candidate_pairs = 1;
    cfg.components = {1, 2};
    Agent lite{cfg};
    // No inbound USE-CANDIDATE: nothing pre-Start. Two components whose
    // pairs alias on (base, peer); the cap keeps only one.
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(base, 1))));
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(base, 2))));
    REQUIRE(lite.handle_write(add_remote_candidate(host_candidate(peer, 1))));
    REQUIRE(lite.handle_write(add_remote_candidate(host_candidate(peer, 2))));
    REQUIRE(lite.handle_write(start_ice_checks()));
    CHECK(has_kind(drain_events(lite), IceAgentEvent::Kind::Failed));
    CHECK(lite.state() == ChecklistState::Failed);
    CHECK(!lite.poll_timeout().has_value());  // terminal: no wake-up either
}

// P3-2 (v0.11.0 review): an EMPTY checklist at Start stays Running by
// contract -- peer-reflexive remotes can still be learned from inbound
// checks -- and the session remains responsive (a later inbound check
// completes it). Empty-with-no-local-candidates lite sessions idle
// event-driven with no timer, which is not a spin.
TEST_CASE("an empty checklist at Start stays learnable and later completes") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26242);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26243);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));

    // Bob: local candidate, empty remote list, non-trickle Start.
    IceAgentConfig bob_cfg;
    bob_cfg.local = {"bob", "bob-password"};
    bob_cfg.remote = {"alice", "alice-password"};
    bob_cfg.role = IceRole::Controlled;
    Agent bob{bob_cfg};
    REQUIRE(bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(bob.handle_write(start_ice_checks()));
    CHECK(bob.checklist().pairs().empty());
    CHECK(drain_events(bob).empty());  // no premature Failed
    CHECK(bob.state() == ChecklistState::Running);

    pump(alice, bob, /*rounds=*/60);
    REQUIRE_FALSE(bob.checklist().pairs().empty());
    CHECK(bob.checklist().pairs().front().remote.type == CandidateType::PeerReflexive);
    CHECK(bob.state() == ChecklistState::Completed);
}

// P3-2 (v0.11.0 review, self-audit): the empty-checklist carve-out's
// contract for LITE sessions: no premature Failed, no events, no wake-up
// (event-driven idle, not a spin) -- inbound traffic remains the only
// way forward.
// P2 (v0.12.0 review): the empty-checklist responder must not depend on
// event ordering. Consuming the receiver's OWN advertised timeout before
// the peer's first check arrives used to latch terminal Failed (the
// empty+done branch in maybe_conclude), killing the session before the
// peer packet could teach a pair. Both orderings must complete.
TEST_CASE("an empty-checklist receiver survives its own timer before the peer packet") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26250);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26251);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(100)};
    Agent alice{cfg};

    // Bob: local candidate, no signalled remote -- his checklist is empty
    // at Start and his pacing deadline is advertised (it is what will
    // dispatch the triggered check once Alice's first check teaches him).
    IceAgentConfig bob_cfg;
    bob_cfg.local = {"bob", "bob-password"};
    bob_cfg.remote = {"alice", "alice-password"};
    bob_cfg.role = IceRole::Controlled;
    bob_cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(100)};
    Agent bob{bob_cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    REQUIRE(bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(bob.handle_write(start_ice_checks()));
    CHECK(bob.checklist().pairs().empty());
    REQUIRE(bob.poll_timeout().has_value());  // the advertised wake-up

    Agent::time_type now{};
    // Alice's first check is NOT delivered yet: Bob's own deadline fires
    // first (the adverse ordering).
    now += std::chrono::milliseconds(50);
    (void)bob.handle_timeout(now);
    CHECK(drain_events(bob).empty());  // no Failed: empty means waiting
    CHECK(bob.state() == ChecklistState::Running);

    // Now Alice runs; every datagram flows both ways each round. Routing
    // is by DESTINATION with the inbound source set to the SENDER's local
    // address (out->local): a destination-as-source shortcut let the
    // fixture complete after Bob learned his own address as a
    // peer-reflexive remote (the v0.13.0 fixture-fidelity finding).
    const auto route = [&](Agent& from) {
        while (auto out = from.poll_write()) {
            if (out->to == bob_addr) {
                bob.set_now(now);
                (void)bob.handle_read(IceInboundDatagram{bob_addr, out->local, out->bytes});
            } else if (out->to == alice_addr) {
                alice.set_now(now);
                (void)alice.handle_read(IceInboundDatagram{alice_addr, out->local, out->bytes});
            }
        }
    };
    std::vector<IceAgentEvent> alice_events, bob_events;
    for (int i = 0; i < 60 && (alice.state() != ChecklistState::Completed ||
                               bob.state() != ChecklistState::Completed);
         ++i) {
        now += std::chrono::milliseconds(50);
        (void)alice.handle_timeout(now);
        (void)bob.handle_timeout(now);
        route(alice);
        route(bob);
        route(alice);  // responses queued this round flow back
        route(bob);
        for (auto e : drain_events(alice)) alice_events.push_back(e);
        for (auto e : drain_events(bob)) bob_events.push_back(e);
    }
    CHECK(!has_kind(bob_events, IceAgentEvent::Kind::Failed));
    CHECK(alice.state() == ChecklistState::Completed);
    CHECK(bob.state() == ChecklistState::Completed);
    // Reciprocal selected endpoints: Bob's nominated remote is ALICE's
    // address (not his own), and Alice's nominated remote is Bob's.
    bool bob_nominated_alice = false, alice_nominated_bob = false;
    for (const auto& e : bob_events) {
        bob_nominated_alice |= e.kind == IceAgentEvent::Kind::Nominated && e.remote == alice_addr;
    }
    for (const auto& e : alice_events) {
        alice_nominated_bob |= e.kind == IceAgentEvent::Kind::Nominated && e.remote == bob_addr;
    }
    CHECK(bob_nominated_alice);
    CHECK(alice_nominated_bob);
}

TEST_CASE("an empty lite checklist at Start stays Running without a wake-up") {
    const auto lite_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26246);
    IceAgentConfig cfg;
    cfg.local = {"lite", "lite-password"};
    cfg.remote = {"peer", "peer-password"};
    cfg.role = IceRole::Controlled;
    cfg.lite = true;
    Agent lite{cfg};
    // A local candidate but no remote: the checklist is empty at Start.
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(lite_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(start_ice_checks()));
    CHECK(drain_events(lite).empty());  // no premature Failed
    CHECK(lite.state() == ChecklistState::Running);
    CHECK(!lite.poll_timeout().has_value());  // lite: no pacing, no consent

    // Empty trickle variant: both end-of-candidates before Start.
    IceAgentConfig tcfg = cfg;
    tcfg.trickle = true;
    Agent lite2{tcfg};
    REQUIRE(lite2.handle_write(add_local_candidate(host_candidate(lite_addr, kComponentRtp))));
    REQUIRE(lite2.handle_write(local_candidates_done()));
    REQUIRE(lite2.handle_write(remote_candidates_done()));
    REQUIRE(lite2.handle_write(start_ice_checks()));
    CHECK(drain_events(lite2).empty());
    CHECK(lite2.state() == ChecklistState::Running);
    CHECK(!lite2.poll_timeout().has_value());
}

TEST_CASE("both-lite with trickle is rejected at Start") {
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    cfg.peer_is_lite = true;
    cfg.lite = true;
    cfg.trickle = true;
    Agent alice{cfg};
    const auto res = alice.handle_write(start_ice_checks());
    REQUIRE(!res);
    CHECK(res.error().message.value_or("").find("trickle") != std::string::npos);
}

// Regression (v0.6.0 P1-1): a config that only sets lite = true — the
// standard "ICE-lite server facing a full peer" setup — self-concluded at
// Start with no STUN, because the default role is Controlling and v0.6.0
// read lite+Controlling as the both-lite assertion. The full peer then
// starved whenever it lost the tiebreaker glare. lite alone must always
// mean Controlled, whatever role says.
TEST_CASE("bare lite = true (default role) does not conclude at Start") {
    const auto lite_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26160);
    const auto peer_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26161);
    IceAgentConfig cfg;
    cfg.local = {"lite", "lite-password"};
    cfg.remote = {"peer", "peer-password"};
    cfg.lite = true;  // and nothing else -- the default-config path
    Agent lite{cfg};
    CHECK(lite.role() == IceRole::Controlled);
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(lite_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(add_remote_candidate(host_candidate(peer_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(start_ice_checks()));
    REQUIRE(lite.handle_timeout(Agent::time_type{} + std::chrono::milliseconds(5)));
    // No Nominated/Completed before any STUN, and no traffic of its own.
    CHECK(!has_kind(drain_events(lite), IceAgentEvent::Kind::Nominated));
    CHECK(lite.state() == ChecklistState::Running);
    CHECK(!lite.poll_write().has_value());
}

// The same default-config scenario end to end: a full controlling peer
// converges against a bare-lite agent (the v0.6.0 probe starved the full
// peer in 10 of 24 runs; fixed by lite forcing Controlled again).
TEST_CASE("a full controlling peer converges against a bare-lite agent") {
    const auto lite_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26170);
    const auto peer_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26171);
    IceAgentConfig pcfg;
    pcfg.local = {"peer", "peer-password"};
    pcfg.remote = {"lite", "lite-password"};
    pcfg.role = IceRole::Controlling;
    pcfg.tiebreaker = 100;
    Agent peer{pcfg};
    IceAgentConfig lcfg;
    lcfg.local = {"lite", "lite-password"};
    lcfg.remote = {"peer", "peer-password"};
    lcfg.lite = true;  // bare
    Agent lite{lcfg};
    REQUIRE(peer.handle_write(add_local_candidate(host_candidate(peer_addr, kComponentRtp))));
    REQUIRE(peer.handle_write(add_remote_candidate(host_candidate(lite_addr, kComponentRtp))));
    REQUIRE(peer.handle_write(start_ice_checks()));
    REQUIRE(lite.handle_write(add_local_candidate(host_candidate(lite_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(add_remote_candidate(host_candidate(peer_addr, kComponentRtp))));
    REQUIRE(lite.handle_write(start_ice_checks()));
    pump(peer, lite, /*rounds=*/80);
    CHECK(peer.state() == ChecklistState::Completed);
    CHECK(lite.state() == ChecklistState::Completed);
}

// Regression (v0.6.0 P1-3): after conclusion, poll_timeout() kept returning
// the frozen pacing deadline -- a README-style loop (wake at poll_timeout,
// drive, repeat) spun at full CPU forever. Post-completion only consent
// timers may remain due.
TEST_CASE("poll_timeout() stops reporting the pacing deadline after conclusion") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26180);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26181);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    cfg.consent = false;
    Agent alice{cfg}, bob{[&] {
        auto pc = cfg;
        pc.local = cfg.remote;
        pc.remote = cfg.local;
        pc.role = IceRole::Controlled;
        pc.lite = true;
        return pc;
    }()};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    REQUIRE(bob.handle_write(start_ice_checks()));
    pump(alice, bob, 80);
    REQUIRE(alice.state() == ChecklistState::Completed);

    // Simulate the adapter loop: a wake-up must land in the future.
    const auto now = Agent::time_type{} + std::chrono::milliseconds(500);
    int spins = 0;
    for (int i = 0; i < 1000; ++i) {
        auto wake = alice.poll_timeout();
        if (!wake) break;
        if (*wake <= now) {
            ++spins;  // due-now deadline that never advances
            (void)alice.handle_timeout(now);
            continue;
        }
        break;
    }
    CHECK(spins == 0);
    CHECK(!alice.poll_timeout().has_value());
}

// P1-2 (v0.7.0 review): the agent follows the composite clock contract --
// set_now() stamps the agent and its in-flight transactions but never
// dispatches: no output, no events, no deadline movement.
TEST_CASE("IceAgent::set_now stamps the clock without dispatching") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26184);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26185);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    cfg.consent = false;
    Agent alice{cfg};
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));

    // One check in flight, armed at t1 (its request is already queued).
    Agent::time_type now{};
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    REQUIRE(alice.poll_write().has_value());  // the check itself
    const auto deadline = alice.poll_timeout();
    REQUIRE(deadline.has_value());

    // A later set_now must not fire anything or move the deadline: the
    // retransmission still fires relative to the timeout drive, not the
    // stamp.
    now += std::chrono::seconds(10);
    alice.set_now(now);
    CHECK(!alice.poll_write().has_value());
    CHECK(!alice.poll_event().has_value());
    CHECK(alice.poll_timeout() == deadline);
}

// P1-1 (v0.7.0 review): terminal failure must stop reporting consent
// deadlines. After agent_failed_, handle_timeout no longer services consent
// but poll_timeout() kept returning the stale deadline -- a README-style
// loop that slept until it then spun at full CPU forever.
TEST_CASE("terminal failure reports no consent deadline (no spin)") {
    const auto c1_local = TransportAddress::ipv4({127, 0, 0, 1}, 26188);
    const auto c2_local = TransportAddress::ipv4({127, 0, 0, 1}, 26189);
    const auto peer1 = TransportAddress::ipv4({127, 0, 0, 1}, 26190);
    const auto peer2 = TransportAddress::ipv4({127, 0, 0, 1}, 26191);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    cfg.consent = true;  // arm the consent timers before the failure
    cfg.components = {1, 2};
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(50),
                                 .max_total_time = std::chrono::milliseconds(300)};
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(c1_local, 1))));
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(c2_local, 2))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(peer1, 1))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(peer2, 2))));
    REQUIRE(alice.handle_write(start_ice_checks()));

    // Component 1 succeeds and gets nominated; component 2's checks are
    // never answered and time out (terminal failure with one live consent
    // schedule).
    Agent::time_type now{};
    bool nominated = false, failed = false;
    for (int tick = 0; tick < 80 && !failed; ++tick) {
        now += std::chrono::milliseconds(50);
        REQUIRE(alice.handle_timeout(now));
        while (auto out = alice.poll_write()) {
            auto m = byoio::stun::decode(to_span(out->bytes));
            REQUIRE(m);
            if (m.value().cls != MsgClass::Request || out->local != c1_local) continue;
            auto resp =
                build_check_success_response(m.value().txn_id, c1_local, "bob-password", crypto);
            REQUIRE(resp);
            REQUIRE(alice.handle_read(IceInboundDatagram{c1_local, peer1, resp.value()}));
        }
        while (auto ev = alice.poll_event()) {
            nominated |= ev->kind == IceAgentEvent::Kind::Nominated && ev->component == 1;
            failed |= ev->kind == IceAgentEvent::Kind::Failed;
        }
    }
    REQUIRE(nominated);
    REQUIRE(failed);
    REQUIRE(alice.state() == ChecklistState::Failed);

    // README-style loop: sleep until each reported deadline; a deadline
    // that is due without advancing is a spin.
    int spins = 0;
    for (int i = 0; i < 100; ++i) {
        auto wake = alice.poll_timeout();
        if (!wake) break;
        if (*wake <= now) {
            ++spins;
            (void)alice.handle_timeout(now);
            continue;
        }
        now = *wake;
        (void)alice.handle_timeout(now);
    }
    CHECK(spins == 0);
    CHECK(!alice.poll_timeout().has_value());
}

// P2-8 (v0.7.0 review): end-of-candidates before Start (trickle) must not
// latch failure. The old code declared Failed on the empty pre-Start
// checklist; start() reset concluded_ but left agent_failed_ set, so the
// session could later complete with consent silently disabled.
TEST_CASE("pre-Start end-of-candidates does not latch failure or disable consent") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26192);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26193);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    cfg.trickle = true;
    cfg.consent = true;
    cfg.consent_period = std::chrono::milliseconds(200);
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(50)};
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));

    // Both sides signal end-of-candidates *before* Start.
    REQUIRE(alice.handle_write(local_candidates_done()));
    REQUIRE(alice.handle_write(remote_candidates_done()));
    CHECK(!has_kind(drain_events(alice), IceAgentEvent::Kind::Failed));

    REQUIRE(alice.handle_write(start_ice_checks()));

    // The session completes normally, answering our own checks as the peer.
    Agent::time_type now{};
    bool completed = false;
    for (int tick = 0; tick < 60 && !completed; ++tick) {
        now += std::chrono::milliseconds(50);
        REQUIRE(alice.handle_timeout(now));
        while (auto out = alice.poll_write()) {
            auto m = byoio::stun::decode(to_span(out->bytes));
            REQUIRE(m);
            if (m.value().cls != MsgClass::Request) continue;
            auto resp =
                build_check_success_response(m.value().txn_id, out->local, "bob-password", crypto);
            REQUIRE(resp);
            REQUIRE(alice.handle_read(IceInboundDatagram{out->local, bob_addr, resp.value()}));
        }
        while (auto ev = alice.poll_event()) {
            completed |= ev->kind == IceAgentEvent::Kind::Completed;
        }
    }
    REQUIRE(completed);

    // Consent must still run after completion (RFC 7675): at least one
    // consent request goes out once the (shortened) interval elapses.
    bool consent_sent = false;
    for (int tick = 0; tick < 20 && !consent_sent; ++tick) {
        now += std::chrono::milliseconds(100);
        REQUIRE(alice.handle_timeout(now));
        while (auto out = alice.poll_write()) {
            auto m = byoio::stun::decode(to_span(out->bytes));
            REQUIRE(m);
            consent_sent |= m.value().cls == MsgClass::Request;
        }
        while (alice.poll_event()) {
        }
    }
    CHECK(consent_sent);
}
