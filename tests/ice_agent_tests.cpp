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
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::crypto;
using namespace byoio::ice;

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
        bob_cfg.role = IceRole::Controlling;  // misconfigured: both think they're controlling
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
        auto final_events = drain_events(agent);
        REQUIRE(has_kind(final_events, IceAgentEvent::Kind::Failed));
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
}

TEST_SUITE("IceAgent ICE-lite (RFC 8445 §4.2/§8.2.1)") {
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
        bob_cfg.role = IceRole::Controlling;  // ignored: lite always forces Controlled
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
}
