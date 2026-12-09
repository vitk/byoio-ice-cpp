#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN

#include <chrono>
#include <cstdint>
#include <optional>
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
#include "ice_agent_support.hpp"

using namespace byoio::core;
using namespace byoio::crypto;
using namespace byoio::stun;
using namespace byoio::ice;

using namespace byoio::test;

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

TEST_SUITE("IceAgent ICE-lite (RFC 8445 §2.5/§6.2/§7.3.2)") {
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
        bob_cfg.role = IceRole::Controlled;  // redundant: lite forces Controlled (RFC 8445 §6.2);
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

namespace {

// Two agents that have completed ICE with consent on, set up the way the
// first case of the suite below sets them up. `alice` is the agent under
// test; `bob` answers its consent requests for as long as a case says.
struct ConsentPair {
    IceAgentConfig alice_cfg;
    Agent alice;
    Agent bob;
    Agent::time_type now{};
    // When alice last wrote a datagram, and how many it has written.
    Agent::time_type last_send{};
    int written = 0;
    IceOutboundDatagram last_out{};  // the last datagram alice wrote
    // The transaction id of the last STUN request alice wrote to bob, and
    // the answer to it that bob has written and a case has not delivered yet.
    byoio::stun::TxnId last_request{};
    std::optional<IceOutboundDatagram> held_answer;
    // Whether every datagram alice wrote since `first_to` was reset went to
    // one and the same pair of addresses.
    std::optional<TransportAddress> first_to;
    TransportAddress first_local{};
    bool one_target = true;

    static TransportAddress address(std::uint16_t port) {
        return TransportAddress::ipv4({127, 0, 0, 1}, port);
    }
    // A probe every 100 ms, and consent expires 300 ms after its last valid
    // response: on an accelerated clock, which Start asks the flag for. With
    // `two_components` each agent also has an RTCP component, on the next
    // pair of ports: 26262 on alice, 26263 on bob.
    explicit ConsentPair(bool two_components = false)
        : alice_cfg{[two_components] {
              IceAgentConfig cfg;
              cfg.local = {"aufrag", "apwd"};
              cfg.remote = {"bufrag", "bpwd"};
              cfg.role = IceRole::Controlling;
              cfg.tiebreaker = 100;
              cfg.consent = true;
              cfg.consent_period = std::chrono::milliseconds(100);
              cfg.consent_timeout = std::chrono::milliseconds(300);
              cfg.accelerated_clock = true;
              if (two_components) cfg.components = {kComponentRtp, kComponentRtcp};
              return cfg;
          }()},
          alice{alice_cfg},
          bob{[two_components] {
              IceAgentConfig cfg;
              cfg.local = {"bufrag", "bpwd"};
              cfg.remote = {"aufrag", "apwd"};
              cfg.role = IceRole::Controlled;
              cfg.tiebreaker = 50;
              if (two_components) cfg.components = {kComponentRtp, kComponentRtcp};
              return cfg;
          }()} {
        (void)alice.handle_write(
            add_local_candidate(host_candidate(address(26260), kComponentRtp)));
        (void)alice.handle_write(
            add_remote_candidate(host_candidate(address(26261), kComponentRtp)));
        if (two_components) {
            (void)alice.handle_write(
                add_local_candidate(host_candidate(address(26262), kComponentRtcp)));
            (void)alice.handle_write(
                add_remote_candidate(host_candidate(address(26263), kComponentRtcp)));
        }
        REQUIRE(alice.handle_write(start_ice_checks()));
        (void)bob.handle_write(add_local_candidate(host_candidate(address(26261), kComponentRtp)));
        (void)bob.handle_write(add_remote_candidate(host_candidate(address(26260), kComponentRtp)));
        if (two_components) {
            (void)bob.handle_write(
                add_local_candidate(host_candidate(address(26263), kComponentRtcp)));
            (void)bob.handle_write(
                add_remote_candidate(host_candidate(address(26262), kComponentRtcp)));
        }
        (void)bob.handle_write(start_ice_checks());
        // Convergence on a fixed step, as the first case of the suite does it.
        converge();
        REQUIRE(alice.state() == ChecklistState::Completed);
        (void)drain_events(alice);
    }

    // Both agents on a fixed 20 ms step until alice is Completed, 100 steps
    // at most. Returns whether it got there.
    bool converge() {
        for (int i = 0; i < 100 && alice.state() != ChecklistState::Completed; ++i) {
            now += std::chrono::milliseconds(20);
            (void)alice.handle_timeout(now);
            route(alice, bob);
            (void)bob.handle_timeout(now);
            route(bob, alice);
        }
        return alice.state() == ChecklistState::Completed;
    }

    // One turn of the loop the top-level README documents: sleep until
    // poll_timeout() gives a time, then handle_timeout() at it. Every input
    // is stamped with set_now() first, as the clock contract says, and there
    // is no other set_now() call. With `peer_answers` false, bob's responses
    // are dropped: the peer has gone silent.
    struct Turn {
        bool woke = false;      // false: poll_timeout() gave nothing to wait for
        Agent::time_type at{};  // the time the loop woke at
        int answered = 0;       // responses that reached alice in this turn
    };
    Turn turn(bool peer_answers) {
        Turn t;
        const auto next = alice.poll_timeout();
        if (!next) return t;
        t.woke = true;
        t.at = *next;
        now = t.at;
        (void)alice.handle_timeout(t.at);
        while (auto out = alice.poll_write()) {
            ++written;
            last_send = t.at;
            last_out = *out;
            const auto decoded_out = byoio::stun::decode(to_span(out->bytes));
            if (decoded_out && decoded_out.value().cls == byoio::stun::MsgClass::Request) {
                last_request = decoded_out.value().txn_id;
            }
            if (!first_to) {
                first_to = out->to;
                first_local = out->local;
            } else if (out->to != *first_to || out->local != first_local) {
                one_target = false;
            }
            bob.set_now(t.at);
            (void)bob.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
        }
        (void)bob.handle_timeout(t.at);
        while (auto out = bob.poll_write()) {
            if (!peer_answers) continue;
            ++t.answered;
            held_answer.reset();
            alice.set_now(t.at);
            (void)alice.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
        }
        return t;
    }

    // The loop with bob's answer to the last request HELD BACK: alice sends,
    // bob answers, and the answer is left undelivered for a case to deliver
    // later through handle_read().
    Turn turn_unanswered() {
        Turn t;
        const auto next = alice.poll_timeout();
        if (!next) return t;
        t.woke = true;
        t.at = *next;
        now = t.at;
        (void)alice.handle_timeout(t.at);
        int requests = 0;
        while (auto out = alice.poll_write()) {
            ++written;
            last_send = t.at;
            last_out = *out;
            const auto decoded = byoio::stun::decode(to_span(out->bytes));
            if (decoded && decoded.value().cls == byoio::stun::MsgClass::Request) {
                last_request = decoded.value().txn_id;
                ++requests;
            }
            bob.set_now(t.at);
            (void)bob.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
        }
        // At most one request went out: the consent probe. A wake-up at an
        // outstanding probe's transaction deadline sends none.
        REQUIRE(requests <= 1);
        (void)bob.handle_timeout(t.at);
        held_answer.reset();
        if (requests == 1) {
            while (auto out = bob.poll_write()) {
                const auto decoded = byoio::stun::decode(to_span(out->bytes));
                if (decoded && decoded.value().txn_id == last_request) held_answer = out;
            }
            REQUIRE(held_answer.has_value());
        }
        return t;
    }

    bool take_consent_lost() {
        bool lost = false;
        while (auto ev = alice.poll_event()) {
            lost = lost || ev->kind == IceAgentEvent::Kind::ConsentLost;
        }
        return lost;
    }

    // The loop with the peer answering, then with it silent, until
    // ConsentLost is reported: when the last valid response reached alice,
    // and when the event came out.
    struct Loss {
        Agent::time_type last_ok;
        Agent::time_type reported;
    };
    Loss lose() {
        Agent::time_type last_ok{};
        for (int i = 0; i < 30; ++i) {
            const auto t = turn(true);
            REQUIRE(t.woke);
            if (t.answered > 0) last_ok = t.at;
        }
        REQUIRE(last_ok != Agent::time_type{});
        Loss loss{last_ok, {}};
        bool lost = false;
        for (int i = 0; i < 50 && !lost; ++i) {
            const auto t = turn(false);
            REQUIRE(t.woke);
            loss.reported = t.at;
            lost = take_consent_lost();
        }
        REQUIRE(lost);
        return loss;
    }
};

}  // namespace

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
        alice_cfg.accelerated_clock = true;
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

    // RFC 7675 §5.1 has consent expire 30 seconds after its last valid
    // response, and the probe period independent of that timeout. An
    // adapter can only act at a time poll_timeout() gave it, so the
    // deadline has to be one of them: a probe's wake-up is up to one
    // period late.
    TEST_CASE(
        "ConsentLost reaches an adapter that sleeps until poll_timeout() at the deadline itself") {
        ConsentPair p;
        const auto loss = p.lose();
        CHECK(loss.reported == loss.last_ok + p.alice_cfg.consent_timeout);
    }

    // RFC 7675 §5.1: when consent expires, all of the pair's outstanding
    // consent transactions are discarded, and after consent is lost the same
    // credentials are not used on that 5-tuple again.
    TEST_CASE(
        "after ConsentLost nothing more goes out on the pair and there is nothing to wait for") {
        ConsentPair p;
        const auto loss = p.lose();
        // A consent request went out after the last valid response. Its
        // transaction waits one RTO, 500 ms by default, longer than this
        // consent_timeout: it is still unanswered at the deadline.
        REQUIRE(p.last_send > loss.last_ok);
        CHECK(p.alice.poll_timeout() == std::nullopt);
        const int written_at_loss = p.written;
        // The loop has nothing to wake for. A driver that ticks anyway must
        // not make the agent use the pair again.
        for (int i = 0; i < 20; ++i) {
            p.now += std::chrono::milliseconds(100);
            (void)p.alice.handle_timeout(p.now);
            CHECK(!p.alice.poll_write().has_value());
        }
        CHECK(p.written == written_at_loss);
        CHECK_FALSE(p.take_consent_lost());  // reported once
    }

    // RFC 7675 section 5.1: a response received after consent expiry does
    // not re-establish consent. Expiry is judged on the agent's clock,
    // whichever callback the adapter runs first at that moment. The
    // scenario is one an adapter meets: the peer goes silent, the adapter
    // oversleeps the deadline, and an answer to an earlier probe is
    // waiting on the socket when it finally reads.
    TEST_CASE("a consent response read after the deadline does not refresh consent") {
        ConsentPair p;
        // The last valid response: recorded by the fixture's own loop.
        Agent::time_type last_ok{};
        for (int i = 0; i < 30; ++i) {
            const auto t = p.turn(true);
            REQUIRE(t.woke);
            if (t.answered > 0) last_ok = t.at;
        }
        REQUIRE(last_ok != Agent::time_type{});
        const auto deadline = last_ok + p.alice_cfg.consent_timeout;

        // The peer stops answering. Each wake-up sends a probe whose answer
        // bob writes and the case does not deliver. The adapter is on time
        // until the deadline: each wake-up here is before it.
        for (;;) {
            const auto next = p.alice.poll_timeout();
            REQUIRE(next.has_value());
            if (*next >= deadline) break;
            const auto t = p.turn_unanswered();
            REQUIRE(t.woke);
        }
        REQUIRE(p.held_answer.has_value());  // a probe went unanswered

        // The adapter oversleeps the deadline and reads the socket first.
        // The answer is valid and symmetric; only its time is late.
        const auto late = deadline + std::chrono::milliseconds(1);
        const auto& answer = *p.held_answer;
        p.alice.set_now(late);
        (void)p.alice.handle_read(IceInboundDatagram{answer.to, answer.local, answer.bytes});
        // The read reports it, naming the pair that is no longer consented to.
        std::optional<IceAgentEvent> lost;
        while (auto ev = p.alice.poll_event()) {
            if (ev->kind == IceAgentEvent::Kind::ConsentLost) lost = *ev;
        }
        REQUIRE(lost.has_value());
        CHECK(lost->component == kComponentRtp);
        CHECK(lost->local == ConsentPair::address(26260));
        CHECK(lost->remote == ConsentPair::address(26261));
        CHECK(p.alice.poll_timeout() == std::nullopt);
        // The overdue timer then fires at the same instant: nothing changes.
        p.now = late;
        (void)p.alice.handle_timeout(late);
        CHECK_FALSE(p.take_consent_lost());  // once
        const int written_at_loss = p.written;
        for (int i = 0; i < 20; ++i) {
            p.now += std::chrono::milliseconds(100);
            (void)p.alice.handle_timeout(p.now);
            CHECK(!p.alice.poll_write().has_value());
        }
        CHECK(p.written == written_at_loss);
    }

    // The same moment, the other order: the timer runs first and reports
    // the loss, and the late answer then reaches a pair whose consent is
    // already lost.
    TEST_CASE("a consent response read after ConsentLost was reported changes nothing") {
        ConsentPair p;
        Agent::time_type last_ok{};
        for (int i = 0; i < 30; ++i) {
            const auto t = p.turn(true);
            REQUIRE(t.woke);
            if (t.answered > 0) last_ok = t.at;
        }
        REQUIRE(last_ok != Agent::time_type{});
        const auto deadline = last_ok + p.alice_cfg.consent_timeout;
        // Probes go unanswered while every wake-up is still before the
        // deadline; the next one is the deadline itself.
        for (;;) {
            const auto next = p.alice.poll_timeout();
            REQUIRE(next.has_value());
            if (*next >= deadline) break;
            REQUIRE(p.turn_unanswered().woke);
        }
        REQUIRE(p.alice.poll_timeout() == deadline);
        p.now = deadline;
        (void)p.alice.handle_timeout(deadline);
        REQUIRE(p.take_consent_lost());
        const int written_at_loss = p.written;

        const auto& answer = *p.held_answer;
        p.alice.set_now(deadline);
        (void)p.alice.handle_read(IceInboundDatagram{answer.to, answer.local, answer.bytes});
        CHECK_FALSE(p.take_consent_lost());  // once
        CHECK(p.alice.poll_timeout() == std::nullopt);
        for (int i = 0; i < 20; ++i) {
            p.now += std::chrono::milliseconds(100);
            (void)p.alice.handle_timeout(p.now);
            CHECK(!p.alice.poll_write().has_value());
        }
        CHECK(p.written == written_at_loss);
    }

    // One millisecond short of the deadline the answer is in time, and the
    // deadline moves with it: expiry is not moved earlier to make the read
    // path's job easier.
    TEST_CASE("a consent response read just before the deadline refreshes consent") {
        ConsentPair p;
        Agent::time_type last_ok{};
        for (int i = 0; i < 30; ++i) {
            const auto t = p.turn(true);
            REQUIRE(t.woke);
            if (t.answered > 0) last_ok = t.at;
        }
        REQUIRE(last_ok != Agent::time_type{});
        const auto deadline = last_ok + p.alice_cfg.consent_timeout;
        for (;;) {
            const auto next = p.alice.poll_timeout();
            REQUIRE(next.has_value());
            if (*next >= deadline) break;
            REQUIRE(p.turn_unanswered().woke);
        }
        REQUIRE(p.held_answer.has_value());
        // The last probe's answer arrives just in time.
        const auto just_in_time = deadline - std::chrono::milliseconds(1);
        const auto& answer = *p.held_answer;
        p.alice.set_now(just_in_time);
        (void)p.alice.handle_read(IceInboundDatagram{answer.to, answer.local, answer.bytes});
        CHECK_FALSE(p.take_consent_lost());
        // Consent is measured from that response now.
        p.now = deadline;
        (void)p.alice.handle_timeout(deadline);
        CHECK_FALSE(p.take_consent_lost());
        (void)p.alice.handle_timeout(just_in_time + p.alice_cfg.consent_timeout);
        CHECK(p.take_consent_lost());
    }

    // RFC 8445 §9 lets data keep flowing on the previous selected pair while
    // a restart runs, and RFC 7675 §5.1 then has consent freshness continue
    // on that pair. The check is the previous session's: the peer has not
    // switched, and could not read one signed with the new credentials.
    TEST_CASE(
        "consent checks continue on the previous pair after a restart under the previous "
        "credentials") {
        ConsentPair p;
        for (int i = 0; i < 10; ++i) REQUIRE(p.turn(true).woke);
        REQUIRE(p.alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"})));
        CHECK(p.alice.checklist().pairs().empty());
        // The README's loop, with the peer silent: the next check goes out
        // on the schedule the previous session set.
        const int written_before = p.written;
        for (int i = 0; i < 10 && p.written == written_before; ++i) REQUIRE(p.turn(false).woke);
        REQUIRE(p.written == written_before + 1);
        CHECK(p.last_out.to == ConsentPair::address(26261));
        CHECK(p.last_out.local == ConsentPair::address(26260));
        const auto decoded = byoio::stun::decode(to_span(p.last_out.bytes));
        REQUIRE(decoded);
        const std::string* username = nullptr;
        for (const auto& a : decoded.value().attrs) {
            if (a.type == kAttrUsername) username = &std::get<TextAttr>(a.value).s;
        }
        REQUIRE(username != nullptr);
        CHECK(*username == "bufrag:aufrag");
        OpenSSLCrypto crypto;
        // A request is signed with the password of the peer that receives it
        // (RFC 8445 §7.2.2): bob's, of the previous session.
        const auto signed_before = byoio::stun::verify_message_integrity(
            to_span(p.last_out.bytes), to_span(short_term_key("bpwd")), crypto);
        const auto signed_after = byoio::stun::verify_message_integrity(
            to_span(p.last_out.bytes), to_span(short_term_key("bpwd2")), crypto);
        REQUIRE(signed_before);
        REQUIRE(signed_after);
        CHECK(signed_before.value());
        CHECK_FALSE(signed_after.value());
        // With the peer answering on the previous pair, consent holds for as
        // long as the restart takes: three seconds here, ten timeouts.
        for (int i = 0; i < 40; ++i) REQUIRE(p.turn(true).woke);
        CHECK_FALSE(p.take_consent_lost());
    }

    // Consent on the previous pair can run out while the restart is still
    // going. The event is the caller's signal to stop sending on it.
    TEST_CASE("consent lost during a restart is reported on the previous pair's deadline") {
        ConsentPair p;
        Agent::time_type last_ok{};
        for (int i = 0; i < 30; ++i) {
            const auto t = p.turn(true);
            REQUIRE(t.woke);
            if (t.answered > 0) last_ok = t.at;
        }
        REQUIRE(last_ok != Agent::time_type{});
        REQUIRE(p.alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"})));
        bool lost = false;
        Agent::time_type reported{};
        for (int i = 0; i < 50 && !lost; ++i) {
            const auto t = p.turn(false);
            REQUIRE(t.woke);
            reported = t.at;
            lost = p.take_consent_lost();
        }
        REQUIRE(lost);
        CHECK(reported == last_ok + p.alice_cfg.consent_timeout);
        CHECK(p.alice.poll_timeout() == std::nullopt);
    }

    // A pair whose consent was lost before the restart is not used after it:
    // §5.1 needs a new session for that pair.
    TEST_CASE("a pair whose consent was lost before a restart is not probed after it") {
        ConsentPair p;
        (void)p.lose();
        REQUIRE(p.alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"})));
        CHECK(p.alice.poll_timeout() == std::nullopt);
        const int written = p.written;
        for (int i = 0; i < 20; ++i) {
            p.now += std::chrono::milliseconds(100);
            (void)p.alice.handle_timeout(p.now);
            CHECK(!p.alice.poll_write().has_value());
        }
        CHECK(p.written == written);
    }

    // A new nomination for a component ends the previous pair's consent:
    // from then on the checks go to the new pair, under the new credentials.
    TEST_CASE("a new nomination moves consent to the new pair and ends it on the previous one") {
        ConsentPair p;
        for (int i = 0; i < 10; ++i) REQUIRE(p.turn(true).woke);
        REQUIRE(p.alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"})));
        REQUIRE(p.bob.handle_write(restart_ice({"bufrag2", "bpwd2"}, {"aufrag2", "apwd2"})));
        // New candidates on both sides: a new pair, on new addresses.
        const auto alice_new = ConsentPair::address(26264);
        const auto bob_new = ConsentPair::address(26265);
        (void)p.alice.handle_write(add_local_candidate(host_candidate(alice_new, kComponentRtp)));
        (void)p.alice.handle_write(add_remote_candidate(host_candidate(bob_new, kComponentRtp)));
        (void)p.alice.handle_write(start_ice_checks());
        (void)p.bob.handle_write(add_local_candidate(host_candidate(bob_new, kComponentRtp)));
        (void)p.bob.handle_write(add_remote_candidate(host_candidate(alice_new, kComponentRtp)));
        (void)p.bob.handle_write(start_ice_checks());
        REQUIRE(p.converge());
        REQUIRE(has_kind(drain_events(p.alice), IceAgentEvent::Kind::Nominated));
        p.written = 0;
        p.first_to.reset();
        p.one_target = true;
        for (int i = 0; i < 40; ++i) REQUIRE(p.turn(true).woke);
        // Every check went to one pair, the new one, and at least one went.
        REQUIRE(p.written > 0);
        CHECK(p.one_target);
        CHECK(p.last_out.to == bob_new);
        CHECK(p.last_out.local == alice_new);
        const auto decoded = byoio::stun::decode(to_span(p.last_out.bytes));
        REQUIRE(decoded);
        const std::string* username = nullptr;
        for (const auto& a : decoded.value().attrs) {
            if (a.type == kAttrUsername) username = &std::get<TextAttr>(a.value).s;
        }
        REQUIRE(username != nullptr);
        CHECK(*username == "bufrag2:aufrag2");
        // Signed with the password of the peer that receives it, the new
        // session's bob (RFC 8445 §7.2.2).
        OpenSSLCrypto crypto;
        const auto signed_new = byoio::stun::verify_message_integrity(
            to_span(p.last_out.bytes), to_span(short_term_key("bpwd2")), crypto);
        const auto signed_old = byoio::stun::verify_message_integrity(
            to_span(p.last_out.bytes), to_span(short_term_key("bpwd")), crypto);
        REQUIRE(signed_new);
        REQUIRE(signed_old);
        CHECK(signed_new.value());
        CHECK_FALSE(signed_old.value());
        CHECK_FALSE(p.take_consent_lost());
    }

    // If the previous pair's consent runs out during the restart and the
    // restart then nominates a new pair, the old latch must not silence
    // consent on the new pair.
    TEST_CASE(
        "a new nomination after consent is lost during a restart starts consent on the new pair") {
        ConsentPair p;
        for (int i = 0; i < 10; ++i) REQUIRE(p.turn(true).woke);
        REQUIRE(p.alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"})));
        bool lost = false;
        for (int i = 0; i < 50 && !lost; ++i) {
            const auto t = p.turn(false);
            REQUIRE(t.woke);
            lost = p.take_consent_lost();
        }
        REQUIRE(lost);
        REQUIRE(p.alice.poll_timeout() == std::nullopt);
        REQUIRE(p.bob.handle_write(restart_ice({"bufrag2", "bpwd2"}, {"aufrag2", "apwd2"})));
        const auto alice_new = ConsentPair::address(26268);
        const auto bob_new = ConsentPair::address(26269);
        (void)p.alice.handle_write(add_local_candidate(host_candidate(alice_new, kComponentRtp)));
        (void)p.alice.handle_write(add_remote_candidate(host_candidate(bob_new, kComponentRtp)));
        (void)p.alice.handle_write(start_ice_checks());
        (void)p.bob.handle_write(add_local_candidate(host_candidate(bob_new, kComponentRtp)));
        (void)p.bob.handle_write(add_remote_candidate(host_candidate(alice_new, kComponentRtp)));
        (void)p.bob.handle_write(start_ice_checks());
        REQUIRE(p.converge());
        REQUIRE(has_kind(drain_events(p.alice), IceAgentEvent::Kind::Nominated));
        p.written = 0;
        for (int i = 0; i < 10; ++i) REQUIRE(p.turn(true).woke);
        REQUIRE(p.written > 0);
        CHECK(p.last_out.to == bob_new);
        CHECK(p.last_out.local == alice_new);
        CHECK_FALSE(p.take_consent_lost());
    }

    // A restart can fail: the new checklist runs out of pairs. RFC 8445
    // section 12.1 keeps the previous selected pair in service only while
    // the restart runs, and the caller learns from this agent when to stop
    // sending on it: a ConsentLost naming the previous pair, the same event
    // as when consent runs out.
    TEST_CASE("a failed restart ends consent on the previous pair with a ConsentLost") {
        ConsentPair p;
        for (int i = 0; i < 10; ++i) REQUIRE(p.turn(true).woke);
        (void)p.take_consent_lost();
        REQUIRE(p.alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"})));
        // New candidates on new addresses that nobody answers.
        const auto alice_new = ConsentPair::address(26272);
        const auto bob_new = ConsentPair::address(26273);
        (void)p.alice.handle_write(add_local_candidate(host_candidate(alice_new, kComponentRtp)));
        (void)p.alice.handle_write(add_remote_candidate(host_candidate(bob_new, kComponentRtp)));
        (void)p.alice.handle_write(start_ice_checks());

        // The README's loop, bob answering on the previous pair all along,
        // until the agent reports Failed. Every event is recorded in the
        // order it comes out.
        std::vector<IceAgentEvent::Kind> order;
        std::optional<IceAgentEvent> lost_event;
        // The wake-up each event came out in.
        std::size_t lost_turn = 0, failed_turn = 0;
        bool failed = false;
        std::size_t turns = 0;
        for (int i = 0; i < 20000 && !failed; ++i) {
            const auto t = p.turn(true);
            REQUIRE(t.woke);
            ++turns;
            while (auto ev = p.alice.poll_event()) {
                order.push_back(ev->kind);
                if (ev->kind == IceAgentEvent::Kind::ConsentLost) {
                    lost_event = *ev;
                    lost_turn = turns;
                }
                if (ev->kind == IceAgentEvent::Kind::Failed) {
                    failed = true;
                    failed_turn = turns;
                }
            }
        }
        REQUIRE(failed);
        REQUIRE(lost_event.has_value());
        // The loss is reported BY the failure, not by consent running out
        // earlier: the old peer has been answering all along. Both events
        // come out of the same wake-up.
        CHECK(lost_turn == failed_turn);
        CHECK(order.size() == 2);
        // ConsentLost comes first: an adapter that tears its session down on
        // Failed has to have seen by then that the previous pair is no
        // longer consented to.
        REQUIRE(order.size() >= 2);
        CHECK(order[order.size() - 2] == IceAgentEvent::Kind::ConsentLost);
        CHECK(order.back() == IceAgentEvent::Kind::Failed);
        CHECK(lost_event->component == kComponentRtp);
        CHECK(lost_event->local == ConsentPair::address(26260));
        CHECK(lost_event->remote == ConsentPair::address(26261));
        CHECK(p.alice.poll_timeout() == std::nullopt);
        const int written_at_failure = p.written;
        for (int i = 0; i < 50; ++i) {
            p.now += std::chrono::milliseconds(100);
            (void)p.alice.handle_timeout(p.now);
            CHECK(!p.alice.poll_write().has_value());
        }
        CHECK(p.written == written_at_failure);
        CHECK_FALSE(p.take_consent_lost());  // once
    }

    // The previous pair's consent can run out while the restart is still
    // going, and the restart can then fail as well. The loss was reported
    // on the previous pair's deadline; the failure does not report it again.
    TEST_CASE("a failed restart does not report a consent that ran out earlier again") {
        ConsentPair p;
        Agent::time_type last_ok{};
        for (int i = 0; i < 30; ++i) {
            const auto t = p.turn(true);
            REQUIRE(t.woke);
            if (t.answered > 0) last_ok = t.at;
        }
        REQUIRE(last_ok != Agent::time_type{});
        REQUIRE(p.alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"})));
        // New candidates on new addresses that nobody answers.
        const auto alice_new = ConsentPair::address(26272);
        const auto bob_new = ConsentPair::address(26273);
        (void)p.alice.handle_write(add_local_candidate(host_candidate(alice_new, kComponentRtp)));
        (void)p.alice.handle_write(add_remote_candidate(host_candidate(bob_new, kComponentRtp)));
        (void)p.alice.handle_write(start_ice_checks());

        // The README's loop with the old peer silent from here on, until the
        // agent reports Failed. Every event is recorded in the order it
        // comes out, with the wake-up it came out in.
        std::vector<IceAgentEvent::Kind> order;
        std::optional<IceAgentEvent> lost_event;
        Agent::time_type reported{};
        std::size_t lost_turn = 0, failed_turn = 0, turns = 0;
        bool failed = false;
        for (int i = 0; i < 20000 && !failed; ++i) {
            const auto t = p.turn(false);
            REQUIRE(t.woke);
            ++turns;
            while (auto ev = p.alice.poll_event()) {
                order.push_back(ev->kind);
                if (ev->kind == IceAgentEvent::Kind::ConsentLost) {
                    lost_event = *ev;
                    reported = t.at;
                    lost_turn = turns;
                }
                if (ev->kind == IceAgentEvent::Kind::Failed) {
                    failed = true;
                    failed_turn = turns;
                }
            }
        }
        REQUIRE(failed);
        REQUIRE(lost_event.has_value());
        // One loss, and it is the one consent running out reported: on the
        // previous pair's deadline, in an earlier wake-up than the failure.
        CHECK(order.size() == 2);
        REQUIRE(order.size() >= 2);
        CHECK(order[order.size() - 2] == IceAgentEvent::Kind::ConsentLost);
        CHECK(order.back() == IceAgentEvent::Kind::Failed);
        CHECK(reported == last_ok + p.alice_cfg.consent_timeout);
        CHECK(lost_turn < failed_turn);
        CHECK(lost_event->local == ConsentPair::address(26260));
        CHECK(lost_event->remote == ConsentPair::address(26261));
        CHECK(p.alice.poll_timeout() == std::nullopt);
        const int written_at_failure = p.written;
        for (int i = 0; i < 50; ++i) {
            p.now += std::chrono::milliseconds(100);
            (void)p.alice.handle_timeout(p.now);
            CHECK(!p.alice.poll_write().has_value());
        }
        CHECK(p.written == written_at_failure);
        CHECK_FALSE(p.take_consent_lost());
    }

    // A session with two components has a previous pair for each. The
    // failure ends the consent on both, each event naming its own pair,
    // before Failed.
    TEST_CASE("a failed restart ends consent on the previous pair of every component") {
        ConsentPair p{true};
        for (int i = 0; i < 10; ++i) REQUIRE(p.turn(true).woke);
        (void)p.take_consent_lost();
        REQUIRE(p.alice.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"})));
        // New candidates for both components, on new addresses that nobody
        // answers.
        const auto alice_rtp = ConsentPair::address(26272);
        const auto bob_rtp = ConsentPair::address(26273);
        const auto alice_rtcp = ConsentPair::address(26274);
        const auto bob_rtcp = ConsentPair::address(26275);
        (void)p.alice.handle_write(add_local_candidate(host_candidate(alice_rtp, kComponentRtp)));
        (void)p.alice.handle_write(add_remote_candidate(host_candidate(bob_rtp, kComponentRtp)));
        (void)p.alice.handle_write(add_local_candidate(host_candidate(alice_rtcp, kComponentRtcp)));
        (void)p.alice.handle_write(add_remote_candidate(host_candidate(bob_rtcp, kComponentRtcp)));
        (void)p.alice.handle_write(start_ice_checks());

        // The README's loop, bob answering both previous pairs all along,
        // until the agent reports Failed.
        std::vector<IceAgentEvent> events;
        bool failed = false;
        for (int i = 0; i < 20000 && !failed; ++i) {
            const auto t = p.turn(true);
            REQUIRE(t.woke);
            while (auto ev = p.alice.poll_event()) {
                events.push_back(*ev);
                failed = failed || ev->kind == IceAgentEvent::Kind::Failed;
            }
        }
        REQUIRE(failed);
        // The two losses come first, then Failed: an adapter that tears its
        // session down on Failed has seen by then that neither previous pair
        // is consented to any more.
        REQUIRE(events.size() == 3);
        CHECK(events[0].kind == IceAgentEvent::Kind::ConsentLost);
        CHECK(events[1].kind == IceAgentEvent::Kind::ConsentLost);
        CHECK(events[2].kind == IceAgentEvent::Kind::Failed);
        // Each names its own component's previous pair.
        const auto loss_of = [&](std::uint16_t component) -> const IceAgentEvent* {
            for (const auto& ev : events) {
                if (ev.kind == IceAgentEvent::Kind::ConsentLost && ev.component == component) {
                    return &ev;
                }
            }
            return nullptr;
        };
        REQUIRE(loss_of(kComponentRtp) != nullptr);
        REQUIRE(loss_of(kComponentRtcp) != nullptr);
        CHECK(loss_of(kComponentRtp)->local == ConsentPair::address(26260));
        CHECK(loss_of(kComponentRtp)->remote == ConsentPair::address(26261));
        CHECK(loss_of(kComponentRtcp)->local == ConsentPair::address(26262));
        CHECK(loss_of(kComponentRtcp)->remote == ConsentPair::address(26263));
        CHECK(p.alice.poll_timeout() == std::nullopt);
        const int written_at_failure = p.written;
        for (int i = 0; i < 50; ++i) {
            p.now += std::chrono::milliseconds(100);
            (void)p.alice.handle_timeout(p.now);
            CHECK(!p.alice.poll_write().has_value());
        }
        CHECK(p.written == written_at_failure);
        CHECK_FALSE(p.take_consent_lost());
    }
}

namespace {

// Consent freshness on, as a consumer writes it, and nothing else: the
// timers are the defaults unless a case sets them.
IceAgentConfig consent_config() {
    IceAgentConfig cfg;
    cfg.local = {"aufrag", "apwd"};
    cfg.remote = {"bufrag", "bpwd"};
    cfg.role = IceRole::Controlling;
    cfg.tiebreaker = 100;
    cfg.consent = true;
    return cfg;
}

IceAgentConfig full_peer() {
    IceAgentConfig cfg;
    cfg.local = {"bufrag", "bpwd"};
    cfg.remote = {"aufrag", "apwd"};
    cfg.role = IceRole::Controlled;
    cfg.tiebreaker = 50;
    return cfg;
}

const TransportAddress timers_alice = TransportAddress::ipv4({127, 0, 0, 1}, 20050);
const TransportAddress timers_bob = TransportAddress::ipv4({127, 0, 0, 1}, 20051);

// Both sides started with one host candidate each, on a fixed step, until
// they complete. Returns whether they did.
bool complete(Agent& alice, Agent& bob) {
    REQUIRE(alice.handle_write(add_local_candidate(host_candidate(timers_alice, kComponentRtp))));
    REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(timers_bob, kComponentRtp))));
    REQUIRE(alice.handle_write(start_ice_checks()));
    REQUIRE(bob.handle_write(add_local_candidate(host_candidate(timers_bob, kComponentRtp))));
    REQUIRE(bob.handle_write(add_remote_candidate(host_candidate(timers_alice, kComponentRtp))));
    REQUIRE(bob.handle_write(start_ice_checks()));
    pump(alice, bob);
    (void)drain_events(alice);
    (void)drain_events(bob);
    return alice.state() == ChecklistState::Completed && bob.state() == ChecklistState::Completed;
}

// Whether alice writes anything when its clock is driven, a second at a
// time, through `seconds` of handle_timeout() calls after `from`.
bool writes_in(Agent& alice, Agent::time_type from, int seconds) {
    bool wrote = false;
    for (int i = 1; i <= seconds; ++i) {
        const auto at = from + std::chrono::seconds(i);
        alice.set_now(at);
        (void)alice.handle_timeout(at);
        while (alice.poll_write()) wrote = true;
    }
    return wrote;
}

}  // namespace

// RFC 7675 §5.1: "Implementations MUST NOT set the period between checks to
// less than 4 seconds", which the jitter of 0.8 to 1.2 times the basic
// period keeps true of a period of 5 seconds or more, and "Consent expires
// after 30 seconds." Start asks for both, before it touches anything, of an
// agent that will send consent checks. IceAgentConfig::accelerated_clock, for
// a clock a test or a simulation advances by hand, lets the two timers be
// shortened. What no agent is let: a timer that is not positive, or one
// longer than half the clock's range.
TEST_SUITE("IceAgent consent timers at Start (RFC 7675 §5.1)") {
    // The configuration a consumer writes: consent on, and nothing else.
    TEST_CASE(
        "the default consent timers are accepted, and the checks go out four to six "
        "seconds apart") {
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        cfg.role = IceRole::Controlling;
        cfg.tiebreaker = 100;
        cfg.consent = true;
        REQUIRE(cfg.consent_period == std::chrono::seconds(5));
        REQUIRE(cfg.consent_timeout == std::chrono::seconds(30));
        REQUIRE(!cfg.accelerated_clock);
        Agent alice{cfg};
        Agent bob{full_peer()};
        REQUIRE(complete(alice, bob));

        // The README's loop, the peer answering: one consent check on every
        // wake-up, and no two less than 4 or as much as 6 seconds apart.
        std::optional<Agent::time_type> previous;
        int checks = 0;
        for (int turn = 0; turn < 12; ++turn) {
            const auto next = alice.poll_timeout();
            REQUIRE(next.has_value());
            (void)alice.handle_timeout(*next);  // advances the clock itself
            while (auto out = alice.poll_write()) {
                const auto decoded = byoio::stun::decode(to_span(out->bytes));
                REQUIRE(decoded);
                CHECK(decoded.value().cls == byoio::stun::MsgClass::Request);
                if (previous) {
                    const auto gap = *next - *previous;
                    CHECK(gap >= std::chrono::seconds(4));
                    CHECK(gap < std::chrono::seconds(6));
                }
                previous = *next;
                ++checks;
                bob.set_now(*next);
                (void)bob.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
            }
            bob.set_now(*next);
            (void)bob.handle_timeout(*next);
            alice.set_now(*next);
            route(bob, alice);
        }
        CHECK(checks == 12);
        CHECK(!has_kind(drain_events(alice), IceAgentEvent::Kind::ConsentLost));
    }

    // A zero period is what a review of 0.19.1 found: every consent check is
    // scheduled for the present time, so an adapter whose clock advances only
    // on its timeouts never reaches the consent deadline.
    TEST_CASE(
        "Start refuses a consent timer that is not positive, on an accelerated clock too, "
        "and leaves the agent as it was") {
        for (const bool accelerated : {false, true}) {
            for (const bool the_period : {true, false}) {
                for (const Duration bad :
                     {Duration::zero(), Duration{-1}, Duration{-std::chrono::seconds(1)}}) {
                    IceAgentConfig cfg = consent_config();
                    cfg.accelerated_clock = accelerated;
                    Duration& timer = the_period ? cfg.consent_period : cfg.consent_timeout;
                    timer = bad;
                    const char* name = the_period ? "consent_period" : "consent_timeout";
                    Agent alice{cfg};
                    REQUIRE(alice.handle_write(
                        add_local_candidate(host_candidate(timers_alice, kComponentRtp))));
                    const auto before = alice.state();
                    const auto started = alice.handle_write(start_ice_checks());
                    REQUIRE(!started);
                    CHECK(started.error().category == ErrorCategory::Invalid);
                    CHECK(started.error().message.value_or("").find(name) != std::string::npos);
                    // As it was: nothing started, nothing to wait for or to send, and Start is
                    // refused again the same way, not as one already made.
                    CHECK(alice.state() == before);
                    CHECK(!alice.poll_timeout().has_value());
                    CHECK(!alice.poll_write().has_value());
                    const auto again = alice.handle_write(start_ice_checks());
                    REQUIRE(!again);
                    CHECK(again.error().message == started.error().message);
                }
            }
        }
    }

    TEST_CASE("Start refuses a consent period under five seconds unless the clock is accelerated") {
        for (const Duration period : {Duration{1}, Duration{std::chrono::milliseconds(4999)},
                                      Duration{std::chrono::seconds(4)}}) {
            INFO("period " << period.count() << "ns");
            IceAgentConfig cfg = consent_config();
            cfg.consent_period = period;
            Agent alice{cfg};
            const auto started = alice.handle_write(start_ice_checks());
            REQUIRE(!started);
            CHECK(started.error().category == ErrorCategory::Invalid);
            CHECK(started.error().message.value_or("").find("consent_period must be at least 5s") !=
                  std::string::npos);

            // The same timers with the flag set: Start is let.
            cfg.accelerated_clock = true;
            Agent fast{cfg};
            REQUIRE(fast.handle_write(start_ice_checks()));
        }
    }

    TEST_CASE(
        "Start refuses a consent timeout over thirty seconds unless the clock is accelerated") {
        for (const Duration timeout :
             {Duration{std::chrono::seconds(30)} + Duration{1}, Duration{std::chrono::seconds(31)},
              Duration{std::chrono::minutes(5)}}) {
            INFO("timeout " << timeout.count() << "ns");
            IceAgentConfig cfg = consent_config();
            cfg.consent_timeout = timeout;
            Agent alice{cfg};
            const auto started = alice.handle_write(start_ice_checks());
            REQUIRE(!started);
            CHECK(started.error().category == ErrorCategory::Invalid);
            CHECK(started.error().message.value_or("").find(
                      "consent_timeout must be at most 30s") != std::string::npos);

            cfg.accelerated_clock = true;
            Agent fast{cfg};
            REQUIRE(fast.handle_write(start_ice_checks()));
        }
    }

    // Both timers are added to a time of day: the jittered interval to the
    // present time, the timeout to the last valid response. One past half the
    // clock's range overflows that, which is undefined behaviour whatever the
    // clock is.
    TEST_CASE(
        "Start refuses a consent timer longer than half the clock's range, on an accelerated "
        "clock too") {
        const Duration longest = Duration::max() / 2;
        for (const bool accelerated : {false, true}) {
            for (const bool the_period : {true, false}) {
                IceAgentConfig cfg = consent_config();
                cfg.accelerated_clock = accelerated;
                Duration& timer = the_period ? cfg.consent_period : cfg.consent_timeout;
                timer = longest + Duration{1};
                const char* name = the_period ? "consent_period" : "consent_timeout";
                Agent alice{cfg};
                const auto started = alice.handle_write(start_ice_checks());
                REQUIRE(!started);
                CHECK(started.error().message.value_or("").find(name) != std::string::npos);
                CHECK(started.error().message.value_or("").find(
                          "longer than half the clock's range") != std::string::npos);
            }
            // The boundary itself is let: a period there on either clock...
            IceAgentConfig cfg = consent_config();
            cfg.accelerated_clock = accelerated;
            cfg.consent_period = longest;
            Agent alice{cfg};
            REQUIRE(alice.handle_write(start_ice_checks()));
        }
        // ... and a timeout there on an accelerated clock only, since it is over thirty seconds.
        IceAgentConfig cfg = consent_config();
        cfg.consent_timeout = longest;
        Agent alice{cfg};
        REQUIRE(!alice.handle_write(start_ice_checks()));
        cfg.accelerated_clock = true;
        Agent fast{cfg};
        REQUIRE(fast.handle_write(start_ice_checks()));
    }

    // An ICE-lite agent never sends a consent check, and with consent
    // freshness off there are none to time: the timers are never read, so
    // they are not asked for. Both still complete, and send nothing after.
    TEST_CASE(
        "an ICE-lite agent, or one with consent freshness off, is not asked for consent "
        "timers") {
        for (const bool lite : {true, false}) {
            IceAgentConfig cfg = consent_config();
            if (lite) {
                cfg.lite = true;  // forced Controlled: the peer below nominates
            } else {
                cfg.consent = false;
            }
            cfg.consent_period = Duration::zero();
            cfg.consent_timeout = Duration{-1};
            Agent alice{cfg};
            IceAgentConfig peer = full_peer();
            peer.role = IceRole::Controlling;
            peer.tiebreaker = 60;
            peer.lite = false;
            Agent bob{peer};
            REQUIRE(complete(alice, bob));
            CHECK(!writes_in(alice, Agent::time_type{}, 120));
        }
    }

    // The jittered interval is a product truncated to the clock's ticks. With
    // a period of one tick, half the intervals would come out as nothing, and
    // the next check would be scheduled for the present time again.
    TEST_CASE(
        "on an accelerated clock a one-tick period never schedules a check for the present "
        "time") {
        IceAgentConfig cfg = consent_config();
        cfg.consent_period = Duration{1};
        cfg.consent_timeout = std::chrono::milliseconds(300);
        cfg.accelerated_clock = true;
        Agent alice{cfg};
        Agent bob{full_peer()};
        REQUIRE(complete(alice, bob));

        // The README's loop, the peer answering: every wake-up is later than
        // the one before, and each one sends a check.
        std::optional<Agent::time_type> previous;
        int checks = 0;
        for (int turn = 0; turn < 400; ++turn) {
            const auto next = alice.poll_timeout();
            REQUIRE(next.has_value());
            if (previous) CHECK(*next > *previous);
            previous = *next;
            (void)alice.handle_timeout(*next);  // advances the clock itself
            while (auto out = alice.poll_write()) {
                const auto decoded = byoio::stun::decode(to_span(out->bytes));
                REQUIRE(decoded);
                CHECK(decoded.value().cls == byoio::stun::MsgClass::Request);
                ++checks;
                bob.set_now(*next);
                (void)bob.handle_read(IceInboundDatagram{out->to, out->local, out->bytes});
            }
            bob.set_now(*next);
            (void)bob.handle_timeout(*next);
            alice.set_now(*next);
            route(bob, alice);
        }
        CHECK(checks == 400);
        CHECK(!has_kind(drain_events(alice), IceAgentEvent::Kind::ConsentLost));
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
        alice_cfg.accelerated_clock = true;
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

// RFC 8838 §12 on the state of a newly formed pair: Rule 1 makes it Waiting
// if it is "the topmost pair in the column", Rule 2 if the foundation has a
// pair in the Succeeded state, and "Rule 3: In all other cases, set the state
// to Frozen". Every new pair was inserted as Waiting, so a foundation could
// run two checks at once.
TEST_SUITE("IceAgent: the state of a trickled pair (RFC 8838 §12)") {
    // Two components; both sides' candidates share a foundation, so every
    // pair has one pair foundation, and its RTP pair is the topmost pair.
    const auto alice_rtp = TransportAddress::ipv4({127, 0, 0, 1}, 21400);
    const auto alice_rtcp = TransportAddress::ipv4({127, 0, 0, 1}, 21401);
    const auto bob_rtp = TransportAddress::ipv4({127, 0, 0, 1}, 21410);
    const auto bob_rtcp = TransportAddress::ipv4({127, 0, 0, 1}, 21411);

    IceAgentConfig two_components(IceCredentials local, IceCredentials remote, IceRole role,
                                  std::uint64_t tiebreaker) {
        IceAgentConfig cfg;
        cfg.local = std::move(local);
        cfg.remote = std::move(remote);
        cfg.role = role;
        cfg.tiebreaker = tiebreaker;
        cfg.trickle = true;
        cfg.components = {kComponentRtp, kComponentRtcp};
        return cfg;
    }

    // The pair of the given component, if the checklist holds one.
    std::optional<std::size_t> pair_of(const Agent& agent, std::uint16_t component) {
        for (std::size_t i = 0; i < agent.checklist().pairs().size(); ++i) {
            if (agent.checklist().pair(i).local.component == component) return i;
        }
        return std::nullopt;
    }

    TEST_CASE("a trickled pair that is not topmost in its foundation starts Frozen") {
        Agent alice{
            two_components({"aufrag", "apwd"}, {"bufrag", "bpwd"}, IceRole::Controlling, 100)};
        REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(start_ice_checks()));
        // Both sides trickle their RTCP candidate: a second pair of the same
        // foundation, under the RTP pair, and no pair of it has succeeded.
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_rtcp, kComponentRtcp))));
        REQUIRE(
            alice.handle_write(add_local_candidate(host_candidate(alice_rtcp, kComponentRtcp))));
        const auto rtcp = pair_of(alice, kComponentRtcp);
        REQUIRE(rtcp.has_value());
        CHECK(alice.checklist().pair(*rtcp).state == CandidatePairState::Frozen);
        // While its foundation's RTP pair is Waiting, then InProgress, the
        // RTCP pair sends nothing. The RTP pair's check is seen on the wire,
        // so the silence is the Frozen pair's and not an idle agent's.
        bool rtp_check_sent = false;
        for (int tick = 1; tick <= 3; ++tick) {
            (void)alice.handle_timeout(Agent::time_type{} + std::chrono::milliseconds(50 * tick));
            while (auto out = alice.poll_write()) {
                CHECK(out->to != bob_rtcp);
                if (out->to == bob_rtp) rtp_check_sent = true;
            }
        }
        CHECK(rtp_check_sent);
    }

    TEST_CASE(
        "a trickled pair with the lowest component ID of an existing foundation starts Waiting") {
        // Rule 1: the RTCP pair came first; the RTP pair that trickles in
        // after it is the topmost pair of the foundation.
        Agent alice{
            two_components({"aufrag", "apwd"}, {"bufrag", "bpwd"}, IceRole::Controlling, 100)};
        REQUIRE(
            alice.handle_write(add_local_candidate(host_candidate(alice_rtcp, kComponentRtcp))));
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_rtcp, kComponentRtcp))));
        REQUIRE(alice.handle_write(start_ice_checks()));
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_rtp, kComponentRtp))));
        const auto rtp = pair_of(alice, kComponentRtp);
        const auto rtcp = pair_of(alice, kComponentRtcp);
        REQUIRE(rtp.has_value());
        REQUIRE(rtcp.has_value());
        CHECK(alice.checklist().pair(*rtp).state == CandidatePairState::Waiting);
        // The pair that was topmost until then is left as it was: §12 sets
        // the new pair's state and says nothing about the others.
        CHECK(alice.checklist().pair(*rtcp).state == CandidatePairState::Waiting);
    }

    TEST_CASE(
        "a trickled pair that ties with a pair of its foundation is not topmost and starts "
        "Frozen") {
        // §12 does not say which of two pairs with the same component ID and
        // priority is the topmost one. The pair that is already there was
        // topmost first, so the newcomer waits like any other Frozen pair.
        const auto bob_rtp_again = TransportAddress::ipv4({127, 0, 0, 1}, 21412);
        Agent alice{
            two_components({"aufrag", "apwd"}, {"bufrag", "bpwd"}, IceRole::Controlling, 100)};
        REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(start_ice_checks()));
        REQUIRE(
            alice.handle_write(add_remote_candidate(host_candidate(bob_rtp_again, kComponentRtp))));
        REQUIRE(alice.checklist().pairs().size() == 2);
        std::optional<std::size_t> newcomer;
        for (std::size_t i = 0; i < alice.checklist().pairs().size(); ++i) {
            if (alice.checklist().pair(i).remote.address == bob_rtp_again) newcomer = i;
        }
        REQUIRE(newcomer.has_value());
        CHECK(alice.checklist().pair(*newcomer).priority == alice.checklist().pair(0).priority);
        CHECK(alice.checklist().pair(*newcomer).state == CandidatePairState::Frozen);
    }

    TEST_CASE("a trickled pair that outranks a pair of its foundation on priority starts Waiting") {
        // Rule 1 with the component IDs equal: the higher priority is the
        // topmost pair. The newcomer differs from the pair already there by
        // its priority only: same foundation, same component.
        const auto bob_rtp_higher = TransportAddress::ipv4({127, 0, 0, 1}, 21413);
        auto higher = host_candidate(bob_rtp_higher, kComponentRtp);
        higher.priority += 1000;
        Agent alice{
            two_components({"aufrag", "apwd"}, {"bufrag", "bpwd"}, IceRole::Controlling, 100)};
        REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(start_ice_checks()));
        REQUIRE(alice.handle_write(add_remote_candidate(std::move(higher))));
        REQUIRE(alice.checklist().pairs().size() == 2);
        std::optional<std::size_t> newcomer;
        for (std::size_t i = 0; i < alice.checklist().pairs().size(); ++i) {
            if (alice.checklist().pair(i).remote.address == bob_rtp_higher) newcomer = i;
        }
        REQUIRE(newcomer.has_value());
        CHECK(alice.checklist().pair(*newcomer).priority > alice.checklist().pair(0).priority);
        CHECK(alice.checklist().pair(*newcomer).state == CandidatePairState::Waiting);
        // The pair it outranked was topmost until then, and is left Waiting.
        CHECK(alice.checklist().pair(0).state == CandidatePairState::Waiting);
    }

    TEST_CASE("a trickled pair of a foundation with a Succeeded pair starts Waiting") {
        // Rule 2. Two agents: the RTP pair's check succeeds once the request
        // and its answer have travelled.
        Agent alice{
            two_components({"aufrag", "apwd"}, {"bufrag", "bpwd"}, IceRole::Controlling, 100)};
        Agent bob{two_components({"bufrag", "bpwd"}, {"aufrag", "apwd"}, IceRole::Controlled, 50)};
        REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_rtp, kComponentRtp))));
        REQUIRE(bob.handle_write(add_local_candidate(host_candidate(bob_rtp, kComponentRtp))));
        REQUIRE(bob.handle_write(add_remote_candidate(host_candidate(alice_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(start_ice_checks()));
        REQUIRE(bob.handle_write(start_ice_checks()));
        (void)alice.handle_timeout(Agent::time_type{} + std::chrono::milliseconds(50));
        route(alice, bob);
        route(bob, alice);
        const auto rtp = pair_of(alice, kComponentRtp);
        REQUIRE(rtp.has_value());
        REQUIRE(alice.checklist().pair(*rtp).state == CandidatePairState::Succeeded);

        // Both sides trickle their RTCP candidate.
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_rtcp, kComponentRtcp))));
        REQUIRE(
            alice.handle_write(add_local_candidate(host_candidate(alice_rtcp, kComponentRtcp))));
        const auto rtcp = pair_of(alice, kComponentRtcp);
        REQUIRE(rtcp.has_value());
        CHECK(alice.checklist().pair(*rtcp).state == CandidatePairState::Waiting);
    }

    TEST_CASE("a Frozen trickled pair turns Waiting when a pair of its foundation succeeds") {
        // RFC 8445 §7.2.5.3.3 unfreezes the pairs of a foundation once one of
        // them succeeds; the frozen algorithm lets a foundation run its checks
        // one after the other, not never.
        Agent alice{
            two_components({"aufrag", "apwd"}, {"bufrag", "bpwd"}, IceRole::Controlling, 100)};
        Agent bob{two_components({"bufrag", "bpwd"}, {"aufrag", "apwd"}, IceRole::Controlled, 50)};
        REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_rtp, kComponentRtp))));
        REQUIRE(bob.handle_write(add_local_candidate(host_candidate(bob_rtp, kComponentRtp))));
        REQUIRE(bob.handle_write(add_remote_candidate(host_candidate(alice_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(start_ice_checks()));
        REQUIRE(bob.handle_write(start_ice_checks()));
        // The RTP check is sent and not yet answered when the RTCP pair forms.
        (void)alice.handle_timeout(Agent::time_type{} + std::chrono::milliseconds(50));
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_rtcp, kComponentRtcp))));
        REQUIRE(
            alice.handle_write(add_local_candidate(host_candidate(alice_rtcp, kComponentRtcp))));
        const auto rtcp = pair_of(alice, kComponentRtcp);
        const auto rtp = pair_of(alice, kComponentRtp);
        REQUIRE(rtcp.has_value());
        REQUIRE(rtp.has_value());
        REQUIRE(alice.checklist().pair(*rtcp).state == CandidatePairState::Frozen);
        // The RTP pair's check is in flight and stays so: §12 sets the new
        // pair's state and no other.
        CHECK(alice.checklist().pair(*rtp).state == CandidatePairState::InProgress);

        route(alice, bob);
        route(bob, alice);
        REQUIRE(alice.checklist().pair(*rtp).state == CandidatePairState::Succeeded);
        CHECK(alice.checklist().pair(*rtcp).state == CandidatePairState::Waiting);
    }
}

// RFC 8838 on candidates around end-of-candidates. Section 13: once an agent
// has conveyed the indication it "MUST NOT convey any more candidates", and
// new ones are possible "only through an ICE restart". Section 14: an agent
// that has received one "MUST ignore any newly received candidates". Neither
// rule was enforced: a candidate added after the matching done signal was
// paired and checked like any other.
TEST_SUITE("IceAgent: candidates after end-of-candidates (RFC 8838 §13/§14)") {
    const auto local = TransportAddress::ipv4({127, 0, 0, 1}, 21000);
    const auto late_local = TransportAddress::ipv4({127, 0, 0, 1}, 21001);
    const auto remote = TransportAddress::ipv4({127, 0, 0, 1}, 21100);
    const auto late_remote = TransportAddress::ipv4({127, 0, 0, 1}, 21101);

    IceAgentConfig trickle_config() {
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        cfg.trickle = true;
        return cfg;
    }

    TEST_CASE("in trickle mode each side takes candidates until it signals done") {
        Agent agent{trickle_config()};
        REQUIRE(agent.handle_write(add_local_candidate(host_candidate(local, kComponentRtp))));
        REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(remote, kComponentRtp))));
        REQUIRE(agent.handle_write(start_ice_checks()));

        REQUIRE(
            agent.handle_write(add_remote_candidate(host_candidate(late_remote, kComponentRtp))));
        REQUIRE(agent.handle_write(add_local_candidate(host_candidate(late_local, kComponentRtp))));
        // Each newcomer was paired against both candidates of the other side.
        CHECK(agent.checklist().pairs().size() == 4);
    }

    TEST_CASE("a remote candidate added after remote_candidates_done() is ignored") {
        Agent agent{trickle_config()};
        REQUIRE(agent.handle_write(add_local_candidate(host_candidate(local, kComponentRtp))));
        REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(remote, kComponentRtp))));
        REQUIRE(agent.handle_write(start_ice_checks()));
        REQUIRE(agent.handle_write(local_candidates_done()));
        REQUIRE(agent.handle_write(remote_candidates_done()));

        // Ignored, not an error: it is the peer's late message, and the
        // application should be able to hand over whatever signaling delivers.
        REQUIRE(
            agent.handle_write(add_remote_candidate(host_candidate(late_remote, kComponentRtp))));
        REQUIRE(agent.checklist().pairs().size() == 1);
        CHECK(agent.checklist().pair(0).remote.address == remote);
        // Nor is it ever checked.
        for (int tick = 1; tick <= 6; ++tick) {
            (void)agent.handle_timeout(Agent::time_type{} + std::chrono::milliseconds(50 * tick));
            while (auto out = agent.poll_write()) CHECK(out->to != late_remote);
        }
    }

    TEST_CASE("a local candidate added after local_candidates_done() is rejected") {
        Agent agent{trickle_config()};
        REQUIRE(agent.handle_write(add_local_candidate(host_candidate(local, kComponentRtp))));
        REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(remote, kComponentRtp))));
        REQUIRE(agent.handle_write(start_ice_checks()));
        REQUIRE(agent.handle_write(local_candidates_done()));

        // The application's own mistake: it has said it will convey no more.
        const auto r =
            agent.handle_write(add_local_candidate(host_candidate(late_local, kComponentRtp)));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message ==
              std::optional<std::string>{"local candidates were signaled complete (RFC 8838 §13)"});
        CHECK(agent.checklist().pairs().size() == 1);
    }

    // The default configuration: Start() marks both sides done, so nothing
    // can be added after it unless trickle was asked for.
    TEST_CASE("without trickle nothing can be added after Start()") {
        IceAgentConfig cfg;
        cfg.local = {"aufrag", "apwd"};
        cfg.remote = {"bufrag", "bpwd"};
        Agent agent{cfg};
        REQUIRE(agent.handle_write(add_local_candidate(host_candidate(local, kComponentRtp))));
        REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(remote, kComponentRtp))));
        REQUIRE(agent.handle_write(start_ice_checks()));

        const auto r =
            agent.handle_write(add_local_candidate(host_candidate(late_local, kComponentRtp)));
        REQUIRE_FALSE(r.has_value());
        REQUIRE(
            agent.handle_write(add_remote_candidate(host_candidate(late_remote, kComponentRtp))));
        REQUIRE(agent.checklist().pairs().size() == 1);
        CHECK(agent.checklist().pair(0).local.address == local);
        CHECK(agent.checklist().pair(0).remote.address == remote);
    }

    // RFC 8838 §13, last paragraph: "in all cases, an agent MUST NOT trickle
    // any new candidates within an ICE session after nomination of a
    // candidate pair". A trickle session can complete without either side
    // having signaled done; the conclusion itself then closes both sides.
    TEST_CASE("no candidate can be added after ICE has concluded, done signals or not") {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21200);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21201);
        Agent alice{trickle_config()};
        IceAgentConfig bob_cfg = trickle_config();
        bob_cfg.local = {"bufrag", "bpwd"};
        bob_cfg.remote = {"aufrag", "apwd"};
        bob_cfg.role = IceRole::Controlled;
        bob_cfg.tiebreaker = 50;
        Agent bob{bob_cfg};
        REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
        REQUIRE(bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp))));
        REQUIRE(bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp))));
        REQUIRE(alice.handle_write(start_ice_checks()));
        REQUIRE(bob.handle_write(start_ice_checks()));
        pump(alice, bob);
        REQUIRE(alice.state() == ChecklistState::Completed);
        CHECK(has_kind(drain_events(alice), IceAgentEvent::Kind::Completed));

        const auto r =
            alice.handle_write(add_local_candidate(host_candidate(late_local, kComponentRtp)));
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message ==
              std::optional<std::string>{
                  "ICE has concluded; new candidates need a restart (RFC 8838 §13)"});
        REQUIRE(
            alice.handle_write(add_remote_candidate(host_candidate(late_remote, kComponentRtp))));
        CHECK(alice.checklist().pairs().size() == 1);
    }

    // The same rule before the conclusion. §13 says "after nomination of a
    // candidate pair", and a nomination is not the conclusion: with a second
    // component still to be satisfied ICE goes on, and a local candidate was
    // admitted in that window. The controlled side learns the nomination from
    // the request that carried USE-CANDIDATE, so it is bound as well.
    TEST_CASE("a local candidate is refused once a pair is nominated and before ICE concludes") {
        const auto alice_rtp = TransportAddress::ipv4({127, 0, 0, 1}, 21300);
        const auto alice_rtcp = TransportAddress::ipv4({127, 0, 0, 1}, 21301);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 21310);
        IceAgentConfig alice_cfg = trickle_config();
        alice_cfg.components = {kComponentRtp, kComponentRtcp};
        alice_cfg.role = IceRole::Controlling;
        alice_cfg.tiebreaker = 100;
        Agent alice{alice_cfg};
        IceAgentConfig bob_cfg = trickle_config();
        bob_cfg.local = {"bufrag", "bpwd"};
        bob_cfg.remote = {"aufrag", "apwd"};
        bob_cfg.role = IceRole::Controlled;
        bob_cfg.tiebreaker = 50;
        bob_cfg.components = {kComponentRtp, kComponentRtcp};
        Agent bob{bob_cfg};
        REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_rtp, kComponentRtp))));
        REQUIRE(
            alice.handle_write(add_local_candidate(host_candidate(alice_rtcp, kComponentRtcp))));
        REQUIRE(alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
        REQUIRE(bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp))));
        REQUIRE(bob.handle_write(add_remote_candidate(host_candidate(alice_rtp, kComponentRtp))));
        REQUIRE(alice.handle_write(start_ice_checks()));
        REQUIRE(bob.handle_write(start_ice_checks()));
        pump(alice, bob);

        // RTP is nominated on both sides. RTCP has no pair, so ICE is not over.
        REQUIRE(has_kind(drain_events(alice), IceAgentEvent::Kind::Nominated));
        REQUIRE(has_kind(drain_events(bob), IceAgentEvent::Kind::Nominated));
        CHECK(alice.state() != ChecklistState::Completed);
        CHECK(bob.state() != ChecklistState::Completed);
        REQUIRE(alice.checklist().pairs().size() == 1);

        for (Agent* agent : {&alice, &bob}) {
            const char* side = agent == &alice ? "the controlling side" : "the controlled side";
            INFO(side);
            const auto r = agent->handle_write(
                add_local_candidate(host_candidate(late_local, kComponentRtcp)));
            REQUIRE_FALSE(r.has_value());
            CHECK(r.error().message ==
                  std::optional<std::string>{
                      "a pair has been nominated; new candidates need a restart (RFC 8838 §13)"});
            CHECK(agent->checklist().pairs().size() == 1);
        }
        // The peer's candidate is another matter: §13 binds the agent that
        // would trickle it, and nothing tells the receiver to ignore one that
        // arrives all the same. It is paired.
        REQUIRE(
            alice.handle_write(add_remote_candidate(host_candidate(late_remote, kComponentRtcp))));
        CHECK(alice.checklist().pairs().size() == 2);
    }

    TEST_CASE("an ICE restart reopens both sides") {
        Agent agent{trickle_config()};
        REQUIRE(agent.handle_write(add_local_candidate(host_candidate(local, kComponentRtp))));
        REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(remote, kComponentRtp))));
        REQUIRE(agent.handle_write(start_ice_checks()));
        REQUIRE(agent.handle_write(local_candidates_done()));
        REQUIRE(agent.handle_write(remote_candidates_done()));
        REQUIRE_FALSE(
            agent.handle_write(add_local_candidate(host_candidate(late_local, kComponentRtp)))
                .has_value());

        REQUIRE(agent.handle_write(restart_ice({"aufrag2", "apwd2"}, {"bufrag2", "bpwd2"})));
        REQUIRE(agent.handle_write(add_local_candidate(host_candidate(late_local, kComponentRtp))));
        REQUIRE(
            agent.handle_write(add_remote_candidate(host_candidate(late_remote, kComponentRtp))));
        CHECK(agent.checklist().pairs().empty());  // a fresh generation, not started yet
    }
}
