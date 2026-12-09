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
#include "ice_agent_support.hpp"

using namespace byoio::core;
using namespace byoio::crypto;
using namespace byoio::stun;
using namespace byoio::ice;

using namespace byoio::test;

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

// P3-2 (v0.11.0 review, self-audit): the empty-checklist carve-out's
// contract for LITE sessions: no premature Failed, no events, no wake-up
// (event-driven idle, not a spin) -- inbound traffic remains the only
// way forward.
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
    cfg.accelerated_clock = true;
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
