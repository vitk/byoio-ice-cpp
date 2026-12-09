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
    cfg.accelerated_clock = true;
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
