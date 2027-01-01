#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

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

// RFC 7675 §5.2: consent is "immediately revoked by [...] receipt of a
// valid and authenticated STUN response with error code Forbidden (403)"
// -- not only by expiry.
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

// A 403 revokes consent at once (RFC 7675 §5.2), and what §5.1 says of lost
// consent holds from that moment: the probing on the pair is over.
TEST_CASE("a 403 that revokes consent ends the probing on that pair too") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26262);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26263);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    cfg.consent = true;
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

    // The README's loop until a consent check goes out. It is not routed to
    // bob: the peer's answer is a 403, written here.
    std::optional<IceOutboundDatagram> request;
    while (!request) {
        const auto next = alice.poll_timeout();
        REQUIRE(next.has_value());
        now = *next;
        REQUIRE(alice.handle_timeout(now));
        while (auto out = alice.poll_write()) {
            if (!request) request = out;
        }
    }
    StunMessage forbidden;
    forbidden.method = kMethodBinding;
    forbidden.cls = MsgClass::Error;
    forbidden.txn_id = byoio::stun::decode(to_span(request->bytes)).value().txn_id;
    forbidden.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{403, "Forbidden"}});
    Bytes err_bytes = unwrap(byoio::stun::encode(forbidden));
    REQUIRE(add_message_integrity(err_bytes, to_span(short_term_key("bob-password")), crypto));
    REQUIRE(add_fingerprint(err_bytes, crypto));
    alice.set_now(now);
    REQUIRE(alice.handle_read(IceInboundDatagram{alice_addr, bob_addr, std::move(err_bytes)}));
    now += std::chrono::milliseconds(5);
    REQUIRE(alice.handle_timeout(now));
    REQUIRE(has_kind(drain_events(alice), IceAgentEvent::Kind::ConsentLost));

    // Nothing is scheduled on the pair any more, and ten more seconds on the
    // clock -- two probe periods -- write nothing.
    CHECK(alice.poll_timeout() == std::nullopt);
    for (int i = 0; i < 10; ++i) {
        now += std::chrono::seconds(1);
        (void)alice.handle_timeout(now);
        CHECK(!alice.poll_write().has_value());
    }
    CHECK(!has_kind(drain_events(alice), IceAgentEvent::Kind::ConsentLost));  // once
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

TEST_CASE(
    "ICE multi-component cap keeps viable pairs for every component at Start and during trickle") {
    SUBCASE("default cap at Start splits slots evenly across components") {
        IceAgentConfig cfg;
        cfg.local = {"local", "local-secret"};
        cfg.remote = {"remote", "remote-secret"};
        cfg.components = {1, 2};
        Agent agent{cfg};
        for (std::uint16_t comp : {std::uint16_t{1}, std::uint16_t{2}}) {
            for (unsigned i = 0; i < 11; ++i) {
                const auto addr =
                    TransportAddress::ipv4({192, 0, 2, static_cast<std::uint8_t>(comp)},
                                           static_cast<std::uint16_t>(3000 + i));
                REQUIRE(agent.handle_write(add_local_candidate(host_candidate(addr, comp))));
            }
            for (unsigned j = 0; j < 10; ++j) {
                const auto addr =
                    TransportAddress::ipv4({198, 51, 100, static_cast<std::uint8_t>(comp)},
                                           static_cast<std::uint16_t>(4000 + j));
                REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(addr, comp))));
            }
        }
        REQUIRE(agent.handle_write(start_ice_checks()));
        REQUIRE(agent.checklist().pairs().size() == 100);
        std::size_t c1 = 0, c2 = 0;
        for (const auto& p : agent.checklist().pairs()) {
            if (p.local.component == 1) ++c1;
            if (p.local.component == 2) ++c2;
        }
        CHECK(c1 == 50);
        CHECK(c2 == 50);
    }

    SUBCASE("trickled second component is not starved by a full component-1 checklist") {
        IceAgentConfig cfg;
        cfg.local = {"local", "local-secret"};
        cfg.remote = {"remote", "remote-secret"};
        cfg.components = {1, 2};
        cfg.trickle = true;
        cfg.max_candidate_pairs = 4;
        Agent agent{cfg};
        REQUIRE(agent.handle_write(start_ice_checks()));
        REQUIRE(agent.handle_write(
            add_local_candidate(host_candidate(TransportAddress::ipv4({192, 0, 2, 1}, 1000), 1))));
        for (unsigned i = 1; i <= 4; ++i) {
            auto r = host_candidate(
                TransportAddress::ipv4({198, 51, 100, 1}, static_cast<std::uint16_t>(2000 + i)), 1);
            r.priority = 1000 + i * 100;
            REQUIRE(agent.handle_write(add_remote_candidate(r)));
        }
        REQUIRE(agent.checklist().pairs().size() == 4);

        // Component 2 arrives after component 1 already filled the cap, and has
        // lower priority than every component-1 pair.
        REQUIRE(agent.handle_write(
            add_local_candidate(host_candidate(TransportAddress::ipv4({192, 0, 2, 2}, 1001), 2))));
        auto r2 = host_candidate(TransportAddress::ipv4({198, 51, 100, 2}, 2001), 2);
        r2.priority = 50;
        REQUIRE(agent.handle_write(add_remote_candidate(r2)));
        REQUIRE(agent.checklist().pairs().size() == 4);
        std::size_t c1 = 0, c2 = 0;
        for (const auto& p : agent.checklist().pairs()) {
            if (p.local.component == 1) ++c1;
            if (p.local.component == 2) ++c2;
        }
        CHECK(c1 == 3);
        CHECK(c2 == 1);

        // A higher-priority component-1 trickle must not evict component 2's sole pair.
        auto r1_hi = host_candidate(TransportAddress::ipv4({198, 51, 100, 1}, 2099), 1);
        r1_hi.priority = 9999;
        REQUIRE(agent.handle_write(add_remote_candidate(r1_hi)));
        c1 = c2 = 0;
        for (const auto& p : agent.checklist().pairs()) {
            if (p.local.component == 1) ++c1;
            if (p.local.component == 2) ++c2;
        }
        CHECK(c1 == 3);
        CHECK(c2 == 1);
    }
}

TEST_CASE("ICE candidate intake is bounded per side while preserving priority and components") {
    SUBCASE("default config bounds each side at 256 and keeps components balanced") {
        IceAgentConfig cfg;
        cfg.local = {"local", "local-secret"};
        cfg.remote = {"remote", "remote-secret"};
        cfg.components = {1, 2};
        Agent agent{cfg};

        // 400 remote candidates (200 per component, ascending priority): bounded
        // at 256 total, split 128/128 across the two components.
        for (std::uint16_t comp : {std::uint16_t{1}, std::uint16_t{2}}) {
            for (unsigned i = 0; i < 200; ++i) {
                auto r = host_candidate(
                    TransportAddress::ipv4({198, 51, 100, static_cast<std::uint8_t>(comp)},
                                           static_cast<std::uint16_t>(3000 + i)),
                    comp);
                r.priority = 100 + i;
                REQUIRE(agent.handle_write(add_remote_candidate(r)));
            }
        }
        CHECK(agent.remote_candidate_count() == 256);

        // Local intake accepts 256 candidates and refuses the 257th.
        for (unsigned i = 0; i < 256; ++i) {
            const std::uint16_t comp = (i % 2 == 0) ? 1 : 2;
            const auto l =
                host_candidate(TransportAddress::ipv4({192, 0, 2, static_cast<std::uint8_t>(comp)},
                                                      static_cast<std::uint16_t>(4000 + i)),
                               comp);
            REQUIRE(agent.handle_write(add_local_candidate(l)));
        }
        CHECK(agent.local_candidate_count() == 256);
        const auto over = agent.handle_write(
            add_local_candidate(host_candidate(TransportAddress::ipv4({192, 0, 2, 1}, 9999), 1)));
        CHECK(!over.has_value());
        CHECK(agent.local_candidate_count() == 256);

        REQUIRE(agent.handle_write(start_ice_checks()));
        REQUIRE(agent.checklist().pairs().size() == 100);
        std::size_t c1 = 0, c2 = 0;
        for (const auto& p : agent.checklist().pairs()) {
            if (p.local.component == 1) ++c1;
            if (p.local.component == 2) ++c2;
            // All kept remotes came from the top half (priority >= 172).
            CHECK(p.remote.priority >= 172);
        }
        CHECK(c1 == 50);
        CHECK(c2 == 50);
    }

    SUBCASE(
        "explicit max_candidates deduplicates and balances components without losing high "
        "priorities") {
        IceAgentConfig cfg;
        cfg.local = {"local", "local-secret"};
        cfg.remote = {"remote", "remote-secret"};
        cfg.components = {1, 2};
        cfg.max_candidates = 4;
        Agent agent{cfg};

        const auto l1 = host_candidate(TransportAddress::ipv4({192, 0, 2, 1}, 1000), 1);
        const auto l2 = host_candidate(TransportAddress::ipv4({192, 0, 2, 2}, 1001), 2);
        REQUIRE(agent.handle_write(add_local_candidate(l1)));
        REQUIRE(agent.handle_write(add_local_candidate(l2)));

        // Fill all 4 remote slots with component 1 (priorities 100..400).
        for (unsigned i = 1; i <= 4; ++i) {
            auto r = host_candidate(
                TransportAddress::ipv4({198, 51, 100, 1}, static_cast<std::uint16_t>(2000 + i)), 1);
            r.priority = i * 100;
            REQUIRE(agent.handle_write(add_remote_candidate(r)));
        }
        REQUIRE(agent.remote_candidate_count() == 4);

        // Duplicate address with lower priority is ignored; higher upgrades in place.
        auto dup_lo = host_candidate(TransportAddress::ipv4({198, 51, 100, 1}, 2004), 1);
        dup_lo.priority = 50;
        REQUIRE(agent.handle_write(add_remote_candidate(dup_lo)));
        CHECK(agent.remote_candidate_count() == 4);
        auto dup_hi = host_candidate(TransportAddress::ipv4({198, 51, 100, 1}, 2004), 1);
        dup_hi.priority = 450;
        REQUIRE(agent.handle_write(add_remote_candidate(dup_hi)));
        CHECK(agent.remote_candidate_count() == 4);

        // Two low-priority component-2 candidates displace component 1's two lowest
        // (100, 200), balancing the 4 slots as 2 on c1 ({300, 450}) and 2 on c2 ({10, 20}).
        for (unsigned i = 1; i <= 2; ++i) {
            auto r = host_candidate(
                TransportAddress::ipv4({198, 51, 100, 2}, static_cast<std::uint16_t>(3000 + i)), 2);
            r.priority = i * 10;
            REQUIRE(agent.handle_write(add_remote_candidate(r)));
        }
        REQUIRE(agent.remote_candidate_count() == 4);

        // A weaker c1 candidate is dropped; a stronger c1 candidate upgrades c1's
        // lowest (300 -> 500) without taking either c2 slot.
        auto weak_c1 = host_candidate(TransportAddress::ipv4({198, 51, 100, 1}, 2090), 1);
        weak_c1.priority = 50;
        REQUIRE(agent.handle_write(add_remote_candidate(weak_c1)));
        auto strong_c1 = host_candidate(TransportAddress::ipv4({198, 51, 100, 1}, 2091), 1);
        strong_c1.priority = 500;
        REQUIRE(agent.handle_write(add_remote_candidate(strong_c1)));

        REQUIRE(agent.handle_write(start_ice_checks()));
        REQUIRE(agent.checklist().pairs().size() == 4);
        std::vector<std::uint32_t> c1_prios, c2_prios;
        for (const auto& p : agent.checklist().pairs()) {
            if (p.local.component == 1) c1_prios.push_back(p.remote.priority);
            if (p.local.component == 2) c2_prios.push_back(p.remote.priority);
        }
        std::sort(c1_prios.begin(), c1_prios.end());
        std::sort(c2_prios.begin(), c2_prios.end());
        CHECK(c1_prios == std::vector<std::uint32_t>{450, 500});
        CHECK(c2_prios == std::vector<std::uint32_t>{10, 20});
    }

    SUBCASE("explicit zero normalizes to one and raised max_candidate_pairs raises the default") {
        IceAgentConfig zero_cfg;
        zero_cfg.max_candidates = 0;
        Agent zero_agent{zero_cfg};
        REQUIRE(zero_agent.handle_write(
            add_local_candidate(host_candidate(TransportAddress::ipv4({192, 0, 2, 1}, 1000), 1))));
        CHECK(!zero_agent.handle_write(
            add_local_candidate(host_candidate(TransportAddress::ipv4({192, 0, 2, 1}, 1001), 1))));
        CHECK(zero_agent.local_candidate_count() == 1);
        for (unsigned i = 0; i < 5; ++i) {
            REQUIRE(zero_agent.handle_write(add_remote_candidate(host_candidate(
                TransportAddress::ipv4({198, 51, 100, 1}, static_cast<std::uint16_t>(2000 + i)),
                1))));
        }
        CHECK(zero_agent.remote_candidate_count() == 1);

        IceAgentConfig wide_cfg;
        wide_cfg.max_candidate_pairs = 300;
        Agent wide_agent{wide_cfg};
        for (unsigned i = 0; i < 300; ++i) {
            REQUIRE(wide_agent.handle_write(add_remote_candidate(host_candidate(
                TransportAddress::ipv4({198, 51, 100, 1}, static_cast<std::uint16_t>(2000 + i)),
                1))));
        }
        CHECK(wide_agent.remote_candidate_count() == 300);
    }

    SUBCASE("pre-Start deferred nomination remote candidate is not evicted by remote intake") {
        IceAgentConfig cfg;
        cfg.local = {"alice", "alice-password"};
        cfg.remote = {"bob", "bob-password"};
        cfg.role = IceRole::Controlled;
        cfg.max_candidate_pairs = 1;
        cfg.max_candidates = 1;
        Agent agent{cfg};
        OpenSSLCrypto crypto;
        const auto local_addr = TransportAddress::ipv4({192, 0, 2, 1}, 1000);
        const auto r_nom = TransportAddress::ipv4({198, 51, 100, 1}, 2001);
        const auto r_hi = TransportAddress::ipv4({198, 51, 100, 1}, 2002);
        REQUIRE(agent.handle_write(add_local_candidate(host_candidate(local_addr, 1))));
        const auto req =
            build_check_request(random_txn_id(crypto), "bob", cfg.local, 100, IceRole::Controlling,
                                7, /*use_candidate=*/true, crypto);
        REQUIRE(req);
        REQUIRE(agent.handle_read(IceInboundDatagram{local_addr, r_nom, req.value()}));
        REQUIRE(agent.remote_candidate_count() == 1);

        // A higher-priority signaled remote candidate must not evict r_nom before Start().
        auto hi = host_candidate(r_hi, 1);
        hi.priority = 9999;
        REQUIRE(agent.handle_write(add_remote_candidate(hi)));
        REQUIRE(agent.handle_write(start_ice_checks()));
        REQUIRE(agent.checklist().pairs().size() == 1);
        CHECK(agent.checklist().pair(0).remote.address == r_nom);
    }
}

// RFC 8445 §7.3.1.4: a triggered check cancels an in-flight one, and a
// cancelled transaction "will wait the duration of the transaction timeout
// for a response". Regression: the replacement used to discard the old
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

// A check request carries the peer's ufrag in USERNAME (the password is
// only the HMAC key). It arrives through signaling with no bound on its
// length, and a long enough one leaves no room for the request at all. The transaction then has
// nothing armed and never times out, and begin_check() used to file it as an active check anyway:
// nothing was sent, the pair stayed In Progress for good, and the session
// hung instead of failing. A check that cannot be sent has failed.
TEST_CASE("a check whose request cannot be built fails its pair instead of staying in progress") {
    const auto local = TransportAddress::ipv4({127, 0, 0, 1}, 27000);
    const auto remote = TransportAddress::ipv4({127, 0, 0, 1}, 27001);
    IceAgentConfig config;
    config.local = {"alice", "alice-password"};
    config.remote = {std::string(65500, 'u'), "bob-password"};
    config.role = IceRole::Controlling;
    config.tiebreaker = 100;
    Agent agent{config};
    REQUIRE(agent.handle_write(add_local_candidate(host_candidate(local, kComponentRtp))));
    REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(remote, kComponentRtp))));
    REQUIRE(agent.handle_write(start_ice_checks()));

    // One pair, so the first paced check is the only one there is to send.
    REQUIRE(agent.handle_timeout(Agent::time_type{} + std::chrono::milliseconds(50)));
    CHECK(agent.poll_write() == std::nullopt);
    CHECK(agent.state() == ChecklistState::Failed);
    const auto events = drain_events(agent);
    REQUIRE(has_kind(events, IceAgentEvent::Kind::Failed));
}

// RFC 8445 §7.2.5.3.1: the requester takes its mapped address from
// XOR-MAPPED-ADDRESS in the response. A success response without one used
// to make the agent learn a peer-reflexive candidate at 0.0.0.0:0 -- the
// default address, taken for a mapping -- as the pair's local candidate.
TEST_CASE(
    "A check success without XOR-MAPPED-ADDRESS leaves the pair's local candidate as it was") {
    IceAgentConfig cfg;
    cfg.local = {"local", "local-secret"};
    cfg.remote = {"remote", "remote-secret"};
    cfg.max_candidate_pairs = 1;
    Agent agent{cfg};
    const auto base = TransportAddress::ipv4({192, 0, 2, 1}, 1000);
    const auto remote = TransportAddress::ipv4({198, 51, 100, 1}, 2000);
    REQUIRE(agent.handle_write(add_local_candidate(host_candidate(base, 1))));
    REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(remote, 1))));
    REQUIRE(agent.handle_write(start_ice_checks()));
    REQUIRE(agent.handle_timeout(Agent::time_type{}));
    const auto request = agent.poll_write();
    REQUIRE(request.has_value());
    const auto decoded = byoio::stun::decode(to_span(request->bytes));
    REQUIRE(decoded.has_value());

    // Signed the way the responder signs: with its own password, which is
    // this agent's remote one (RFC 8445 §7.2.2), and fingerprinted (§7.3).
    OpenSSLCrypto crypto;
    StunMessage response;
    response.method = kMethodBinding;
    response.cls = MsgClass::Success;
    response.txn_id = decoded.value().txn_id;
    Bytes bytes = unwrap(byoio::stun::encode(response));
    REQUIRE(byoio::stun::add_message_integrity(
        bytes, to_span(byoio::stun::short_term_key(cfg.remote.pwd)), crypto));
    REQUIRE(byoio::stun::add_fingerprint(bytes, crypto));
    REQUIRE(agent.handle_read({base, remote, bytes}));

    REQUIRE(agent.checklist().pairs().size() == 1);
    const auto& valid = agent.checklist().pair(0);
    CHECK(valid.state == CandidatePairState::Succeeded);
    CHECK(valid.local.address == base);
    CHECK(valid.local.type == CandidateType::Host);
    // Nominated from the candidate the check was sent from.
    const auto nomination = agent.poll_write();
    REQUIRE(nomination.has_value());
    CHECK(nomination->local == base);
    CHECK(nomination->to == remote);
}

// ---- Inbound checks without PRIORITY ---------------------------------------

// An authenticated connectivity check from the peer, built by hand so that
// PRIORITY and the role attribute can be left out. Signed the way the sender
// signs: with the recipient's password (RFC 8445 §7.2.2), and fingerprinted.
namespace {
Bytes inbound_check(const IceCredentials& sender, const IceCredentials& recipient,
                    bool with_priority, bool with_role, const OpenSSLCrypto& crypto) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    m.attrs.push_back(Attr{kAttrUsername, TextAttr{recipient.ufrag + ":" + sender.ufrag}});
    if (with_priority) m.attrs.push_back(Attr{kAttrPriority, Priority{100}});
    // The peer is the Controlled one: our agent is Controlling in these
    // tests, and ICE-CONTROLLED is what a compliant peer sends then.
    if (with_role) m.attrs.push_back(Attr{kAttrIceControlled, IceControlled{7}});
    Bytes bytes = unwrap(encode(m));
    REQUIRE(add_message_integrity(bytes, to_span(short_term_key(recipient.pwd)), crypto));
    REQUIRE(add_fingerprint(bytes, crypto));
    return bytes;
}

// The one response the agent has queued, decoded.
StunMessage only_response(Agent& agent) {
    const auto out = agent.poll_write();
    REQUIRE(out.has_value());
    CHECK_FALSE(agent.poll_write().has_value());
    const auto decoded = byoio::stun::decode(to_span(out->bytes));
    REQUIRE(decoded.has_value());
    return decoded.value();
}

std::optional<std::uint16_t> error_code_of(const StunMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrErrorCode) return std::get<ErrorCode>(a.value).code;
    }
    return std::nullopt;
}
}  // namespace

// RFC 8445 §9 lets data keep flowing on the previous selected pair while a
// restart runs, and RFC 7675 §5.1 has the peer's consent freshness continue
// on it. The peer signs those checks with the previous session's credentials
// until it restarts itself, so they have to be answered. Answered is all:
// nothing of the previous session enters the new checklist.
TEST_CASE("a request signed with the previous session's credentials is answered during a restart") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26266);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26267);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(
        alice.handle_write(restart_ice({"alice2", "alice2-password"}, {"bob2", "bob2-password"})));
    Agent::time_type now{std::chrono::seconds(5)};
    alice.set_now(now);
    REQUIRE(alice.handle_read(IceInboundDatagram{
        alice_addr, bob_addr,
        inbound_check({"bob", "bob-password"}, {"alice", "alice-password"}, true, true, crypto)}));
    const auto out = alice.poll_write();
    REQUIRE(out.has_value());
    CHECK_FALSE(alice.poll_write().has_value());
    CHECK(out->to == bob_addr);
    CHECK(out->local == alice_addr);
    const auto response = byoio::stun::decode(to_span(out->bytes));
    REQUIRE(response);
    CHECK(response.value().cls == MsgClass::Success);
    // Signed with the password of the session the request was signed for.
    const auto signed_before = byoio::stun::verify_message_integrity(
        to_span(out->bytes), to_span(short_term_key("alice-password")), crypto);
    const auto signed_after = byoio::stun::verify_message_integrity(
        to_span(out->bytes), to_span(short_term_key("alice2-password")), crypto);
    REQUIRE(signed_before);
    REQUIRE(signed_after);
    CHECK(signed_before.value());
    CHECK_FALSE(signed_after.value());
    // Nothing else came of it: no pair, nothing to send, nothing to wait for.
    CHECK(alice.checklist().pairs().empty());
    CHECK(alice.poll_timeout() == std::nullopt);
    // A request that belongs to neither session is still dropped.
    now += std::chrono::seconds(1);
    alice.set_now(now);
    REQUIRE(alice.handle_read(
        IceInboundDatagram{alice_addr, bob_addr,
                           inbound_check({"bob", "bob-password"}, {"mallory", "mallory-password"},
                                         true, true, crypto)}));
    CHECK(!alice.poll_write().has_value());
}

namespace {
// A check from `sender` to this agent under a transaction id never used
// before, so that nothing can drop it as a repeat of one already answered.
Bytes fresh_check(const IceCredentials& sender, const IceCredentials& recipient,
                  const OpenSSLCrypto& crypto) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    m.txn_id = random_txn_id(crypto);
    m.attrs.push_back(Attr{kAttrUsername, TextAttr{recipient.ufrag + ":" + sender.ufrag}});
    m.attrs.push_back(Attr{kAttrPriority, Priority{100}});
    m.attrs.push_back(Attr{kAttrIceControlled, IceControlled{7}});
    Bytes bytes = unwrap(encode(m));
    REQUIRE(add_message_integrity(bytes, to_span(short_term_key(recipient.pwd)), crypto));
    REQUIRE(add_fingerprint(bytes, crypto));
    return bytes;
}

// A controlling agent, optionally running consent freshness on the pair it
// is nominated, with the retransmission policy given.
IceAgentConfig controlling_config(bool consent, RetxPolicy policy) {
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    cfg.consent = consent;
    cfg.retx_policy = policy;
    return cfg;
}
IceAgentConfig controlled_peer(IceAgentConfig alice) {
    alice.local = {"bob", "bob-password"};
    alice.remote = {"alice", "alice-password"};
    alice.role = IceRole::Controlled;
    return alice;
}

// Adds the same two candidates on both sides and runs the session: the
// first one, and the next under the new credentials (the addresses are
// reused; the credentials are what a restart changes).
void run_session(Agent& alice, Agent& bob, TransportAddress alice_addr, TransportAddress bob_addr) {
    (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
    (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
    REQUIRE(alice.handle_write(start_ice_checks()));
    (void)bob.handle_write(add_local_candidate(host_candidate(bob_addr, kComponentRtp)));
    (void)bob.handle_write(add_remote_candidate(host_candidate(alice_addr, kComponentRtp)));
    REQUIRE(bob.handle_write(start_ice_checks()));
    pump(alice, bob);
}

// The README's loop for alice with the peer silent, nothing of hers
// delivered, until she reports `kind`: the time of the turn that reported
// it, or nothing if `max_turns` pass without the event.
std::optional<Agent::time_type> alice_alone_until(Agent& alice, IceAgentEvent::Kind kind,
                                                  int max_turns = 400) {
    for (int i = 0; i < max_turns; ++i) {
        const auto next = alice.poll_timeout();
        if (!next.has_value()) break;
        (void)alice.handle_timeout(*next);  // advances the clock itself
        while (auto ev = alice.poll_event()) {
            if (ev->kind == kind) return next;
        }
    }
    return std::nullopt;
}

const IceCredentials previous_local{"alice", "alice-password"};
const IceCredentials previous_peer{"bob", "bob-password"};
const IceCredentials current_local{"alice2", "alice2-password"};
const IceCredentials current_peer{"bob2", "bob2-password"};
}  // namespace

// The previous pair is in service only while the restart runs. Once the new
// checklist has completed, the previous session is over (RFC 8445 §9): a
// check its credentials still sign is dropped, or the peer would keep its
// consent on a pair this endpoint has left. Run with consent freshness off
// and on: with it on, it is the previous pair's own consent that keeps that
// path in service during the restart.
TEST_CASE(
    "a request signed with the previous session's credentials is not answered once the restart "
    "has succeeded") {
    for (const bool consent : {false, true}) {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26268);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26269);
        const auto cfg = controlling_config(consent, kDefaultRetxPolicy);
        Agent alice{cfg};
        Agent bob{controlled_peer(cfg)};
        OpenSSLCrypto crypto;
        run_session(alice, bob, alice_addr, bob_addr);
        REQUIRE(alice.state() == ChecklistState::Completed);
        REQUIRE(bob.state() == ChecklistState::Completed);
        REQUIRE(alice.handle_write(restart_ice(current_local, current_peer)));
        REQUIRE(bob.handle_write(restart_ice(current_peer, current_local)));
        run_session(alice, bob, alice_addr, bob_addr);
        REQUIRE(alice.state() == ChecklistState::Completed);
        (void)drain_events(alice);
        while (alice.poll_write()) {
        }

        // The time pump() stopped at.
        Agent::time_type now{std::chrono::milliseconds(2000)};
        alice.set_now(now);
        REQUIRE(alice.handle_read(IceInboundDatagram{
            alice_addr, bob_addr, fresh_check(previous_peer, previous_local, crypto)}));
        CHECK(!alice.poll_write().has_value());
        // The current session is answered as before.
        alice.set_now(now);
        REQUIRE(alice.handle_read(IceInboundDatagram{
            alice_addr, bob_addr, fresh_check(current_peer, current_local, crypto)}));
        CHECK(only_response(alice).cls == MsgClass::Success);
    }
}

// The other way a restart ends. The new checklist fails, and with it the
// previous session: its consent is reported lost and its credentials stop
// answering, as they do when the restart succeeds.
TEST_CASE(
    "a request signed with the previous session's credentials is not answered once the restart "
    "has failed") {
    for (const bool consent : {false, true}) {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26268);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26269);
        const auto fast = RetxPolicy{
            .rto = std::chrono::milliseconds(10), .max_retrans = 1, .final_wait_multiplier = 1.0};
        const auto cfg = controlling_config(consent, fast);
        Agent alice{cfg};
        Agent bob{controlled_peer(cfg)};
        OpenSSLCrypto crypto;
        run_session(alice, bob, alice_addr, bob_addr);
        REQUIRE(alice.state() == ChecklistState::Completed);
        // Alice restarts and the peer does not follow: nothing answers the
        // new session's checks.
        REQUIRE(alice.handle_write(restart_ice(current_local, current_peer)));
        (void)alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp)));
        (void)alice.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp)));
        REQUIRE(alice.handle_write(start_ice_checks()));

        // The time pump() stopped at. While the restart runs, the previous
        // session's check is answered.
        Agent::time_type now{std::chrono::milliseconds(2000)};
        alice.set_now(now);
        REQUIRE(alice.handle_read(IceInboundDatagram{
            alice_addr, bob_addr, fresh_check(previous_peer, previous_local, crypto)}));
        CHECK(only_response(alice).cls == MsgClass::Success);

        // The README's loop until the agent reports Failed: a timeout
        // advances the clock itself, and the clock is set before a read.
        bool failed = false;
        for (int i = 0; i < 20000 && !failed; ++i) {
            const auto next = alice.poll_timeout();
            REQUIRE(next.has_value());
            now = *next;
            (void)alice.handle_timeout(now);
            bob.set_now(now);
            route(alice, bob);
            (void)bob.handle_timeout(now);
            alice.set_now(now);
            route(bob, alice);
            while (auto ev = alice.poll_event()) {
                failed = failed || ev->kind == IceAgentEvent::Kind::Failed;
            }
        }
        REQUIRE(failed);
        while (alice.poll_write()) {
        }
        REQUIRE(alice.handle_read(IceInboundDatagram{
            alice_addr, bob_addr, fresh_check(previous_peer, previous_local, crypto)}));
        CHECK(!alice.poll_write().has_value());
    }
}

// With consent freshness on, the paths still in service are known: they are
// the consent targets. A pair whose consent ran out before the restart is
// not one of them, so a check signed with the previous session's
// credentials is not answered on it, though the restart has only just
// begun. The credentials alone used to answer on it.
TEST_CASE(
    "a pair whose consent ran out before a restart is not answered with the previous "
    "session's credentials during it") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26268);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26269);
    const auto cfg = controlling_config(true, kDefaultRetxPolicy);
    Agent alice{cfg};
    Agent bob{controlled_peer(cfg)};
    OpenSSLCrypto crypto;
    run_session(alice, bob, alice_addr, bob_addr);
    REQUIRE(alice.state() == ChecklistState::Completed);
    // The peer goes silent: the README's loop, nothing of alice's delivered,
    // until consent on the pair runs out.
    const auto lost_at = alice_alone_until(alice, IceAgentEvent::Kind::ConsentLost);
    REQUIRE(lost_at.has_value());
    alice.set_now(*lost_at);
    REQUIRE(alice.handle_write(restart_ice(current_local, current_peer)));
    while (alice.poll_write()) {
    }

    alice.set_now(*lost_at);
    REQUIRE(alice.handle_read(IceInboundDatagram{
        alice_addr, bob_addr, fresh_check(previous_peer, previous_local, crypto)}));
    CHECK(!alice.poll_write().has_value());
    // The current session is answered as before.
    alice.set_now(*lost_at);
    REQUIRE(alice.handle_read(IceInboundDatagram{
        alice_addr, bob_addr, fresh_check(current_peer, current_local, crypto)}));
    CHECK(only_response(alice).cls == MsgClass::Success);
}

// Consent can run out while the restart is running. From then on that pair
// is out of service as well: the previous session's check, answered a
// moment before, is not answered any more.
TEST_CASE(
    "consent lost during a restart ends the answering of the previous session's "
    "credentials") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26268);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26269);
    const auto cfg = controlling_config(true, kDefaultRetxPolicy);
    Agent alice{cfg};
    Agent bob{controlled_peer(cfg)};
    OpenSSLCrypto crypto;
    run_session(alice, bob, alice_addr, bob_addr);
    REQUIRE(alice.state() == ChecklistState::Completed);
    // The time pump() stopped at. Alice restarts and does not start the new
    // checklist: the restart runs for as long as this test needs it to.
    Agent::time_type now{std::chrono::milliseconds(2000)};
    alice.set_now(now);
    REQUIRE(alice.handle_write(restart_ice(current_local, current_peer)));

    // While consent on the previous pair holds, its check is answered.
    alice.set_now(now);
    REQUIRE(alice.handle_read(IceInboundDatagram{
        alice_addr, bob_addr, fresh_check(previous_peer, previous_local, crypto)}));
    CHECK(only_response(alice).cls == MsgClass::Success);

    // The peer is silent from here on: the README's loop, nothing of
    // alice's delivered, until consent on the previous pair runs out.
    const auto lost_at = alice_alone_until(alice, IceAgentEvent::Kind::ConsentLost);
    REQUIRE(lost_at.has_value());
    while (alice.poll_write()) {
    }
    alice.set_now(*lost_at);
    REQUIRE(alice.handle_read(IceInboundDatagram{
        alice_addr, bob_addr, fresh_check(previous_peer, previous_local, crypto)}));
    CHECK(!alice.poll_write().has_value());
}

// The paths still in service are the previous pairs. A check signed with
// the previous session's credentials is answered on the previous pair. On
// another local address, or from another source, it is not a path this
// endpoint sends on: with consent freshness on it is dropped. Without
// consent freshness the agent has no record of the paths in service, so the
// credentials alone are what it goes by, as long as the restart runs.
TEST_CASE(
    "during a restart the previous session's credentials are answered on the previous pair "
    "only") {
    for (const bool consent : {false, true}) {
        const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26268);
        const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26269);
        const auto other_local = TransportAddress::ipv4({127, 0, 0, 1}, 26270);
        const auto other_peer = TransportAddress::ipv4({127, 0, 0, 1}, 26271);
        const auto cfg = controlling_config(consent, kDefaultRetxPolicy);
        Agent alice{cfg};
        Agent bob{controlled_peer(cfg)};
        OpenSSLCrypto crypto;
        run_session(alice, bob, alice_addr, bob_addr);
        REQUIRE(alice.state() == ChecklistState::Completed);
        // The time pump() stopped at. Alice restarts and does not start the
        // new checklist.
        Agent::time_type now{std::chrono::milliseconds(2000)};
        alice.set_now(now);
        REQUIRE(alice.handle_write(restart_ice(current_local, current_peer)));
        const auto expect_answered = [&](bool answered) {
            if (answered) {
                CHECK(only_response(alice).cls == MsgClass::Success);
            } else {
                CHECK(!alice.poll_write().has_value());
            }
        };

        // On the previous pair: answered there, signed with the password of
        // the session the request was signed for.
        alice.set_now(now);
        REQUIRE(alice.handle_read(IceInboundDatagram{
            alice_addr, bob_addr, fresh_check(previous_peer, previous_local, crypto)}));
        const auto out = alice.poll_write();
        REQUIRE(out.has_value());
        CHECK(out->to == bob_addr);
        CHECK(out->local == alice_addr);
        const auto signed_before = byoio::stun::verify_message_integrity(
            to_span(out->bytes), to_span(short_term_key(previous_local.pwd)), crypto);
        const auto signed_after = byoio::stun::verify_message_integrity(
            to_span(out->bytes), to_span(short_term_key(current_local.pwd)), crypto);
        REQUIRE(signed_before);
        REQUIRE(signed_after);
        CHECK(signed_before.value());
        CHECK_FALSE(signed_after.value());
        CHECK(!alice.poll_write().has_value());
        // From the previous peer, arriving on another local address.
        alice.set_now(now);
        REQUIRE(alice.handle_read(IceInboundDatagram{
            other_local, bob_addr, fresh_check(previous_peer, previous_local, crypto)}));
        expect_answered(!consent);
        // From another source, arriving on the previous local address.
        alice.set_now(now);
        REQUIRE(alice.handle_read(IceInboundDatagram{
            alice_addr, other_peer, fresh_check(previous_peer, previous_local, crypto)}));
        expect_answered(!consent);
    }
}

// Consent is a deadline on the agent's clock, and the read path reaches it
// as well as the timer: a previous session's check that arrives after the
// deadline is not answered, though no timer has run. The check's arrival
// reports the consent lost, as a late consent response would.
TEST_CASE(
    "the previous session's credentials are not answered once consent has run out on the "
    "agent's clock, timer or no timer") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26268);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26269);
    const auto cfg = controlling_config(true, kDefaultRetxPolicy);
    Agent alice{cfg};
    Agent bob{controlled_peer(cfg)};
    OpenSSLCrypto crypto;
    run_session(alice, bob, alice_addr, bob_addr);
    REQUIRE(alice.state() == ChecklistState::Completed);
    // The time pump() stopped at, so consent was last good no later. Alice
    // restarts and does not start the new checklist.
    Agent::time_type now{std::chrono::milliseconds(2000)};
    alice.set_now(now);
    REQUIRE(alice.handle_write(restart_ice(current_local, current_peer)));

    // While consent holds, the check is answered.
    alice.set_now(now);
    REQUIRE(alice.handle_read(IceInboundDatagram{
        alice_addr, bob_addr, fresh_check(previous_peer, previous_local, crypto)}));
    CHECK(only_response(alice).cls == MsgClass::Success);
    CHECK(!has_kind(drain_events(alice), IceAgentEvent::Kind::ConsentLost));

    // Past the deadline, and no timer has run: an adapter late for its
    // timer read this request first.
    now += cfg.consent_timeout + std::chrono::seconds(1);
    alice.set_now(now);
    REQUIRE(alice.handle_read(IceInboundDatagram{
        alice_addr, bob_addr, fresh_check(previous_peer, previous_local, crypto)}));
    CHECK(!alice.poll_write().has_value());
    CHECK(has_kind(drain_events(alice), IceAgentEvent::Kind::ConsentLost));
}

// RFC 8445 §7.3.1.3: a peer-reflexive remote candidate's "priority is the
// value of the PRIORITY attribute in the Binding request". A request without
// one, from a source that is not a remote candidate, used to teach a
// candidate of priority 0. It is now refused with 400 and nothing is
// learned. (libwebrtc answers 400 here too. §7.1.1 binds the sender to
// include PRIORITY, so a compliant peer never sends this.)
TEST_CASE(
    "a check without PRIORITY from an unknown source is answered with 400 and teaches nothing") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 28000);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 28001);
    const auto unknown = TransportAddress::ipv4({127, 0, 0, 1}, 28002);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.trickle = true;
    Agent agent{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(agent.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(agent.handle_write(start_ice_checks()));
    REQUIRE(agent.checklist().pairs().size() == 1);
    while (agent.poll_write()) {
    }

    REQUIRE(agent.handle_read(IceInboundDatagram{
        alice_addr, unknown, inbound_check(cfg.remote, cfg.local, false, true, crypto)}));
    const auto response = only_response(agent);
    CHECK(response.cls == MsgClass::Error);
    CHECK(error_code_of(response) == std::optional<std::uint16_t>{400});
    // Nothing was learned.
    REQUIRE(agent.checklist().pairs().size() == 1);
    CHECK(agent.checklist().pair(0).remote.address == bob_addr);
}

// From a remote candidate the agent already knows there is nothing to learn,
// so the request only needs its success response.
TEST_CASE("a check without PRIORITY from a known remote candidate is still answered with success") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 28010);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 28011);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.trickle = true;
    Agent agent{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(agent.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(agent.handle_write(start_ice_checks()));
    while (agent.poll_write()) {
    }

    REQUIRE(agent.handle_read(IceInboundDatagram{
        alice_addr, bob_addr, inbound_check(cfg.remote, cfg.local, false, true, crypto)}));
    const auto response = only_response(agent);
    CHECK(response.cls == MsgClass::Success);
    REQUIRE(agent.checklist().pairs().size() == 1);
}

// RFC 8445 §7.3.1.1 has the agent "examine the Binding request for either
// the ICE-CONTROLLING or ICE-CONTROLLED attribute", and §7.1.3 has the
// sender include one. What a receiver does when neither is there is not
// specified. This agent keeps answering the request: only a role conflict
// can be acted on, and none is signalled. Pinned so that a change is a
// decision, not an accident.
TEST_CASE("a check with neither role attribute is still answered with success") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 28020);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 28021);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.trickle = true;
    Agent agent{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(agent.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
    REQUIRE(agent.handle_write(add_remote_candidate(host_candidate(bob_addr, kComponentRtp))));
    REQUIRE(agent.handle_write(start_ice_checks()));
    while (agent.poll_write()) {
    }

    REQUIRE(agent.handle_read(IceInboundDatagram{
        alice_addr, bob_addr, inbound_check(cfg.remote, cfg.local, true, false, crypto)}));
    const auto response = only_response(agent);
    CHECK(response.cls == MsgClass::Success);
}

namespace {

// An authenticated connectivity check from the peer, as inbound_check() builds
// one, under a transaction id never used before, and with one more attribute
// of `extra`, a raw one of a byte, where `extra` is given: before
// MESSAGE-INTEGRITY, or after it when `after_integrity`, which leaves it
// outside the signature. The peer is the Controlled one, or claims Controlling
// when `conflicting`, which is a role conflict with an agent that is
// Controlling.
Bytes check_with(const IceCredentials& sender, const IceCredentials& recipient,
                 std::optional<std::uint16_t> extra, bool after_integrity, bool conflicting,
                 const OpenSSLCrypto& crypto) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    m.txn_id = random_txn_id(crypto);
    m.attrs.push_back(Attr{kAttrUsername, TextAttr{recipient.ufrag + ":" + sender.ufrag}});
    m.attrs.push_back(Attr{kAttrPriority, Priority{100}});
    if (conflicting) {
        m.attrs.push_back(Attr{kAttrIceControlling, IceControlling{7}});
    } else {
        m.attrs.push_back(Attr{kAttrIceControlled, IceControlled{7}});
    }
    if (extra && !after_integrity) {
        m.attrs.push_back(Attr{*extra, RawAttr{Bytes{std::byte{0x01}}}});
    }
    Bytes bytes = unwrap(encode(m));
    REQUIRE(add_message_integrity(bytes, to_span(short_term_key(recipient.pwd)), crypto));
    if (extra && after_integrity) {
        // One more attribute after the integrity: the header's length, and
        // eight bytes.
        const auto body = byoio::core::load_be16(byoio::core::as_u8(bytes.data()) + 2) + 8;
        bytes[2] = static_cast<std::byte>(body >> 8);
        bytes[3] = static_cast<std::byte>(body & 0xFF);
        const std::byte tlv[]{static_cast<std::byte>(*extra >> 8),
                              static_cast<std::byte>(*extra & 0xFF),
                              std::byte{0x00},
                              std::byte{0x04},
                              std::byte{0x01},
                              std::byte{0x00},
                              std::byte{0x00},
                              std::byte{0x00}};
        bytes.insert(bytes.end(), std::begin(tlv), std::end(tlv));
    }
    REQUIRE(add_fingerprint(bytes, crypto));
    return bytes;
}

// What an agent answered to one datagram: the bytes, decoded, or nothing.
std::optional<StunMessage> the_answer(Agent& agent, Bytes& raw) {
    const auto out = agent.poll_write();
    if (!out) return std::nullopt;
    CHECK_FALSE(agent.poll_write().has_value());
    raw = out->bytes;
    const auto decoded = byoio::stun::decode(to_span(raw));
    REQUIRE(decoded.has_value());
    return decoded.value();
}

std::vector<std::uint16_t> unknown_attributes_of(const StunMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrUnknownAttributes) return std::get<UnknownAttrs>(a.value).types;
    }
    return {};
}

}  // namespace

// An unknown comprehension-required attribute -- 0x7FFE is in the range every
// reader has to understand, and nothing defines it -- and two the library
// understands though no layer reads them in a check: an unknown
// comprehension-optional one, and RFC 5780's PADDING.
constexpr std::uint16_t kUnknownRequired = 0x7FFE;
constexpr std::uint16_t kUnknownOptional = 0xBEEF;
constexpr std::uint16_t kPadding = 0x0026;

// RFC 8489 §6.3.1: a request with an unknown comprehension-required attribute
// is answered with a 420 that lists it, and nothing else is done with it. The
// check comes before the usage's own processing (§6.3: once the authentication
// checks are done), so neither a role conflict nor a candidate to learn is
// acted on. The agent answered Success, and learned the peer's address from
// the request; a role conflict in it was answered 487.
TEST_CASE(
    "an inbound check with an unknown comprehension-required attribute is answered 420, and "
    "nothing else") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26268);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26269);
    const IceCredentials kAlice{"alice", "alice-password"};
    const IceCredentials kBob{"bob", "bob-password"};
    // A fresh agent, one check let into it, then `then` on the agent, its one
    // answer and that answer's bytes.
    const auto answered = [&](std::optional<std::uint16_t> extra, bool after_integrity,
                              bool conflicting, auto&& then) {
        IceAgentConfig cfg;
        cfg.local = kAlice;
        cfg.remote = kBob;
        cfg.role = IceRole::Controlling;
        cfg.tiebreaker = 100;  // above the peer's 7: a conflict leaves the role as it is
        Agent alice{cfg};
        OpenSSLCrypto crypto;
        REQUIRE(alice.handle_write(add_local_candidate(host_candidate(alice_addr, kComponentRtp))));
        REQUIRE(alice.handle_read(IceInboundDatagram{
            alice_addr, bob_addr,
            check_with(kBob, kAlice, extra, after_integrity, conflicting, crypto)}));
        Bytes raw;
        const auto answer = the_answer(alice, raw);
        then(alice, answer, raw, crypto);
    };
    const auto success = [&](Agent&, const std::optional<StunMessage>& answer, const Bytes& raw,
                             const OpenSSLCrypto& crypto) {
        REQUIRE(answer.has_value());
        CHECK(answer->cls == MsgClass::Success);
        CHECK(unknown_attributes_of(*answer).empty());
        CHECK(byoio::stun::verify_fingerprint(to_span(raw), crypto).value());
    };

    // The controls: the check by itself, with an unknown comprehension-optional
    // attribute, with PADDING, and with the attribute after MESSAGE-INTEGRITY,
    // which §9 has an agent ignore.
    answered(std::nullopt, false, false, success);
    answered(kUnknownOptional, false, false, success);
    answered(kPadding, false, false, success);
    answered(kUnknownRequired, true, false, success);

    for (const bool conflicting : {false, true}) {
        CAPTURE(conflicting);
        answered(kUnknownRequired, false, conflicting,
                 [&](Agent& alice, const std::optional<StunMessage>& answer, const Bytes& raw,
                     const OpenSSLCrypto& crypto) {
                     REQUIRE(answer.has_value());
                     CHECK(answer->cls == MsgClass::Error);
                     CHECK(answer->method == kMethodBinding);
                     CHECK(error_code_of(*answer) == std::optional<std::uint16_t>{420});
                     CHECK(unknown_attributes_of(*answer) ==
                           std::vector<std::uint16_t>{kUnknownRequired});
                     // Signed with the password the request was verified with,
                     // as every answer to an authenticated request is (§7.3), and
                     // with a FINGERPRINT.
                     const auto own = byoio::stun::verify_message_integrity(
                         to_span(raw), to_span(short_term_key("alice-password")), crypto);
                     const auto other = byoio::stun::verify_message_integrity(
                         to_span(raw), to_span(short_term_key("bob-password")), crypto);
                     REQUIRE(own);
                     REQUIRE(other);
                     CHECK(own.value());
                     CHECK_FALSE(other.value());
                     CHECK(byoio::stun::verify_fingerprint(to_span(raw), crypto).value());
                     // Nothing else came of the check: no pair learned, no
                     // check triggered, nothing armed.
                     CHECK(alice.checklist().pairs().empty());
                     CHECK(alice.poll_write() == std::nullopt);
                     CHECK(alice.poll_timeout() == std::nullopt);
                 });
    }
}

// The same of a check that authenticates as the session before a restart:
// answered 420, signed with that session's password, and nothing else.
TEST_CASE(
    "a check signed with the previous session's credentials and carrying an unknown "
    "comprehension-required attribute is answered 420") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26270);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26271);
    IceAgentConfig cfg;
    cfg.local = {"alice", "alice-password"};
    cfg.remote = {"bob", "bob-password"};
    cfg.role = IceRole::Controlling;
    Agent alice{cfg};
    OpenSSLCrypto crypto;
    REQUIRE(
        alice.handle_write(restart_ice({"alice2", "alice2-password"}, {"bob2", "bob2-password"})));
    alice.set_now(Agent::time_type{std::chrono::seconds(5)});
    REQUIRE(alice.handle_read(
        IceInboundDatagram{alice_addr, bob_addr,
                           check_with({"bob", "bob-password"}, {"alice", "alice-password"},
                                      kUnknownRequired, false, false, crypto)}));
    Bytes raw;
    const auto answer = the_answer(alice, raw);
    REQUIRE(answer.has_value());
    CHECK(answer->cls == MsgClass::Error);
    CHECK(error_code_of(*answer) == std::optional<std::uint16_t>{420});
    CHECK(unknown_attributes_of(*answer) == std::vector<std::uint16_t>{kUnknownRequired});
    // Signed with the password of the session the request was signed for.
    const auto before = byoio::stun::verify_message_integrity(
        to_span(raw), to_span(short_term_key("alice-password")), crypto);
    const auto after = byoio::stun::verify_message_integrity(
        to_span(raw), to_span(short_term_key("alice2-password")), crypto);
    REQUIRE(before);
    REQUIRE(after);
    CHECK(before.value());
    CHECK_FALSE(after.value());
    CHECK(alice.checklist().pairs().empty());
    CHECK_FALSE(alice.poll_write().has_value());
}

// The same on a path still in service under consent freshness (RFC 7675
// §5.1), a check of the session before being answered there by its consent
// target: a 420, signed with the session the check authenticated as, and
// nothing else.
TEST_CASE(
    "on a pair still in service, the previous session's check with an unknown comprehension-"
    "required attribute is answered 420") {
    const auto alice_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26272);
    const auto bob_addr = TransportAddress::ipv4({127, 0, 0, 1}, 26273);
    const auto cfg = controlling_config(true, kDefaultRetxPolicy);
    Agent alice{cfg};
    Agent bob{controlled_peer(cfg)};
    OpenSSLCrypto crypto;
    run_session(alice, bob, alice_addr, bob_addr);
    REQUIRE(alice.state() == ChecklistState::Completed);
    // Alice restarts and does not start the new checklist.
    Agent::time_type now{std::chrono::milliseconds(2000)};
    alice.set_now(now);
    REQUIRE(alice.handle_write(restart_ice(current_local, current_peer)));

    alice.set_now(now);
    REQUIRE(alice.handle_read(IceInboundDatagram{
        alice_addr, bob_addr,
        check_with(previous_peer, previous_local, kUnknownRequired, false, false, crypto)}));
    Bytes raw;
    const auto answer = the_answer(alice, raw);
    REQUIRE(answer.has_value());
    CHECK(answer->cls == MsgClass::Error);
    CHECK(error_code_of(*answer) == std::optional<std::uint16_t>{420});
    CHECK(unknown_attributes_of(*answer) == std::vector<std::uint16_t>{kUnknownRequired});
    const auto before = byoio::stun::verify_message_integrity(
        to_span(raw), to_span(short_term_key(previous_local.pwd)), crypto);
    const auto after = byoio::stun::verify_message_integrity(
        to_span(raw), to_span(short_term_key(current_local.pwd)), crypto);
    REQUIRE(before);
    REQUIRE(after);
    CHECK(before.value());
    CHECK_FALSE(after.value());
}
