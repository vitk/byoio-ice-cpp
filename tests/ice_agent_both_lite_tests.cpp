// Both agents lite with several pairs in a component (RFC 8445 §6.2, §8.2):
// the rule both sides select by, the Controlled side waiting for the
// Controlling side's updated candidate list, and what that command refuses.
// The cases with one pair per component are in ice_agent_lite_tests.cpp.
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/candidate.hpp"
#include "byoio/ice/check.hpp"
#include "doctest.h"
#include "ice_agent_support.hpp"

using namespace byoio::core;
using namespace byoio::crypto;
using namespace byoio::stun;
using namespace byoio::ice;

using namespace byoio::test;

namespace {

// 10.a.b.c on a port, as an address and as the host candidate a lite agent has.
TransportAddress at(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d,
                    std::uint16_t port) {
    return TransportAddress::ipv4({a, b, c, d}, port);
}
Candidate on(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d, std::uint16_t port,
             std::uint16_t component = kComponentRtp) {
    return host_candidate(at(a, b, c, d, port), component);
}

// A both-lite agent of the role given. The default role is Controlling, so
// Controlled is said in words.
IceAgentConfig both_lite(IceRole role, std::string who) {
    IceAgentConfig cfg;
    cfg.local = {who, who + "-password"};
    cfg.remote = {"peer", "peer-password"};
    cfg.role = role;
    cfg.lite = true;
    cfg.peer_is_lite = true;
    return cfg;
}

void add_locals(Agent& agent, const std::vector<Candidate>& locals) {
    for (const auto& c : locals) REQUIRE(agent.handle_write(add_local_candidate(c)));
}

void add_remotes(Agent& agent, const std::vector<Candidate>& remotes) {
    for (const auto& c : remotes) REQUIRE(agent.handle_write(add_remote_candidate(c)));
}

// The checklist holds exactly one nominated pair of `component`, the one
// given, in state Succeeded, and every other pair of it is Failed.
void check_selected_pair(const Agent& agent, std::uint16_t component, const TransportAddress& local,
                         const TransportAddress& remote) {
    std::size_t nominated = 0;
    std::size_t others = 0;
    for (const auto& p : agent.checklist().pairs()) {
        if (p.local.component != component) continue;
        if (p.local.base == local && p.remote.address == remote) {
            ++nominated;
            CHECK(p.nominated);
            CHECK(p.state == CandidatePairState::Succeeded);
        } else {
            ++others;
            CHECK(p.state == CandidatePairState::Failed);
        }
    }
    CHECK(nominated == 1);
    CHECK(others > 0);
}

// Nothing is queued to go out, and nothing is left to wake the adapter for.
void check_quiet(Agent& agent) {
    CHECK(drain_events(agent).empty());
    CHECK(!agent.poll_write().has_value());
    CHECK(!agent.poll_timeout().has_value());
}

// The list is refused with a message holding `words`, and the agent is as it
// was: its remote candidates, its state, its wake-up, and nothing new out.
// What was queued before the list is not the list's doing, and is dropped.
void check_refused(Agent& agent, const std::vector<Candidate>& list, const char* words) {
    const auto remotes = agent.remote_candidate_count();
    const auto state = agent.state();
    const auto wake = agent.poll_timeout();
    drain_events(agent);
    const auto res = agent.handle_write(peer_updated_candidates(list));
    REQUIRE(!res);
    const auto message = res.error().message.value_or("");
    CHECK(message.find(words) != std::string::npos);
    CHECK(agent.remote_candidate_count() == remotes);
    CHECK(agent.state() == state);
    CHECK(agent.poll_timeout() == wake);
    CHECK(drain_events(agent).empty());
    CHECK(!agent.poll_write().has_value());
}

// An IPv6 host candidate on 2001:db8:`group`::`last` for a lite agent, and
// the one on the first subnet, 2001:db8:1::`last`.
Candidate on6_in(std::uint16_t group, std::uint8_t last, std::uint16_t port) {
    const auto high = static_cast<std::uint8_t>(group >> 8);
    const auto low = static_cast<std::uint8_t>(group);
    return host_candidate(
        TransportAddress::ipv6({0x20, 0x01, 0x0d, 0xb8, high, low, 0, 0, 0, 0, 0, 0, 0, 0, 0, last},
                               port),
        kComponentRtp);
}
Candidate on6(std::uint8_t last, std::uint16_t port) {
    return on6_in(1, last, port);
}

}  // namespace

// RFC 8445 §8.2 recommends a lite agent with more than one pair for a
// component the procedures of RFC 6724, whose longest matching prefix is
// its Rule 8 of Section 5 and Rule 9 of Section 6. Of two interfaces on
// each side, the pair on one subnet is selected, although another pair has
// the higher priority. The Nominated event names the local candidate, which
// is the updated candidate list the application sends the peer (RFC 8445
// §6.2).
TEST_CASE(
    "both-lite, several pairs: the Controlling side selects the pair with the longest shared "
    "prefix") {
    Agent alice{both_lite(IceRole::Controlling, "alice")};
    // 10.0.0.3 and 10.2.0.3 here; 10.1.0.2 and 10.2.0.2 there.
    add_locals(alice, {on(10, 0, 0, 3, 1000), on(10, 2, 0, 3, 1001)});
    // The peer's candidate on the other subnet, prioritized higher: its pairs
    // are the ones with the higher priority. 10.2.0.2 and 10.2.0.3 share 31
    // bits; with 10.1.0.2 the two of ours share 15 and 14.
    Candidate on_the_other_subnet = on(10, 1, 0, 2, 2000);
    on_the_other_subnet.priority += 256;
    add_remotes(alice, {on_the_other_subnet, on(10, 2, 0, 2, 2001)});

    REQUIRE(alice.handle_write(start_ice_checks()));
    const auto events = drain_events(alice);
    REQUIRE(events.size() == 2);
    CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
    CHECK(events[0].component == kComponentRtp);
    CHECK(events[0].local == at(10, 2, 0, 3, 1001));
    CHECK(events[0].remote == at(10, 2, 0, 2, 2001));
    CHECK(events[1].kind == IceAgentEvent::Kind::Completed);
    CHECK(alice.state() == ChecklistState::Completed);
    check_selected_pair(alice, kComponentRtp, at(10, 2, 0, 3, 1001), at(10, 2, 0, 2, 2001));
    check_quiet(alice);
}

// The prefix is counted in bits: 10.2.0.2 shares 31 bits with 10.2.0.3 and 30
// with 10.2.0.1, the same three bytes either way. Were it counted in bytes,
// the two would tie, and the pair with the smaller address would be selected.
TEST_CASE("both-lite, several pairs: the shared prefix is counted in bits") {
    Agent alice{both_lite(IceRole::Controlling, "alice")};
    add_locals(alice, {on(10, 2, 0, 2, 1001)});
    add_remotes(alice, {on(10, 2, 0, 1, 2000), on(10, 2, 0, 3, 2001)});

    REQUIRE(alice.handle_write(start_ice_checks()));
    const auto events = drain_events(alice);
    REQUIRE(events.size() == 2);
    CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
    CHECK(events[0].local == at(10, 2, 0, 2, 1001));
    CHECK(events[0].remote == at(10, 2, 0, 3, 2001));
    CHECK(events[1].kind == IceAgentEvent::Kind::Completed);
    CHECK(alice.state() == ChecklistState::Completed);
}

// The same rule over sixteen octets. Of the four pairs one shares 127 bits,
// 2001:db8:2::3 with 2001:db8:2::2; the other three share 46 or 47, the
// third group being the first to differ. The peer's candidate on the other
// subnet is prioritized higher, as in the first case, and loses on the
// prefix.
TEST_CASE("both-lite, several pairs on IPv6: the shared prefix is counted over sixteen octets") {
    Agent alice{both_lite(IceRole::Controlling, "alice")};
    // 2001:db8:1::3 and 2001:db8:2::3 here; 2001:db8:2::2 and 2001:db8::3 there.
    add_locals(alice, {on6_in(1, 3, 1000), on6_in(2, 3, 1001)});
    Candidate on_the_other_subnet = on6_in(0, 3, 2000);
    on_the_other_subnet.priority += 256;
    add_remotes(alice, {on6_in(2, 2, 2001), on_the_other_subnet});

    REQUIRE(alice.handle_write(start_ice_checks()));
    const auto events = drain_events(alice);
    REQUIRE(events.size() == 2);
    CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
    CHECK(events[0].local == on6_in(2, 3, 1001).address);
    CHECK(events[0].remote == on6_in(2, 2, 2001).address);
    CHECK(events[1].kind == IceAgentEvent::Kind::Completed);
    CHECK(alice.state() == ChecklistState::Completed);
    check_selected_pair(alice, kComponentRtp, on6_in(2, 3, 1001).address,
                        on6_in(2, 2, 2001).address);
    check_quiet(alice);
}

// With several pairs in a component the Controlled side selects nothing at
// Start(): RFC 8445 §8.2 has the Controlling agent send the updated candidate
// list, and until the application relays it the session is Running. It was
// Running for good before that list was taken (a documented limitation); the
// next cases are what takes it.
TEST_CASE(
    "both-lite, several pairs: the Controlled side stays Running after Start, with no event and no "
    "wake-up") {
    Agent bob{both_lite(IceRole::Controlled, "bob")};
    add_locals(bob, {on(10, 1, 0, 2, 2000), on(10, 2, 0, 2, 2001)});
    add_remotes(bob, {on(10, 0, 0, 3, 1000), on(10, 2, 0, 3, 1001)});

    REQUIRE(bob.handle_write(start_ice_checks()));
    CHECK(bob.state() == ChecklistState::Running);
    check_quiet(bob);
    // A tick of the clock changes none of that: a lite agent sends no check.
    REQUIRE(bob.handle_timeout(Agent::time_type{} + std::chrono::seconds(5)));
    CHECK(bob.state() == ChecklistState::Running);
    check_quiet(bob);
    CHECK(std::none_of(bob.checklist().pairs().begin(), bob.checklist().pairs().end(),
                       [](const CandidatePair& p) { return p.nominated; }));
}

// The Controlling side selected 10.2.0.3 with 10.2.0.2 (the first case). Its
// list is that local candidate; the Controlled side, which knows the same
// addresses as its own and the peer's, pairs again with the list alone and
// selects the mirror of that pair. What the peer gave before is gone.
TEST_CASE(
    "both-lite: the Controlled side completes on the updated candidate list, with the mirrored "
    "pair") {
    Agent bob{both_lite(IceRole::Controlled, "bob")};
    add_locals(bob, {on(10, 1, 0, 2, 2000), on(10, 2, 0, 2, 2001)});
    add_remotes(bob, {on(10, 0, 0, 3, 1000), on(10, 2, 0, 3, 1001)});
    REQUIRE(bob.handle_write(start_ice_checks()));
    REQUIRE(bob.state() == ChecklistState::Running);
    REQUIRE(bob.remote_candidate_count() == 2);

    // The application's part: the Controlling side's selected candidate.
    REQUIRE(bob.handle_write(peer_updated_candidates({on(10, 2, 0, 3, 1001)})));
    const auto events = drain_events(bob);
    REQUIRE(events.size() == 2);
    CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
    CHECK(events[0].component == kComponentRtp);
    CHECK(events[0].local == at(10, 2, 0, 2, 2001));
    CHECK(events[0].remote == at(10, 2, 0, 3, 1001));
    CHECK(events[1].kind == IceAgentEvent::Kind::Completed);
    CHECK(bob.state() == ChecklistState::Completed);
    CHECK(bob.remote_candidate_count() == 1);
    REQUIRE(bob.checklist().pairs().size() == 2);
    check_selected_pair(bob, kComponentRtp, at(10, 2, 0, 2, 2001), at(10, 2, 0, 3, 1001));
    check_quiet(bob);
}

// Every pair on a subnet of its own, twelve bits in common: the prefix does
// not decide, and the selection falls to the two addresses sorted -- the pair
// with the smaller low address, and of those the one with the smaller high
// one, 10.1.1.3 with 10.9.3.2. Rule 10 of RFC 6724 would leave the order of
// the candidate list, which is no rule for two agents that hold their lists
// in different orders.
TEST_CASE(
    "both-lite, several pairs with the same shared prefix: the pair of the two smaller addresses") {
    // The larger local address first in the list: the list's order is not to decide.
    const std::vector<Candidate> locals{on(10, 2, 2, 3, 1001), on(10, 1, 1, 3, 1000)};
    const std::vector<Candidate> remotes{on(10, 10, 4, 2, 2001), on(10, 9, 3, 2, 2000)};
    const auto local = at(10, 1, 1, 3, 1000);
    const auto remote = at(10, 9, 3, 2, 2000);

    Agent alice{both_lite(IceRole::Controlling, "alice")};
    add_locals(alice, locals);
    add_remotes(alice, remotes);
    REQUIRE(alice.checklist().pairs().empty());  // formed at Start()
    REQUIRE(alice.handle_write(start_ice_checks()));
    REQUIRE(alice.checklist().pairs().size() == 4);
    const auto events = drain_events(alice);
    REQUIRE(events.size() == 2);
    CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
    CHECK(events[0].local == local);
    CHECK(events[0].remote == remote);
    CHECK(events[1].kind == IceAgentEvent::Kind::Completed);
    CHECK(alice.state() == ChecklistState::Completed);
    check_selected_pair(alice, kComponentRtp, local, remote);
    check_quiet(alice);
}

// The order of equal pairs in a checklist is the sort's, not a rule: a list
// is sorted by priority alone, and above a handful of pairs a sort keeps no
// order among equal keys. Twenty pairs of one priority, every one sharing 23
// bits, so the rule's last term decides: the pair of the two smaller
// addresses. The first pair in the checklist is another one, whichever side
// has the smaller subnet, and the two subcases each see one half of that
// term, the checklist's order not being the same function of the two lists:
// with the smaller subnet ours, the first pair in the checklist that has the
// smaller address is the rule's own pair, so only that address is seen to
// decide; with it the peer's, that first pair is 10.0.1.5 with 10.0.0.1, and
// the larger address is seen to.
TEST_CASE("both-lite, twenty pairs of one priority: the selection leans on no checklist's order") {
    // The third octet of each side's subnet: the pair of the two smaller
    // addresses is selected, whichever way round they are.
    std::uint8_t ours = 0;
    std::uint8_t theirs = 1;
    SUBCASE("the smaller subnet ours") {}
    SUBCASE("the smaller subnet the peer's") {
        ours = 1;
        theirs = 0;
    }

    std::vector<Candidate> locals;
    std::vector<Candidate> remotes;
    for (std::uint8_t i = 1; i <= 5; ++i) {
        locals.push_back(on(10, 0, ours, i, static_cast<std::uint16_t>(1000 + i)));
    }
    for (std::uint8_t j = 1; j <= 4; ++j) {
        remotes.push_back(on(10, 0, theirs, j, static_cast<std::uint16_t>(2000 + j)));
    }

    Agent alice{both_lite(IceRole::Controlling, "alice")};
    add_locals(alice, locals);
    add_remotes(alice, remotes);
    REQUIRE(alice.handle_write(start_ice_checks()));
    REQUIRE(alice.checklist().pairs().size() == 20);
    const auto events = drain_events(alice);
    REQUIRE(events.size() == 2);
    CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
    CHECK(events[0].local == at(10, 0, ours, 1, 1001));
    CHECK(events[0].remote == at(10, 0, theirs, 1, 2001));
    CHECK(events[1].kind == IceAgentEvent::Kind::Completed);
    CHECK(alice.state() == ChecklistState::Completed);
    check_selected_pair(alice, kComponentRtp, at(10, 0, ours, 1, 1001), at(10, 0, theirs, 1, 2001));
}

// Two agents, the application's part played by the test: the Controlling
// side's selected candidate goes to the Controlled side as its list, and the
// pair that side selects is the mirror of the first. Whatever order the four
// lists arrived in -- 16 orders over two sets of addresses. In the second set
// two of the peer's addresses tie with ours at 30 bits, which is where a
// tie-break read differently from the two ends would part them.
TEST_CASE("both-lite: both ends select the same pair whatever order the candidates arrived in") {
    struct Addresses {
        std::vector<Candidate> local;   // the Controlling side's
        std::vector<Candidate> remote;  // the Controlled side's
        std::optional<TransportAddress> selected_local;
        std::optional<TransportAddress> selected_remote;
    };
    const std::vector<Addresses> sets{
        // Each pair on a subnet of its own, twelve bits in common: the two smaller addresses win.
        {{on(10, 1, 1, 3, 1000), on(10, 2, 2, 3, 1001)},
         {on(10, 9, 3, 2, 2000), on(10, 10, 4, 2, 2001)},
         at(10, 1, 1, 3, 1000),
         at(10, 9, 3, 2, 2000)},
        // 10.2.0.0 and 10.2.0.1 share 30 bits with 10.2.0.2: a tie, by the prefix.
        {{on(10, 2, 0, 2, 1001)},
         {on(10, 2, 0, 0, 2000), on(10, 2, 0, 1, 2001)},
         at(10, 2, 0, 2, 1001),
         at(10, 2, 0, 0, 2000)},
    };
    for (const auto& set : sets) {
        for (int orders = 0; orders < 16; ++orders) {
            CAPTURE(orders);
            const auto in_order = [](std::vector<Candidate> list, bool reversed) {
                if (reversed) std::reverse(list.begin(), list.end());
                return list;
            };
            const auto alice_locals = in_order(set.local, (orders & 1) != 0);
            const auto alice_remotes = in_order(set.remote, (orders & 2) != 0);
            const auto bob_locals = in_order(set.remote, (orders & 4) != 0);
            const auto bob_remotes = in_order(set.local, (orders & 8) != 0);

            Agent alice{both_lite(IceRole::Controlling, "alice")};
            add_locals(alice, alice_locals);
            add_remotes(alice, alice_remotes);
            REQUIRE(alice.handle_write(start_ice_checks()));
            const auto from_alice = drain_events(alice);
            REQUIRE(from_alice.size() == 2);
            REQUIRE(from_alice[0].kind == IceAgentEvent::Kind::Nominated);
            CHECK(from_alice[1].kind == IceAgentEvent::Kind::Completed);
            CHECK(from_alice[0].local == set.selected_local);
            CHECK(from_alice[0].remote == set.selected_remote);

            Agent bob{both_lite(IceRole::Controlled, "bob")};
            add_locals(bob, bob_locals);
            add_remotes(bob, bob_remotes);
            REQUIRE(bob.handle_write(start_ice_checks()));
            REQUIRE(bob.state() == ChecklistState::Running);
            REQUIRE(drain_events(bob).empty());

            // The application: the Controlling side's list is the candidate its
            // event names.
            const auto selected =
                std::find_if(alice_locals.begin(), alice_locals.end(),
                             [&](const Candidate& c) { return c.address == from_alice[0].local; });
            REQUIRE(selected != alice_locals.end());
            REQUIRE(bob.handle_write(peer_updated_candidates({*selected})));
            const auto from_bob = drain_events(bob);
            REQUIRE(from_bob.size() == 2);
            CHECK(from_bob[0].kind == IceAgentEvent::Kind::Nominated);
            CHECK(from_bob[1].kind == IceAgentEvent::Kind::Completed);
            CHECK(bob.state() == ChecklistState::Completed);
            // The mirror of the Controlling side's pair.
            CHECK(from_bob[0].local == from_alice[0].remote);
            CHECK(from_bob[0].remote == from_alice[0].local);
        }
    }
}

// Rule 9 of RFC 6724 compares the prefix within one address family. Of a pair
// on IPv4 and a pair on IPv6 the prefixes are not compared, though the IPv6
// one shares more bits; the priority decides, and where that ties, the
// addresses -- by their family first, which puts IPv4 first.
TEST_CASE(
    "both-lite, a pair on each address family: the priority decides, not the length of the "
    "prefix") {
    // 10.1.1.3 and 10.1.1.2 share 31 bits; 2001:db8:1::2 and 2001:db8:1::3 share 127.
    const auto l4 = on(10, 1, 1, 3, 1000);
    const auto r4 = on(10, 1, 1, 2, 2000);
    const auto l6 = on6(2, 1001);
    const auto r6 = on6(3, 2001);

    SUBCASE("equal priorities: the IPv4 pair") {
        Agent alice{both_lite(IceRole::Controlling, "alice")};
        // The IPv6 pair is on no side to be preferred by the order of a list.
        add_locals(alice, {l6, l4});
        add_remotes(alice, {r6, r4});
        REQUIRE(alice.handle_write(start_ice_checks()));
        const auto events = drain_events(alice);
        REQUIRE(events.size() == 2);
        CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
        CHECK(events[0].local == l4.address);
        CHECK(events[0].remote == r4.address);
        CHECK(events[1].kind == IceAgentEvent::Kind::Completed);
        check_selected_pair(alice, kComponentRtp, l4.address, r4.address);
    }
    SUBCASE("the IPv6 candidates prioritized higher: the IPv6 pair") {
        // The pair priority grows with the lower of its two candidates.
        auto l4_low = l4;
        auto r4_low = r4;
        l4_low.priority -= 256;
        r4_low.priority -= 256;
        Agent alice{both_lite(IceRole::Controlling, "alice")};
        add_locals(alice, {l4_low, l6});
        add_remotes(alice, {r4_low, r6});
        REQUIRE(alice.handle_write(start_ice_checks()));
        const auto events = drain_events(alice);
        REQUIRE(events.size() == 2);
        CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
        CHECK(events[0].local == l6.address);
        CHECK(events[0].remote == r6.address);
        CHECK(events[1].kind == IceAgentEvent::Kind::Completed);
        check_selected_pair(alice, kComponentRtp, l6.address, r6.address);
    }
}

// The list is for a Controlled both-lite session that has started and not
// concluded. Outside it the command is refused, each refusal with its own
// words, and the agent is as it was.
TEST_CASE("both-lite: the updated candidate list is refused outside its session") {
    const std::vector<Candidate> list{on(10, 9, 9, 9, 9999)};

    SUBCASE("a full agent, though Controlled and started") {
        IceAgentConfig cfg = both_lite(IceRole::Controlled, "carol");
        cfg.lite = false;
        cfg.peer_is_lite = false;
        Agent carol{cfg};
        add_locals(carol, {on(192, 168, 0, 2, 3000)});
        add_remotes(carol, {on(192, 168, 0, 3, 3001)});
        REQUIRE(carol.handle_write(start_ice_checks()));
        check_refused(carol, list, "both agents are lite");
    }
    SUBCASE("a lite agent whose peer is not said to be lite") {
        IceAgentConfig cfg = both_lite(IceRole::Controlled, "carol");
        cfg.peer_is_lite = false;
        Agent carol{cfg};
        add_locals(carol, {on(192, 168, 0, 2, 3000)});
        add_remotes(carol, {on(192, 168, 0, 3, 3001)});
        REQUIRE(carol.handle_write(start_ice_checks()));
        check_refused(carol, list, "both agents are lite");
    }
    SUBCASE("both-lite with trickle set, whose Start() was refused") {
        IceAgentConfig cfg = both_lite(IceRole::Controlled, "bob");
        cfg.trickle = true;
        Agent bob{cfg};
        add_locals(bob, {on(10, 2, 0, 2, 2001)});
        REQUIRE(!bob.handle_write(start_ice_checks()));
        check_refused(bob, list, "does not support trickle");
    }
    SUBCASE("the Controlling agent, which has started and not concluded") {
        Agent alice{both_lite(IceRole::Controlling, "alice")};
        add_locals(alice, {on(10, 2, 0, 3, 1001)});
        // No remote candidate: the checklist is empty, and Start() leaves it Running.
        REQUIRE(alice.handle_write(start_ice_checks()));
        REQUIRE(alice.state() == ChecklistState::Running);
        check_refused(alice, list, "Controlled agent");
    }
    SUBCASE("before Start()") {
        Agent bob{both_lite(IceRole::Controlled, "bob")};
        add_locals(bob, {on(10, 2, 0, 2, 2001)});
        check_refused(bob, list, "Start()");
    }
    SUBCASE("after ICE has concluded") {
        Agent bob{both_lite(IceRole::Controlled, "bob")};
        add_locals(bob, {on(10, 2, 0, 2, 2001)});
        add_remotes(bob, {on(10, 2, 0, 3, 1001)});
        REQUIRE(bob.handle_write(start_ice_checks()));
        REQUIRE(bob.state() == ChecklistState::Completed);  // one pair: selected at Start()
        check_refused(bob, list, "has concluded");
    }
    SUBCASE("on a closed agent") {
        Agent bob{both_lite(IceRole::Controlled, "bob")};
        add_locals(bob, {on(10, 2, 0, 2, 2001)});
        REQUIRE(bob.close());
        check_refused(bob, list, "closed");
    }
}

// A component the list leaves without a pair ends the session: the component
// with a pair is nominated and reported, then Failed -- not a silent stall.
TEST_CASE("both-lite: an updated candidate list with no candidate for a component ends in Failed") {
    IceAgentConfig cfg = both_lite(IceRole::Controlled, "bob");
    cfg.components = {1, 2};
    Agent bob{cfg};
    // Component 2 has a local candidate and none remote; component 1 has
    // four pairs, so nothing is selected at Start().
    add_locals(bob, {on(10, 1, 0, 2, 2000, 1), on(10, 2, 0, 2, 2001, 1), on(10, 1, 0, 2, 2002, 2)});
    add_remotes(bob, {on(10, 0, 0, 3, 1000, 1), on(10, 2, 0, 3, 1001, 1)});
    REQUIRE(bob.handle_write(start_ice_checks()));
    REQUIRE(bob.state() == ChecklistState::Running);
    REQUIRE(drain_events(bob).empty());

    REQUIRE(bob.handle_write(peer_updated_candidates({on(10, 2, 0, 3, 1001, 1)})));
    const auto events = drain_events(bob);
    REQUIRE(events.size() == 2);
    CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
    CHECK(events[0].component == 1);
    CHECK(events[0].local == at(10, 2, 0, 2, 2001));
    CHECK(events[0].remote == at(10, 2, 0, 3, 1001));
    CHECK(events[1].kind == IceAgentEvent::Kind::Failed);
    CHECK(bob.state() == ChecklistState::Failed);
    check_selected_pair(bob, 1, at(10, 2, 0, 2, 2001), at(10, 2, 0, 3, 1001));
    check_quiet(bob);
}

// With a candidate for each component in the list, each component selects its
// own pair: the rule is read over the pairs of that component alone.
TEST_CASE(
    "both-lite: an updated candidate list with a candidate for each component nominates each") {
    IceAgentConfig cfg = both_lite(IceRole::Controlled, "bob");
    cfg.components = {1, 2};
    Agent bob{cfg};
    add_locals(bob, {on(10, 1, 0, 2, 2000, 1), on(10, 2, 0, 2, 2001, 1), on(10, 1, 0, 2, 2002, 2),
                     on(10, 2, 0, 2, 2003, 2)});
    // Several pairs in each at Start(): nothing is selected.
    add_remotes(bob, {on(10, 0, 0, 3, 1000, 1), on(10, 0, 0, 4, 1002, 1), on(10, 0, 0, 3, 1003, 2),
                      on(10, 0, 0, 4, 1005, 2)});
    REQUIRE(bob.handle_write(start_ice_checks()));
    REQUIRE(bob.state() == ChecklistState::Running);
    REQUIRE(drain_events(bob).empty());

    REQUIRE(bob.handle_write(
        peer_updated_candidates({on(10, 2, 0, 3, 1001, 1), on(10, 2, 0, 3, 1004, 2)})));
    const auto events = drain_events(bob);
    REQUIRE(events.size() == 3);
    CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
    CHECK(events[0].component == 1);
    CHECK(events[0].local == at(10, 2, 0, 2, 2001));
    CHECK(events[0].remote == at(10, 2, 0, 3, 1001));
    CHECK(events[1].kind == IceAgentEvent::Kind::Nominated);
    CHECK(events[1].component == 2);
    CHECK(events[1].local == at(10, 2, 0, 2, 2003));
    CHECK(events[1].remote == at(10, 2, 0, 3, 1004));
    CHECK(events[2].kind == IceAgentEvent::Kind::Completed);
    CHECK(bob.state() == ChecklistState::Completed);
    check_selected_pair(bob, 1, at(10, 2, 0, 2, 2001), at(10, 2, 0, 3, 1001));
    check_selected_pair(bob, 2, at(10, 2, 0, 2, 2003), at(10, 2, 0, 3, 1004));
}

// The list is delivered once. After the selection it concludes, a second is
// refused, and a restart begins a session that has nothing of the first.
TEST_CASE(
    "both-lite: a second updated candidate list is refused, and a restart after it starts clean") {
    Agent bob{both_lite(IceRole::Controlled, "bob")};
    add_locals(bob, {on(10, 1, 0, 2, 2000), on(10, 2, 0, 2, 2001)});
    add_remotes(bob, {on(10, 0, 0, 3, 1000), on(10, 2, 0, 3, 1001)});
    REQUIRE(bob.handle_write(start_ice_checks()));
    REQUIRE(bob.handle_write(peer_updated_candidates({on(10, 2, 0, 3, 1001)})));
    REQUIRE(bob.state() == ChecklistState::Completed);
    REQUIRE(drain_events(bob).size() == 2);

    check_refused(bob, {on(10, 0, 0, 3, 1000)}, "has concluded");

    // RFC 8445 §9: the session before is gone, candidates and list with it.
    REQUIRE(
        bob.handle_write(restart_ice({"bob2", "bob2-password"}, {"alice2", "alice2-password"})));
    CHECK(bob.state() == ChecklistState::Running);
    CHECK(bob.local_candidate_count() == 0);
    CHECK(bob.remote_candidate_count() == 0);
    CHECK(bob.checklist().pairs().empty());
    check_quiet(bob);
    check_refused(bob, {on(10, 2, 0, 3, 1001)}, "Start()");

    // The new session: one pair, selected at Start() as a both-lite session with
    // one pair for a component is.
    add_locals(bob, {on(10, 2, 0, 2, 2001)});
    add_remotes(bob, {on(10, 2, 0, 3, 1001)});
    REQUIRE(bob.handle_write(start_ice_checks()));
    const auto events = drain_events(bob);
    REQUIRE(events.size() == 2);
    CHECK(events[0].kind == IceAgentEvent::Kind::Nominated);
    CHECK(events[0].local == at(10, 2, 0, 2, 2001));
    CHECK(events[0].remote == at(10, 2, 0, 3, 1001));
    CHECK(events[1].kind == IceAgentEvent::Kind::Completed);
    REQUIRE(bob.checklist().pairs().size() == 1);
    CHECK(bob.checklist().pairs().front().nominated);
}

// No lite agent sends a check (RFC 8445 §2.5). A USE-CANDIDATE that arrives
// all the same nominates its pair (§7.3.2), and from there the peer is not
// what peer_is_lite says: the session is a lite one against a full peer, the
// nomination stands, and an updated candidate list does not apply.
TEST_CASE(
    "both-lite: once an incoming check has nominated a pair, the updated candidate list is "
    "refused") {
    IceAgentConfig cfg = both_lite(IceRole::Controlled, "bob");
    cfg.components = {1, 2};
    Agent bob{cfg};
    // Four pairs in component 1 and one in component 2: nothing is selected at
    // Start(), and component 2 keeps the session from concluding after the check.
    add_locals(bob, {on(10, 1, 0, 2, 2000, 1), on(10, 2, 0, 2, 2001, 1), on(10, 1, 0, 2, 2002, 2)});
    add_remotes(bob,
                {on(10, 0, 0, 3, 1000, 1), on(10, 2, 0, 3, 1001, 1), on(10, 0, 0, 3, 1003, 2)});
    REQUIRE(bob.handle_write(start_ice_checks()));
    REQUIRE(bob.state() == ChecklistState::Running);
    REQUIRE(drain_events(bob).empty());

    // The check names the pair of our 10.1.0.2 with the peer's 10.0.0.3, which
    // the rule would not have selected: 10.2.0.2 with 10.2.0.3 shares 31 bits.
    // It is signed as the peer would sign it: with our password, and under
    // the ufrag we hold for the peer.
    OpenSSLCrypto crypto;
    const auto check = build_check_request(TxnId{}, cfg.remote.ufrag, cfg.local, 100,
                                           IceRole::Controlling, 7, /*use_candidate=*/true, crypto);
    REQUIRE(check);
    REQUIRE(bob.handle_read(
        IceInboundDatagram{at(10, 1, 0, 2, 2000), at(10, 0, 0, 3, 1000), check.value()}));
    const auto from_check = drain_events(bob);
    REQUIRE(from_check.size() == 1);
    REQUIRE(from_check[0].kind == IceAgentEvent::Kind::Nominated);
    CHECK(from_check[0].component == 1);
    CHECK(from_check[0].local == at(10, 1, 0, 2, 2000));
    CHECK(from_check[0].remote == at(10, 0, 0, 3, 1000));
    (void)bob.poll_write();  // the response to the check

    check_refused(bob, {on(10, 2, 0, 3, 1001, 1), on(10, 2, 0, 3, 1004, 2)},
                  "an incoming check has nominated");
    // The nomination the check gave stands.
    check_selected_pair(bob, 1, at(10, 1, 0, 2, 2000), at(10, 0, 0, 3, 1000));
}
