#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "byoio/core/transport_address.hpp"
#include "byoio/ice/candidate.hpp"
#include "byoio/ice/candidate_pair.hpp"
#include "byoio/ice/checklist.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::ice;

namespace {

Candidate make_candidate(CandidateType type, TransportAddress addr, std::uint16_t component,
                         std::string foundation, std::uint32_t priority) {
    Candidate c;
    c.type = type;
    c.address = addr;
    c.base = addr;
    c.component = component;
    c.foundation = std::move(foundation);
    c.priority = priority;
    return c;
}

// A pair with an explicit priority/foundation/component, bypassing
// form_pairs() so tests can set up exact scenarios directly.
CandidatePair make_test_pair(std::string local_foundation, std::string remote_foundation,
                             std::uint16_t component, std::uint64_t priority) {
    CandidatePair p;
    p.local = make_candidate(CandidateType::Host, TransportAddress::ipv4({10, 0, 0, 1}, 1000),
                             component, std::move(local_foundation), 0);
    p.remote = make_candidate(CandidateType::Host, TransportAddress::ipv4({10, 0, 0, 2}, 2000),
                              component, std::move(remote_foundation), 0);
    p.priority = priority;
    return p;
}

}  // namespace

TEST_SUITE("Checklist initial state computation (RFC 8445 §6.1.2.6)") {
    TEST_CASE("exactly one pair per foundation starts Waiting, the rest Frozen") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        pairs.push_back(
            make_test_pair("F1", "f1", kComponentRtp, 200));  // same foundation, higher pri
        pairs.push_back(make_test_pair("F2", "f2", kComponentRtp, 50));
        cl.initialize(std::move(pairs));

        int waiting = 0, frozen = 0;
        for (const auto& p : cl.pairs()) {
            if (p.state == CandidatePairState::Waiting) ++waiting;
            if (p.state == CandidatePairState::Frozen) ++frozen;
        }
        CHECK(waiting == 2);  // one per foundation (F1, F2)
        CHECK(frozen == 1);

        // Within foundation F1, the higher-priority pair (200) wins the tie
        // (same component id for both).
        for (const auto& p : cl.pairs()) {
            if (p.foundation() == "F1f1") {
                if (p.priority == 200) CHECK(p.state == CandidatePairState::Waiting);
                if (p.priority == 100) CHECK(p.state == CandidatePairState::Frozen);
            }
        }
    }

    TEST_CASE("lowest component id wins the tie within a foundation, regardless of priority") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(
            make_test_pair("F1", "f1", kComponentRtcp, 999));           // higher pri, higher comp
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 1));  // lower pri, lower comp
        cl.initialize(std::move(pairs));

        for (const auto& p : cl.pairs()) {
            if (p.local.component == kComponentRtp) CHECK(p.state == CandidatePairState::Waiting);
            if (p.local.component == kComponentRtcp) CHECK(p.state == CandidatePairState::Frozen);
        }
    }
}

TEST_SUITE("Checklist ordinary check selection (RFC 8445 §6.1.4.2)") {
    TEST_CASE("picks the highest-priority Waiting pair first") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        pairs.push_back(make_test_pair("F2", "f2", kComponentRtp, 200));
        cl.initialize(std::move(pairs));  // both foundations distinct -> both start Waiting

        auto idx = cl.next_check();
        REQUIRE(idx.has_value());
        CHECK(cl.pair(*idx).priority == 200);
        CHECK(cl.pair(*idx).state == CandidatePairState::InProgress);
    }

    TEST_CASE("of two Waiting pairs with the same priority the lower component ID goes first") {
        // RFC 8445 §6.1.4.2 step 3: the agent picks "the highest-priority
        // candidate pair (if there are multiple pairs with the same priority,
        // the pair with the lowest component ID is picked)". The selector took
        // whichever of the two stood first in the list.
        // Each pair has a foundation of its own, so each starts Waiting.
        const auto component_checked_first = [](std::vector<CandidatePair> pairs) {
            Checklist cl;
            cl.initialize(std::move(pairs));
            const auto idx = cl.next_check();
            REQUIRE(idx.has_value());
            return cl.pair(*idx).local.component;
        };
        const auto rtp = [] { return make_test_pair("F1", "f1", kComponentRtp, 100); };
        const auto rtcp = [] { return make_test_pair("F2", "f2", kComponentRtcp, 100); };
        CHECK(component_checked_first({rtcp(), rtp()}) == kComponentRtp);
        CHECK(component_checked_first({rtp(), rtcp()}) == kComponentRtp);
        // The component ID only breaks a tie: a Waiting pair of the lower
        // component with the lower priority still waits.
        CHECK(component_checked_first({make_test_pair("F1", "f1", kComponentRtp, 50), rtcp()}) ==
              kComponentRtcp);
    }

    TEST_CASE("unfreezes per-foundation: one active check per foundation (§6.1.4.2 step 2)") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        pairs.push_back(
            make_test_pair("F1", "f1", kComponentRtcp, 50));  // same foundation, stays Frozen
        pairs.push_back(make_test_pair("F2", "f2", kComponentRtp, 40));  // other foundation
        cl.initialize(std::move(pairs));

        auto first = cl.next_check();
        REQUIRE(first.has_value());
        CHECK(cl.pair(*first).priority == 100);  // the Waiting F1 pair

        // F1's first check is still InProgress: the second F1 pair must stay
        // Frozen. Regression: this used to unfreeze the top Frozen pair
        // unconditionally, running every foundation in parallel.
        auto same = cl.next_check();
        REQUIRE(same.has_value());
        CHECK(cl.pair(*same).priority == 40);  // F2 unfreezes instead
        CHECK(cl.pair(1).state == CandidatePairState::Frozen);

        // Nothing else: two foundations, two InProgress checks.
        CHECK_FALSE(cl.next_check().has_value());

        // Once F1's active check finishes (Succeeded), the next F1 pair
        // unfreezes -- Succeeded does not hold the foundation.
        cl.pair(*first).state = CandidatePairState::Succeeded;
        auto second_f1 = cl.next_check();
        REQUIRE(second_f1.has_value());
        CHECK(cl.pair(*second_f1).priority == 50);
        CHECK(cl.pair(*second_f1).state == CandidatePairState::InProgress);
    }

    TEST_CASE("returns nullopt once nothing is Waiting, Frozen, or triggered") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        cl.initialize(std::move(pairs));
        CHECK(cl.next_check().has_value());  // consumes the only pair
        CHECK_FALSE(cl.next_check().has_value());
    }
}

TEST_SUITE("Checklist next_triggered_check() (RFC 8445 §7.2.5.4)") {
    TEST_CASE("only ever returns a triggered pair, never falling back to Waiting/Frozen") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        pairs.push_back(make_test_pair("F2", "f2", kComponentRtp, 200));
        cl.initialize(std::move(pairs));  // both pairs start Waiting (distinct foundations)

        CHECK_FALSE(cl.next_triggered_check().has_value());  // nothing triggered yet

        cl.trigger(0);
        auto idx = cl.next_triggered_check();
        REQUIRE(idx.has_value());
        CHECK(*idx == 0);
        CHECK(cl.pair(0).state == CandidatePairState::InProgress);

        // The still-Waiting pair 1 is never picked without being triggered.
        CHECK_FALSE(cl.next_triggered_check().has_value());
        CHECK(cl.pair(1).state == CandidatePairState::Waiting);
    }
}

TEST_SUITE("Checklist triggered-check queue (RFC 8445 §7.2.5.4)") {
    TEST_CASE("triggered checks take priority over ordinary Waiting pairs, in FIFO order") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(
            make_test_pair("F1", "f1", kComponentRtp, 999));  // highest ordinary priority
        pairs.push_back(make_test_pair("F2", "f2", kComponentRtp, 1));
        pairs.push_back(make_test_pair("F3", "f3", kComponentRtp, 2));
        cl.initialize(std::move(pairs));

        cl.trigger(1);
        cl.trigger(2);

        auto first = cl.next_check();
        REQUIRE(first.has_value());
        CHECK(*first == 1);
        auto second = cl.next_check();
        REQUIRE(second.has_value());
        CHECK(*second == 2);
        // Ordinary selection resumes afterwards.
        auto third = cl.next_check();
        REQUIRE(third.has_value());
        CHECK(*third == 0);
    }

    TEST_CASE("triggering the same pair twice only queues it once") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        pairs.push_back(make_test_pair("F2", "f2", kComponentRtp, 200));
        cl.initialize(std::move(pairs));

        cl.trigger(0);
        cl.trigger(0);
        auto first = cl.next_check();
        REQUIRE(first.has_value());
        CHECK(*first == 0);
        // Second call falls through to ordinary selection (pair 1), not a
        // duplicate trigger of pair 0.
        auto second = cl.next_check();
        REQUIRE(second.has_value());
        CHECK(*second == 1);
    }

    TEST_CASE("triggering an already-Succeeded pair is a no-op") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        cl.initialize(std::move(pairs));
        cl.pair(0).state = CandidatePairState::Succeeded;
        cl.trigger(0);
        CHECK_FALSE(cl.next_check().has_value());
    }
}

TEST_SUITE("Checklist success-triggered unfreezing (RFC 8445 §7.2.5.3.3)") {
    TEST_CASE("unfreeze_same_foundation moves sibling Frozen pairs to Waiting") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        pairs.push_back(
            make_test_pair("F1", "f1", kComponentRtcp, 50));  // starts Frozen (higher comp)
        cl.initialize(std::move(pairs));
        REQUIRE(cl.pair(1).state == CandidatePairState::Frozen);

        cl.pair(0).state = CandidatePairState::Succeeded;
        cl.unfreeze_same_foundation(0);
        CHECK(cl.pair(1).state == CandidatePairState::Waiting);
    }
}

TEST_SUITE("Checklist state (RFC 8445 §6.1.2.1 / §8)") {
    TEST_CASE("Running while pairs remain Waiting/Frozen/InProgress") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        cl.initialize(std::move(pairs));
        CHECK(cl.state({kComponentRtp}) == ChecklistState::Running);
    }

    TEST_CASE("Completed once every component has a nominated Succeeded pair") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        cl.initialize(std::move(pairs));
        cl.pair(0).state = CandidatePairState::Succeeded;
        cl.pair(0).nominated = true;
        CHECK(cl.state({kComponentRtp}) == ChecklistState::Completed);
    }

    TEST_CASE("Failed once nothing is pending and not every component is nominated") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        cl.initialize(std::move(pairs));
        cl.pair(0).state = CandidatePairState::Failed;
        CHECK(cl.state({kComponentRtp}) == ChecklistState::Failed);
    }

    TEST_CASE(
        "a Succeeded-but-unnominated pair is still pending, not Failed (the controlled side "
        "never self-nominates)") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        cl.initialize(std::move(pairs));
        cl.pair(0).state = CandidatePairState::Succeeded;
        // Not yet nominated -- the peer's nomination (or this side's own,
        // if controlling) hasn't arrived/happened yet.
        CHECK(cl.state({kComponentRtp}) == ChecklistState::Running);

        cl.pair(0).nominated = true;
        CHECK(cl.state({kComponentRtp}) == ChecklistState::Completed);
    }
}

TEST_SUITE("Checklist best_valid_pair (RFC 8445 §8.1.1)") {
    TEST_CASE("returns the highest-priority Succeeded pair for the component, or nullopt") {
        Checklist cl;
        std::vector<CandidatePair> pairs;
        pairs.push_back(make_test_pair("F1", "f1", kComponentRtp, 100));
        pairs.push_back(make_test_pair("F2", "f2", kComponentRtp, 200));
        cl.initialize(std::move(pairs));

        CHECK_FALSE(cl.best_valid_pair(kComponentRtp).has_value());

        cl.pair(0).state = CandidatePairState::Succeeded;
        cl.pair(1).state = CandidatePairState::Succeeded;
        auto best = cl.best_valid_pair(kComponentRtp);
        REQUIRE(best.has_value());
        CHECK(cl.pair(*best).priority == 200);
        CHECK_FALSE(cl.best_valid_pair(kComponentRtcp).has_value());
    }
}
