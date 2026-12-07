#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <array>
#include <cstdint>
#include <optional>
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

TEST_SUITE("ICE candidate priority (RFC 8445 §5.1.2.1)") {
    TEST_CASE("type preferences match the RECOMMENDED values") {
        CHECK(type_preference(CandidateType::Host) == 126);
        CHECK(type_preference(CandidateType::PeerReflexive) == 110);
        CHECK(type_preference(CandidateType::ServerReflexive) == 100);
        CHECK(type_preference(CandidateType::Relay) == 0);
    }

    TEST_CASE("worked example: host, local-pref 65535, component 1") {
        // priority = (2^24)*126 + (2^8)*65535 + (256-1) = 2130706431
        const auto p = compute_priority(CandidateType::Host, 65535, kComponentRtp);
        CHECK(p == 2130706431u);
    }

    TEST_CASE("component id lowers priority monotonically") {
        const auto rtp = compute_priority(CandidateType::Host, 65535, kComponentRtp);
        const auto rtcp = compute_priority(CandidateType::Host, 65535, kComponentRtcp);
        CHECK(rtp > rtcp);
        CHECK(rtp - rtcp == 1);
    }

    TEST_CASE("type ordering: host > prflx > srflx > relay, all else equal") {
        const auto host = compute_priority(CandidateType::Host, 0, kComponentRtp);
        const auto prflx = compute_priority(CandidateType::PeerReflexive, 65535, kComponentRtp);
        const auto srflx = compute_priority(CandidateType::ServerReflexive, 65535, kComponentRtp);
        const auto relay = compute_priority(CandidateType::Relay, 65535, kComponentRtp);
        // Host wins even with local_preference 0 vs. others at max, because
        // the type-preference term (2^24 scale) dominates the local-pref
        // term (2^8 scale).
        CHECK(host > prflx);
        CHECK(prflx > srflx);
        CHECK(srflx > relay);
    }

    TEST_CASE("component_id above 256 is clamped, per the field's documented [1,256] range") {
        const auto at_limit = compute_priority(CandidateType::Host, 65535, 256);
        const auto above_limit = compute_priority(CandidateType::Host, 65535, 1000);
        CHECK(at_limit == above_limit);
    }
}

TEST_SUITE("ICE pair priority (RFC 8445 §6.1.2.3)") {
    TEST_CASE("formula matches the RFC worked shape: 2^32*min + 2*max + tiebreak") {
        const std::uint32_t g = 100, d = 50;
        const auto expected =
            (static_cast<std::uint64_t>(d) << 32) + (static_cast<std::uint64_t>(g) << 1) + 1;
        CHECK(compute_pair_priority(g, d) == expected);
    }

    TEST_CASE("the min term dominates, and swapping g/d changes the tiebreak bit") {
        // MIN(g,d) occupies the high 32 bits, so increasing the smaller
        // value strictly increases the pair priority.
        CHECK(compute_pair_priority(50, 100) < compute_pair_priority(100, 100));
        // Swapping which side is controlling/controlled flips which value
        // plays G vs. D, which flips the low tiebreak bit (G>D?1:0).
        CHECK(compute_pair_priority(100, 50) != compute_pair_priority(50, 100));
    }

    TEST_CASE("a priority above 2^31 - 1 ranks as 2^31 - 1 and the formula does not wrap") {
        // RFC 8445 §5.1.2 keeps every candidate priority in [1, 2^31 - 1], and
        // the SDP parser refuses the rest. A received check's PRIORITY attribute
        // is 32 bits on the wire and can still carry more; a peer-reflexive
        // candidate learned from that check then holds it. Inside the formula
        // two such values made 2^32*MIN + 2*MAX run past 64 bits, and the pair
        // came out below one made from the smallest legal priorities.
        constexpr std::uint32_t top = 0x7FFFFFFFu;
        CHECK(compute_pair_priority(0xFFFFFFFFu, 0xFFFFFFFFu) == compute_pair_priority(top, top));
        CHECK(compute_pair_priority(0xFFFFFFFFu, 1u) == compute_pair_priority(top, 1u));
        CHECK(compute_pair_priority(1u, 0xFFFFFFFFu) == compute_pair_priority(1u, top));
        CHECK(compute_pair_priority(0xFFFFFFFFu, 0xFFFFFFFFu) > compute_pair_priority(1u, 1u));
        // Inside the range the formula is exact, at the top as at the bottom:
        // 2^32*top + 2*top, and 2^32 + 2.
        CHECK(compute_pair_priority(top, top) == (std::uint64_t{top} << 32) + 2ull * top);
        CHECK(compute_pair_priority(1u, 1u) == (std::uint64_t{1} << 32) + 2);
    }

    TEST_CASE("update_priority uses local as G when controlling, D when controlled") {
        CandidatePair p;
        p.local.priority = 100;
        p.remote.priority = 50;
        p.update_priority(IceRole::Controlling);
        CHECK(p.priority == compute_pair_priority(100, 50));
        p.update_priority(IceRole::Controlled);
        CHECK(p.priority == compute_pair_priority(50, 100));
    }

    TEST_CASE("pair foundation concatenates local and remote foundations") {
        CandidatePair p;
        p.local.foundation = "1";
        p.remote.foundation = "7";
        CHECK(p.foundation() == "17");
    }
}

// The comparison behind RFC 8445 §6.1.2.6 step 4 and RFC 8838 §12 Rule 1.
TEST_SUITE("the topmost pair of a foundation (RFC 8445 §6.1.2.6, RFC 8838 §12)") {
    // A pair with what the comparison reads, and nothing else.
    CandidatePair at(std::uint16_t component, std::uint64_t priority) {
        CandidatePair p;
        p.local.component = component;
        p.priority = priority;
        return p;
    }

    TEST_CASE("topmost: the lower component ID is above, whatever the priorities") {
        // "ordered by the lowest component ID and then the highest priority
        // if component IDs are equal"
        CHECK(is_above_in_foundation(at(1, 10), at(2, 100)));
        CHECK_FALSE(is_above_in_foundation(at(2, 100), at(1, 10)));
    }

    TEST_CASE("topmost: with equal component IDs the higher priority is above") {
        CHECK(is_above_in_foundation(at(3, 100), at(3, 10)));
        CHECK_FALSE(is_above_in_foundation(at(3, 10), at(3, 100)));
    }

    TEST_CASE("topmost: of two pairs equal on both, neither is above the other") {
        CHECK_FALSE(is_above_in_foundation(at(1, 100), at(1, 100)));
    }
}

TEST_SUITE("ICE foundations (RFC 8445 §5.1.1.3)") {
    TEST_CASE("same type+base+server reuses the same foundation") {
        FoundationTable table;
        const auto base = TransportAddress::ipv4({192, 168, 1, 5}, 5000);
        const auto server = TransportAddress::ipv4({203, 0, 113, 1}, 3478);
        const auto f1 = table.assign(CandidateType::ServerReflexive, base, server);
        const auto f2 = table.assign(CandidateType::ServerReflexive, base, server);
        CHECK(f1 == f2);
    }

    TEST_CASE("different type, base, or server gets a different foundation") {
        FoundationTable table;
        const auto base1 = TransportAddress::ipv4({192, 168, 1, 5}, 5000);
        const auto base2 = TransportAddress::ipv4({192, 168, 1, 6}, 5000);
        const auto server = TransportAddress::ipv4({203, 0, 113, 1}, 3478);

        const auto host = table.assign(CandidateType::Host, base1, std::nullopt);
        const auto srflx_same_base = table.assign(CandidateType::ServerReflexive, base1, server);
        const auto srflx_other_base = table.assign(CandidateType::ServerReflexive, base2, server);

        CHECK(host != srflx_same_base);
        CHECK(srflx_same_base != srflx_other_base);
    }

    TEST_CASE("foundation IDs are non-empty and within the RFC 8839 32-char limit") {
        FoundationTable table;
        const auto base = TransportAddress::ipv4({10, 0, 0, 1}, 1);
        for (int i = 0; i < 5; ++i) {
            auto f = table.assign(
                CandidateType::Host,
                TransportAddress::ipv4({10, 0, 0, static_cast<std::uint8_t>(i)}, 1), std::nullopt);
            CHECK(!f.empty());
            CHECK(f.size() <= 32);
        }
        (void)base;
    }
}

namespace {
Candidate make_candidate(CandidateType type, TransportAddress addr, TransportAddress base,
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
}  // namespace

TEST_SUITE("ICE checklist forming and pruning (RFC 8445 §6.1.2.2/6.1.2.4)") {
    TEST_CASE("forms the cartesian product filtered by component and family") {
        const auto l1 =
            make_candidate(CandidateType::Host, TransportAddress::ipv4({10, 0, 0, 1}, 1000),
                           TransportAddress::ipv4({10, 0, 0, 1}, 1000), kComponentRtp, "1");
        const auto l2 =
            make_candidate(CandidateType::Host, TransportAddress::ipv4({10, 0, 0, 1}, 1001),
                           TransportAddress::ipv4({10, 0, 0, 1}, 1001), kComponentRtcp, "2");
        const auto r1 =
            make_candidate(CandidateType::Host, TransportAddress::ipv4({10, 0, 0, 2}, 2000),
                           TransportAddress::ipv4({10, 0, 0, 2}, 2000), kComponentRtp, "3");
        const auto r2 =
            make_candidate(CandidateType::Host, TransportAddress::ipv4({10, 0, 0, 2}, 2001),
                           TransportAddress::ipv4({10, 0, 0, 2}, 2001), kComponentRtcp, "4");

        auto pairs = form_pairs({l1, l2}, {r1, r2}, IceRole::Controlling);
        // l1(rtp)-r1(rtp) and l2(rtcp)-r2(rtcp) only; component mismatches excluded.
        REQUIRE(pairs.size() == 2);
        for (const auto& p : pairs) CHECK(p.local.component == p.remote.component);
    }

    TEST_CASE("excludes mismatched address families") {
        std::array<std::uint8_t, 16> v6{};
        const auto l_v4 =
            make_candidate(CandidateType::Host, TransportAddress::ipv4({10, 0, 0, 1}, 1000),
                           TransportAddress::ipv4({10, 0, 0, 1}, 1000), kComponentRtp, "1");
        const auto r_v6 = make_candidate(CandidateType::Host, TransportAddress::ipv6(v6, 2000),
                                         TransportAddress::ipv6(v6, 2000), kComponentRtp, "2");
        auto pairs = form_pairs({l_v4}, {r_v6}, IceRole::Controlling);
        CHECK(pairs.empty());
    }

    TEST_CASE(
        "prunes pairs sharing a local base and remote candidate, keeping the higher priority") {
        const TransportAddress shared_base = TransportAddress::ipv4({10, 0, 0, 1}, 1000);
        const TransportAddress remote_addr = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        // A host candidate and a "no-NAT" srflx candidate that happen to
        // share the same base (the srflx mapped address equals the host
        // address itself) both target the same remote candidate.
        const auto host =
            make_candidate(CandidateType::Host, shared_base, shared_base, kComponentRtp, "1");
        auto srflx = make_candidate(CandidateType::ServerReflexive, shared_base, shared_base,
                                    kComponentRtp, "2");
        const auto remote =
            make_candidate(CandidateType::Host, remote_addr, remote_addr, kComponentRtp, "3");

        auto pairs = form_pairs({host, srflx}, {remote}, IceRole::Controlling);
        REQUIRE(pairs.size() == 2);
        auto pruned = prune_pairs(std::move(pairs));
        REQUIRE(pruned.size() == 1);
        // Host has a higher type preference than srflx, so its pair wins.
        CHECK(pruned.front().local.type == CandidateType::Host);
    }

    // RFC 8445 §6.1.2.4 + §8.1.2: redundancy is per (base, remote address)
    // *within a component* -- RTP and RTCP pairs sharing a base and remote
    // address are distinct pairs, each component needing its own valid pair.
    // Regression: the prune key omitted the component and collapsed them.
    TEST_CASE("pruning keeps same-base/same-remote pairs of different components") {
        const TransportAddress shared_base = TransportAddress::ipv4({10, 0, 0, 1}, 1000);
        const TransportAddress remote_addr = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        const auto l_rtp =
            make_candidate(CandidateType::Host, shared_base, shared_base, kComponentRtp, "1");
        const auto l_rtcp =
            make_candidate(CandidateType::Host, shared_base, shared_base, kComponentRtcp, "2");
        const auto r_rtp =
            make_candidate(CandidateType::Host, remote_addr, remote_addr, kComponentRtp, "3");
        const auto r_rtcp =
            make_candidate(CandidateType::Host, remote_addr, remote_addr, kComponentRtcp, "4");

        auto pairs = form_pairs({l_rtp, l_rtcp}, {r_rtp, r_rtcp}, IceRole::Controlling);
        REQUIRE(pairs.size() == 2);
        auto pruned = prune_pairs(std::move(pairs));
        REQUIRE(pruned.size() == 2);  // the old key collapsed this to 1
        bool saw_rtp = false, saw_rtcp = false;
        for (const auto& p : pruned) {
            saw_rtp |= p.local.component == kComponentRtp;
            saw_rtcp |= p.local.component == kComponentRtcp;
        }
        CHECK(saw_rtp);
        CHECK(saw_rtcp);
    }

    TEST_CASE("cap_pairs keeps the highest-priority pairs") {
        std::vector<Candidate> remotes;
        const auto base = TransportAddress::ipv4({10, 0, 0, 1}, 1000);
        for (unsigned i = 0; i < 5; ++i) {
            remotes.push_back(make_candidate(
                CandidateType::Host,
                TransportAddress::ipv4({203, 0, 113, 5}, static_cast<std::uint16_t>(4000 + i)),
                TransportAddress::ipv4({203, 0, 113, 5}, static_cast<std::uint16_t>(4000 + i)),
                kComponentRtp, std::to_string(i)));
            remotes.back().priority = 100 + i * 10;
        }
        const auto local = make_candidate(CandidateType::Host, base, base, kComponentRtp, "L");
        auto pairs = form_pairs({local}, remotes, IceRole::Controlling);
        REQUIRE(pairs.size() == 5);
        auto capped = cap_pairs(std::move(pairs), 2);
        REQUIRE(capped.size() == 2);
        CHECK(capped[0].priority >= capped[1].priority);
        CHECK(capped[0].remote.priority == 140);
        CHECK(capped[1].remote.priority == 130);
        CHECK(cap_pairs(form_pairs({local}, remotes, IceRole::Controlling), 0).empty());
    }

    TEST_CASE("does not prune pairs with different local bases") {
        const auto l1 =
            make_candidate(CandidateType::Host, TransportAddress::ipv4({10, 0, 0, 1}, 1000),
                           TransportAddress::ipv4({10, 0, 0, 1}, 1000), kComponentRtp, "1");
        const auto l2 =
            make_candidate(CandidateType::Host, TransportAddress::ipv4({10, 0, 0, 2}, 1000),
                           TransportAddress::ipv4({10, 0, 0, 2}, 1000), kComponentRtp, "2");
        const auto remote_addr = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        const auto remote =
            make_candidate(CandidateType::Host, remote_addr, remote_addr, kComponentRtp, "3");

        auto pairs = form_pairs({l1, l2}, {remote}, IceRole::Controlling);
        auto pruned = prune_pairs(std::move(pairs));
        CHECK(pruned.size() == 2);
    }
}

TEST_CASE("foundations ignore base and STUN server ports, preserve IP and type") {
    FoundationTable table;
    const auto base = TransportAddress::ipv4({192, 0, 2, 1}, 1000);
    auto other_port = base;
    other_port.port = 2000;
    const auto server = TransportAddress::ipv4({198, 51, 100, 1}, 3478);
    auto other_server_port = server;
    other_server_port.port = 5349;
    CHECK(table.assign(CandidateType::Host, base, std::nullopt) ==
          table.assign(CandidateType::Host, other_port, std::nullopt));
    CHECK(table.assign(CandidateType::ServerReflexive, base, server) ==
          table.assign(CandidateType::ServerReflexive, other_port, other_server_port));
    CHECK(table.assign(CandidateType::Host, base, std::nullopt) !=
          table.assign(CandidateType::PeerReflexive, base, std::nullopt));
    CHECK(table.assign(CandidateType::Host, base, std::nullopt) !=
          table.assign(CandidateType::Host, TransportAddress::ipv4({192, 0, 2, 2}, 1000),
                       std::nullopt));
    CHECK(table.assign(CandidateType::ServerReflexive, base, server) !=
          table.assign(CandidateType::ServerReflexive, base,
                       TransportAddress::ipv4({198, 51, 100, 2}, 3478)));
}
