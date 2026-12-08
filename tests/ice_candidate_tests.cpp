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

    TEST_CASE(
        "cap_pairs distributes slots evenly across components while preserving priority order") {
        std::vector<Candidate> locals;
        std::vector<Candidate> remotes;
        for (std::uint16_t comp : {kComponentRtp, kComponentRtcp}) {
            const std::uint16_t pref_base = comp == kComponentRtp ? 2000u : 1000u;
            for (unsigned i = 0; i < 11; ++i) {
                const auto addr =
                    TransportAddress::ipv4({10, 0, static_cast<std::uint8_t>(comp), 1},
                                           static_cast<std::uint16_t>(3000 + i));
                auto c = make_candidate(CandidateType::Host, addr, addr, comp, std::to_string(i));
                c.priority = compute_priority(CandidateType::Host,
                                              static_cast<std::uint16_t>(pref_base + i), comp);
                locals.push_back(c);
            }
            for (unsigned j = 0; j < 10; ++j) {
                const auto addr =
                    TransportAddress::ipv4({203, 0, 113, static_cast<std::uint8_t>(comp)},
                                           static_cast<std::uint16_t>(4000 + j));
                auto c = make_candidate(CandidateType::Host, addr, addr, comp, std::to_string(j));
                c.priority = compute_priority(CandidateType::Host,
                                              static_cast<std::uint16_t>(pref_base + j), comp);
                remotes.push_back(c);
            }
        }
        auto all = prune_pairs(form_pairs(locals, remotes, IceRole::Controlling));
        REQUIRE(all.size() == 220);
        // Compute reference per-component top-50 priorities.
        std::vector<std::uint64_t> c1_prios, c2_prios;
        for (const auto& p : all) {
            if (p.local.component == kComponentRtp) c1_prios.push_back(p.priority);
            if (p.local.component == kComponentRtcp) c2_prios.push_back(p.priority);
        }
        std::sort(c1_prios.begin(), c1_prios.end(), std::greater<>{});
        std::sort(c2_prios.begin(), c2_prios.end(), std::greater<>{});
        c1_prios.resize(50);
        c2_prios.resize(50);

        auto capped = cap_pairs(all, 100);
        REQUIRE(capped.size() == 100);
        std::vector<std::uint64_t> got_c1, got_c2;
        for (std::size_t i = 0; i < capped.size(); ++i) {
            if (i > 0) CHECK(capped[i - 1].priority >= capped[i].priority);
            if (capped[i].local.component == kComponentRtp) got_c1.push_back(capped[i].priority);
            if (capped[i].local.component == kComponentRtcp) got_c2.push_back(capped[i].priority);
        }
        CHECK(got_c1 == c1_prios);
        CHECK(got_c2 == c2_prios);

        // Unbalanced components where the smaller component has lower priority:
        // component 1 has 10 pairs, component 2 has 150 higher-priority pairs ->
        // cap 100 keeps all 10 of component 1 and the top 90 of component 2.
        std::vector<Candidate> u_locals, u_remotes;
        const auto l1a = TransportAddress::ipv4({10, 1, 0, 1}, 3000);
        auto lc1 = make_candidate(CandidateType::Host, l1a, l1a, kComponentRtp, "L1");
        lc1.priority = 100;
        u_locals.push_back(lc1);
        for (unsigned j = 0; j < 10; ++j) {
            const auto r =
                TransportAddress::ipv4({203, 0, 113, 10}, static_cast<std::uint16_t>(4000 + j));
            auto c = make_candidate(CandidateType::Host, r, r, kComponentRtp, "R1");
            c.priority = 100 + j;
            u_remotes.push_back(c);
        }
        const auto l2a = TransportAddress::ipv4({10, 1, 0, 2}, 3000);
        auto lc2 = make_candidate(CandidateType::Host, l2a, l2a, kComponentRtcp, "L2");
        lc2.priority = 10000;
        u_locals.push_back(lc2);
        for (unsigned j = 0; j < 150; ++j) {
            const auto r =
                TransportAddress::ipv4({203, 0, 113, 20}, static_cast<std::uint16_t>(5000 + j));
            auto c = make_candidate(CandidateType::Host, r, r, kComponentRtcp, "R2");
            c.priority = 10000 + j;
            u_remotes.push_back(c);
        }
        auto u_all = prune_pairs(form_pairs(u_locals, u_remotes, IceRole::Controlling));
        auto u_capped = cap_pairs(u_all, 100);
        REQUIRE(u_capped.size() == 100);
        std::size_t u_c1 = 0, u_c2 = 0;
        for (const auto& p : u_capped) {
            if (p.local.component == kComponentRtp) ++u_c1;
            if (p.local.component == kComponentRtcp) ++u_c2;
        }
        CHECK(u_c1 == 10);
        CHECK(u_c2 == 90);

        // Cap 1 with two components picks the single highest-priority pair
        // overall, even when that pair belongs to component 2.
        auto one = cap_pairs(all, 1);
        REQUIRE(one.size() == 1);
        CHECK(one[0].priority == std::max(c1_prios[0], c2_prios[0]));
        auto one_c2 = cap_pairs(u_all, 1);
        REQUIRE(one_c2.size() == 1);
        CHECK(one_c2[0].local.component == kComponentRtcp);
    }

    TEST_CASE(
        "form_capped_pairs matches cap_pairs(prune_pairs(form_pairs)) across randomized inputs") {
        std::uint64_t rng = 0x5eed123456789abcu;
        auto next_u32 = [&]() -> std::uint32_t {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            return static_cast<std::uint32_t>(rng);
        };
        auto addr_for = [](bool v6, std::uint8_t subnet, std::uint16_t port) {
            if (!v6) return TransportAddress::ipv4({10, subnet, 0, 1}, port);
            return TransportAddress::ipv6(
                {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, subnet, 0, 0, 0, 0, 0, 0, 0, 1}, port);
        };

        for (int trial = 0; trial < 150; ++trial) {
            const IceRole role = (trial % 2 == 0) ? IceRole::Controlling : IceRole::Controlled;
            const std::size_t n_local = next_u32() % 14;
            const std::size_t n_remote = next_u32() % 14;
            const std::uint16_t n_comps = static_cast<std::uint16_t>(1 + (next_u32() % 3));
            std::vector<Candidate> locals, remotes;
            for (std::size_t i = 0; i < n_local; ++i) {
                const bool v6 = (next_u32() % 3) == 0;
                const auto comp = static_cast<std::uint16_t>(1 + (next_u32() % n_comps));
                // Reuse bases deliberately so redundancy pruning is exercised.
                const auto base =
                    addr_for(v6, 1, static_cast<std::uint16_t>(3000 + (next_u32() % 5)));
                const auto addr = addr_for(v6, 2, static_cast<std::uint16_t>(3000 + i));
                auto c = make_candidate(CandidateType::ServerReflexive, addr, base, comp,
                                        std::to_string(i));
                // Mix normal and above-kMaxCandidatePriority values.
                const auto mode = next_u32() % 6;
                if (mode == 0)
                    c.priority = 0xffffffffu;
                else if (mode == 1)
                    c.priority = kMaxCandidatePriority + 5;
                else
                    c.priority = 1 + (next_u32() % 50);
                locals.push_back(c);
            }
            for (std::size_t j = 0; j < n_remote; ++j) {
                const bool v6 = (next_u32() % 3) == 0;
                const auto comp = static_cast<std::uint16_t>(1 + (next_u32() % n_comps));
                // Reuse remote addresses deliberately so remote dedup is exercised.
                const auto addr =
                    addr_for(v6, 3, static_cast<std::uint16_t>(4000 + (next_u32() % 6)));
                auto c = make_candidate(CandidateType::Host, addr, addr, comp, std::to_string(j));
                const auto mode = next_u32() % 6;
                if (mode == 0)
                    c.priority = 0xffffffffu;
                else if (mode == 1)
                    c.priority = kMaxCandidatePriority + 1;
                else
                    c.priority = 1 + (next_u32() % 50);
                remotes.push_back(c);
            }

            const auto pruned = prune_pairs(form_pairs(locals, remotes, role));
            std::map<PairKey, std::uint64_t> pruned_map;
            for (const auto& p : pruned) {
                pruned_map[{p.local.component, p.local.base, p.remote.address}] = p.priority;
            }

            for (std::size_t cap : {std::size_t{0}, std::size_t{1}, std::size_t{2}, std::size_t{5},
                                    pruned.size(), pruned.size() + 3}) {
                const auto ref = cap_pairs(pruned, cap);
                const auto got = form_capped_pairs(locals, remotes, role, cap);
                REQUIRE(got.size() == ref.size());
                std::set<PairKey> seen;
                std::map<std::uint16_t, std::vector<std::uint64_t>> got_by_comp, ref_by_comp;
                for (std::size_t i = 0; i < got.size(); ++i) {
                    if (i > 0) REQUIRE(got[i - 1].priority >= got[i].priority);
                    const PairKey key{got[i].local.component, got[i].local.base,
                                      got[i].remote.address};
                    REQUIRE(seen.insert(key).second);
                    const auto it = pruned_map.find(key);
                    REQUIRE(it != pruned_map.end());
                    REQUIRE(it->second == got[i].priority);
                    got_by_comp[got[i].local.component].push_back(got[i].priority);
                }
                for (const auto& p : ref) ref_by_comp[p.local.component].push_back(p.priority);
                for (auto& [comp, vec] : ref_by_comp)
                    std::sort(vec.begin(), vec.end(), std::greater<>{});
                REQUIRE(got_by_comp == ref_by_comp);
            }
        }

        // Protected identities survive the cap without being duplicated and
        // respect the cap even when protected keys outnumber `max_pairs`.
        std::vector<Candidate> pl, pr;
        const auto lb = TransportAddress::ipv4({10, 0, 0, 1}, 3000);
        pl.push_back(make_candidate(CandidateType::Host, lb, lb, kComponentRtp, "L"));
        for (unsigned i = 1; i <= 5; ++i) {
            const auto ra =
                TransportAddress::ipv4({203, 0, 113, 1}, static_cast<std::uint16_t>(4000 + i));
            auto c = make_candidate(CandidateType::Host, ra, ra, kComponentRtp, std::to_string(i));
            c.priority = i * 100;
            pr.push_back(c);
        }
        const PairKey low_key{kComponentRtp, lb, TransportAddress::ipv4({203, 0, 113, 1}, 4001)};
        const PairKey mid_key{kComponentRtp, lb, TransportAddress::ipv4({203, 0, 113, 1}, 4002)};
        const PairKey hi_key{kComponentRtp, lb, TransportAddress::ipv4({203, 0, 113, 1}, 4005)};
        auto with_prot = form_capped_pairs(pl, pr, IceRole::Controlling, 2, {low_key, low_key});
        REQUIRE(with_prot.size() == 2);
        CHECK(with_prot[0].remote.priority == 500);
        CHECK(with_prot[1].remote.priority == 100);
        // Protecting the top-priority pair must not cause the heap to emit it a second time.
        auto with_hi_prot = form_capped_pairs(pl, pr, IceRole::Controlling, 2, {hi_key});
        REQUIRE(with_hi_prot.size() == 2);
        CHECK(with_hi_prot[0].remote.priority == 500);
        CHECK(with_hi_prot[1].remote.priority == 400);
        auto prot_capped = form_capped_pairs(pl, pr, IceRole::Controlling, 1, {low_key, mid_key});
        REQUIRE(prot_capped.size() == 1);
        CHECK(prot_capped[0].remote.priority == 200);

        // Large-scale bounded extraction: 200 locals x 2,000 remotes across 2
        // components (400,000 raw combinations) capped to 100 without building
        // the cross-product.
        std::vector<Candidate> big_l, big_r;
        for (std::uint16_t comp : {kComponentRtp, kComponentRtcp}) {
            for (unsigned i = 0; i < 100; ++i) {
                const auto a = TransportAddress::ipv4({10, static_cast<std::uint8_t>(comp), 0, 1},
                                                      static_cast<std::uint16_t>(10000 + i));
                auto c = make_candidate(CandidateType::Host, a, a, comp, "L");
                c.priority = compute_priority(CandidateType::Host,
                                              static_cast<std::uint16_t>(1000 + i), comp);
                big_l.push_back(c);
            }
            for (unsigned j = 0; j < 1000; ++j) {
                const auto a = TransportAddress::ipv4({198, 51, static_cast<std::uint8_t>(comp), 1},
                                                      static_cast<std::uint16_t>(20000 + j));
                auto c = make_candidate(CandidateType::Host, a, a, comp, "R");
                c.priority = compute_priority(CandidateType::Host,
                                              static_cast<std::uint16_t>(2000 + j), comp);
                big_r.push_back(c);
            }
        }
        const auto big_got = form_capped_pairs(big_l, big_r, IceRole::Controlling, 100);
        REQUIRE(big_got.size() == 100);
        std::size_t bc1 = 0, bc2 = 0;
        for (std::size_t i = 0; i < big_got.size(); ++i) {
            if (i > 0) CHECK(big_got[i - 1].priority >= big_got[i].priority);
            if (big_got[i].local.component == kComponentRtp) ++bc1;
            if (big_got[i].local.component == kComponentRtcp) ++bc2;
        }
        CHECK(bc1 == 50);
        CHECK(bc2 == 50);
        // The top pair of component 1 pairs the highest local (1099) and remote (2999).
        CHECK(big_got[0].local.priority ==
              compute_priority(CandidateType::Host, 1099, kComponentRtp));
        CHECK(big_got[0].remote.priority ==
              compute_priority(CandidateType::Host, 2999, kComponentRtp));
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
