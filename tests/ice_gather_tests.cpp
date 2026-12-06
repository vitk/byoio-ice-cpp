#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "byoio/core/transport_address.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/candidate.hpp"
#include "byoio/ice/gather.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/turn/attr.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/codec.hpp"
#include "doctest.h"

using namespace byoio::core;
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
TransportAddress v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d,
                    std::uint16_t port) {
    return TransportAddress::ipv4({a, b, c, d}, port);
}

TransportAddress v6(std::array<std::uint8_t, 16> octets, std::uint16_t port) {
    return TransportAddress::ipv6(octets, port);
}

// Build a canned Binding success response with XOR-MAPPED-ADDRESS (mirrors
// stun_client_tests.cpp's helper of the same shape).
Bytes make_binding_success(byoio::stun::TxnId txn, TransportAddress srflx) {
    byoio::stun::StunMessage m;
    m.method = byoio::stun::kMethodBinding;
    m.cls = byoio::stun::MsgClass::Success;
    m.txn_id = txn;
    m.attrs.push_back({byoio::stun::kAttrXorMappedAddress, byoio::stun::XorMappedAddr{srflx}});
    return unwrap(byoio::stun::encode(m));
}

Bytes make_binding_error(byoio::stun::TxnId txn, std::uint16_t code, std::string reason) {
    byoio::stun::StunMessage m;
    m.method = byoio::stun::kMethodBinding;
    m.cls = byoio::stun::MsgClass::Error;
    m.txn_id = txn;
    m.attrs.push_back(
        {byoio::stun::kAttrErrorCode, byoio::stun::ErrorCode{code, std::move(reason)}});
    return unwrap(byoio::stun::encode(m));
}

byoio::stun::TxnId stun_txn_of(ByteSpan bytes) {
    auto r = byoio::stun::decode(bytes);
    REQUIRE(r);
    return r.value().txn_id;
}

// Build a TurnAttr holding a shared STUN AttrValue (mirrors turn_client_tests.cpp).
byoio::turn::TurnAttr shared_attr(std::uint16_t type, byoio::stun::AttrValue v) {
    byoio::turn::TurnAttr a;
    a.type = type;
    a.value = byoio::turn::TurnAttrValue(std::in_place_type<byoio::stun::AttrValue>, std::move(v));
    return a;
}

// Build a canned Allocate success response (mirrors turn_client_tests.cpp's helper).
Bytes make_alloc_success(byoio::stun::TxnId txn, TransportAddress relayed, TransportAddress srflx,
                         std::uint32_t lifetime) {
    byoio::turn::TurnMessage m;
    m.method = byoio::turn::kMethodAllocate;
    m.cls = byoio::stun::MsgClass::Success;
    m.txn_id = txn;
    m.attrs.push_back({byoio::turn::kAttrXorRelayedAddress,
                       byoio::turn::TurnAttrValue{byoio::turn::XorRelayedAddress{relayed}}});
    m.attrs.push_back(shared_attr(byoio::stun::kAttrXorMappedAddress,
                                  byoio::stun::AttrValue{byoio::stun::XorMappedAddr{srflx}}));
    m.attrs.push_back(
        {byoio::turn::kAttrLifetime, byoio::turn::TurnAttrValue{byoio::turn::Lifetime{lifetime}}});
    return unwrap(byoio::turn::encode(m));
}

Bytes make_alloc_error(byoio::stun::TxnId txn, std::uint16_t code, std::string reason) {
    byoio::turn::TurnMessage m;
    m.method = byoio::turn::kMethodAllocate;
    m.cls = byoio::stun::MsgClass::Error;
    m.txn_id = txn;
    m.attrs.push_back(
        shared_attr(byoio::stun::kAttrErrorCode,
                    byoio::stun::AttrValue{byoio::stun::ErrorCode{code, std::move(reason)}}));
    return unwrap(byoio::turn::encode(m));
}

byoio::stun::TxnId turn_txn_of(ByteSpan bytes) {
    auto r = byoio::turn::decode(bytes);
    REQUIRE(r);
    return r.value().txn_id;
}

// A fast retx policy so timeout tests don't need dozens of iterations.
GatherConfig fast_retx_cfg() {
    GatherConfig cfg;
    cfg.retx_policy = RetxPolicy{
        .rto = std::chrono::milliseconds(10), .max_retrans = 1, .final_wait_multiplier = 1.0};
    return cfg;
}
}  // namespace

TEST_SUITE("CandidateGatherer host candidates (M11a)") {
    TEST_CASE("Start emits exactly one EnumerateInterfaces request") {
        CandidateGatherer<> g;
        CHECK(!g.poll_event().has_value());
        CHECK(g.handle_write(start_gathering()));
        auto ev = g.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatherRequest::Kind::EnumerateInterfaces);
        CHECK(!g.poll_event().has_value());  // one-shot
    }

    TEST_CASE("starting twice is rejected") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        CHECK(!g.handle_write(start_gathering()));
    }

    TEST_CASE("supplying interfaces before Start is rejected") {
        CandidateGatherer<> g;
        CHECK(!g.handle_write(supply_interfaces({InterfaceAddress{v4(10, 0, 0, 1, 0)}})));
    }

    TEST_CASE("a single interface yields one host candidate then Complete") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        const auto addr = v4(192, 168, 1, 5, 12345);
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{addr}})));

        auto ev1 = g.poll_read();
        REQUIRE(ev1.has_value());
        CHECK(ev1->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev1->candidate.type == CandidateType::Host);
        CHECK(ev1->candidate.address == addr);
        CHECK(ev1->candidate.base == addr);
        CHECK(ev1->candidate.component == kComponentRtp);
        CHECK(!ev1->candidate.foundation.empty());
        CHECK(ev1->candidate.priority == compute_priority(CandidateType::Host, 65535, 1));

        auto ev2 = g.poll_read();
        REQUIRE(ev2.has_value());
        CHECK(ev2->kind == GatheredCandidate::Kind::Complete);

        CHECK(!g.poll_read().has_value());
        CHECK(g.done());
    }

    TEST_CASE("multiple interfaces get distinct foundations") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        const auto a1 = v4(192, 168, 1, 5, 1000);
        const auto a2 = v4(192, 168, 1, 6, 1000);
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{a1}, InterfaceAddress{a2}})));

        auto ev1 = g.poll_read();
        auto ev2 = g.poll_read();
        auto ev3 = g.poll_read();
        REQUIRE(ev1.has_value());
        REQUIRE(ev2.has_value());
        REQUIRE(ev3.has_value());
        CHECK(ev1->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev2->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev3->kind == GatheredCandidate::Kind::Complete);
        CHECK(ev1->candidate.foundation != ev2->candidate.foundation);
    }

    TEST_CASE("IPv4 loopback is filtered out by default") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v4(127, 0, 0, 1, 1000)}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);  // no host candidate emitted
    }

    TEST_CASE("IPv4 loopback is included when configured") {
        GatherConfig cfg;
        cfg.include_loopback = true;
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        const auto addr = v4(127, 0, 0, 1, 1000);
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{addr}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev->candidate.address == addr);
    }

    TEST_CASE("IPv4 link-local (169.254/16) is filtered out by default") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v4(169, 254, 1, 1, 1000)}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
    }

    TEST_CASE("IPv6 loopback (::1) is filtered out by default") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        std::array<std::uint8_t, 16> loopback{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v6(loopback, 1000)}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
    }

    TEST_CASE("IPv6 link-local (fe80::/10) is filtered out by default") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        std::array<std::uint8_t, 16> ll{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v6(ll, 1000)}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
    }

    TEST_CASE("a routable IPv6 interface yields a host candidate") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        std::array<std::uint8_t, 16> routable{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                              0,    0,    0,    0,    0, 0, 0, 1};
        const auto addr = v6(routable, 5000);
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{addr}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev->candidate.address == addr);
    }

    TEST_CASE("zero supplied interfaces still signals Complete") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
        CHECK(!g.poll_read().has_value());
    }

    TEST_CASE("Cancel before completion marks the gatherer done with no further events") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        CHECK(g.handle_write(cancel_gathering()));
        CHECK(g.done());
        CHECK(!g.poll_read().has_value());
        // Interfaces supplied after Cancel are rejected (no longer enumerating).
        CHECK(!g.handle_write(supply_interfaces({InterfaceAddress{v4(10, 0, 0, 1, 0)}})));
    }

    TEST_CASE("respects a non-default component id") {
        GatherConfig cfg;
        cfg.component = kComponentRtcp;
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v4(10, 0, 0, 1, 9000)}})));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->candidate.component == kComponentRtcp);
    }
}

TEST_SUITE("CandidateGatherer server-reflexive candidates (M11b)") {
    TEST_CASE("a successful Binding response yields a srflx candidate then Complete") {
        const auto iface = v4(10, 0, 0, 5, 5000);
        const auto stun_server = v4(198, 51, 100, 1, 3478);
        GatherConfig cfg;
        cfg.stun_servers = {StunServerConfig{stun_server}};
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{iface}})));

        auto host_ev = g.poll_read();
        REQUIRE(host_ev.has_value());
        CHECK(host_ev->kind == GatheredCandidate::Kind::Candidate);
        CHECK(host_ev->candidate.type == CandidateType::Host);
        // Not finished yet: the srflx check is still outstanding.
        CHECK(!g.poll_read().has_value());

        auto out = g.poll_write();
        REQUIRE(out.has_value());
        CHECK(out->local == iface);
        CHECK(out->to == stun_server);
        const auto txn = stun_txn_of(to_span(out->bytes));

        const auto srflx_addr = v4(203, 0, 113, 9, 40000);
        CHECK(g.handle_read(
            GatherInboundDatagram{iface, stun_server, make_binding_success(txn, srflx_addr)}));

        auto srflx_ev = g.poll_read();
        REQUIRE(srflx_ev.has_value());
        CHECK(srflx_ev->kind == GatheredCandidate::Kind::Candidate);
        CHECK(srflx_ev->candidate.type == CandidateType::ServerReflexive);
        CHECK(srflx_ev->candidate.address == srflx_addr);
        CHECK(srflx_ev->candidate.base == iface);
        CHECK(srflx_ev->candidate.related_address == iface);

        auto complete_ev = g.poll_read();
        REQUIRE(complete_ev.has_value());
        CHECK(complete_ev->kind == GatheredCandidate::Kind::Complete);
        CHECK(g.done());
    }

    // A success response with no XOR-MAPPED-ADDRESS reports no address. The
    // gatherer used to take the client's default (0.0.0.0:0) for one and emit
    // a server-reflexive candidate at it.
    TEST_CASE("a Binding success without XOR-MAPPED-ADDRESS yields no srflx candidate") {
        const auto iface = v4(10, 0, 0, 5, 5000);
        const auto stun_server = v4(198, 51, 100, 1, 3478);
        GatherConfig cfg;
        cfg.stun_servers = {StunServerConfig{stun_server}};
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{iface}})));
        (void)g.poll_read();  // host candidate

        auto out = g.poll_write();
        REQUIRE(out.has_value());
        byoio::stun::StunMessage response;
        response.method = byoio::stun::kMethodBinding;
        response.cls = byoio::stun::MsgClass::Success;
        response.txn_id = stun_txn_of(to_span(out->bytes));
        CHECK(g.handle_read(
            GatherInboundDatagram{iface, stun_server, unwrap(byoio::stun::encode(response))}));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
    }

    TEST_CASE("a Binding error yields no srflx candidate but still signals Complete") {
        const auto iface = v4(10, 0, 0, 5, 5000);
        const auto stun_server = v4(198, 51, 100, 1, 3478);
        GatherConfig cfg;
        cfg.stun_servers = {StunServerConfig{stun_server}};
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{iface}})));
        (void)g.poll_read();  // host candidate

        auto out = g.poll_write();
        REQUIRE(out.has_value());
        const auto txn = stun_txn_of(to_span(out->bytes));
        CHECK(g.handle_read(
            GatherInboundDatagram{iface, stun_server, make_binding_error(txn, 500, "oops")}));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
    }

    TEST_CASE("a STUN server that never responds still lets Complete fire once given up") {
        const auto iface = v4(10, 0, 0, 5, 5000);
        const auto stun_server = v4(198, 51, 100, 1, 3478);
        auto cfg = fast_retx_cfg();
        cfg.stun_servers = {StunServerConfig{stun_server}};
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{iface}})));
        (void)g.poll_read();   // host candidate
        (void)g.poll_write();  // initial Binding request

        // Drive the fake clock forward until the transaction gives up
        // (fast_retx_cfg: rto=10ms, max_retrans=1 -> gives up quickly).
        auto now = byoio::stun::Clock::now();
        bool completed = false;
        for (int i = 0; i < 10 && !completed; ++i) {
            now += std::chrono::milliseconds(20);
            (void)g.handle_timeout(now);
            while (auto ev = g.poll_read()) {
                if (ev->kind == GatheredCandidate::Kind::Complete) completed = true;
            }
        }
        CHECK(completed);
        CHECK(g.done());
    }

    TEST_CASE("two interfaces each get their own srflx candidate") {
        const auto iface1 = v4(10, 0, 0, 5, 5000);
        const auto iface2 = v4(10, 0, 0, 6, 5000);
        const auto stun_server = v4(198, 51, 100, 1, 3478);
        GatherConfig cfg;
        cfg.stun_servers = {StunServerConfig{stun_server}};
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(
            supply_interfaces({InterfaceAddress{iface1}, InterfaceAddress{iface2}})));
        (void)g.poll_read();  // host 1
        (void)g.poll_read();  // host 2

        auto out1 = g.poll_write();
        auto out2 = g.poll_write();
        REQUIRE(out1.has_value());
        REQUIRE(out2.has_value());
        CHECK(g.handle_read(GatherInboundDatagram{
            out1->local, out1->to,
            make_binding_success(stun_txn_of(to_span(out1->bytes)), v4(1, 1, 1, 1, 1))}));
        CHECK(g.handle_read(GatherInboundDatagram{
            out2->local, out2->to,
            make_binding_success(stun_txn_of(to_span(out2->bytes)), v4(2, 2, 2, 2, 2))}));

        auto srflx1 = g.poll_read();
        auto srflx2 = g.poll_read();
        auto complete = g.poll_read();
        REQUIRE(srflx1.has_value());
        REQUIRE(srflx2.has_value());
        REQUIRE(complete.has_value());
        CHECK(srflx1->kind == GatheredCandidate::Kind::Candidate);
        CHECK(srflx2->kind == GatheredCandidate::Kind::Candidate);
        CHECK(complete->kind == GatheredCandidate::Kind::Complete);
    }
}

TEST_SUITE("CandidateGatherer relay candidates (M11b)") {
    TEST_CASE("a successful Allocate yields a relay candidate with srflx as related address") {
        const auto iface = v4(10, 0, 0, 5, 5000);
        const auto turn_server = v4(198, 51, 100, 2, 3478);
        GatherConfig cfg;
        cfg.turn_servers = {TurnServerConfig{turn_server, "alice", "secret"}};
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{iface}})));
        auto gathered_host = g.poll_read();  // host candidate
        REQUIRE(gathered_host);

        auto out = g.poll_write();
        REQUIRE(out.has_value());
        CHECK(out->local == iface);
        CHECK(out->to == turn_server);
        const auto txn = turn_txn_of(to_span(out->bytes));

        const auto relayed = v4(203, 0, 113, 9, 50000);
        const auto srflx = v4(203, 0, 113, 10, 51000);
        // Long-term dance: unsigned Allocate -> 401 challenge -> signed
        // re-issue -> signed success (an unsigned success is discarded per
        // RFC 8489 §9.2.5).
        byoio::crypto::OpenSSLCrypto crypto;
        {
            byoio::turn::TurnMessage challenge;
            challenge.method = byoio::turn::kMethodAllocate;
            challenge.cls = byoio::stun::MsgClass::Error;
            challenge.txn_id = txn;
            challenge.attrs.push_back(shared_attr(
                byoio::stun::kAttrErrorCode,
                byoio::stun::AttrValue{byoio::stun::ErrorCode{401, "Unauthenticated"}}));
            challenge.attrs.push_back(
                shared_attr(byoio::stun::kAttrRealm,
                            byoio::stun::AttrValue{byoio::stun::TextAttr{"example.org"}}));
            challenge.attrs.push_back(shared_attr(
                byoio::stun::kAttrNonce, byoio::stun::AttrValue{byoio::stun::TextAttr{"nonce-1"}}));
            CHECK(g.handle_read(
                GatherInboundDatagram{iface, turn_server, unwrap(byoio::turn::encode(challenge))}));
        }
        auto reissued = g.poll_write();
        REQUIRE(reissued.has_value());
        auto ok = make_alloc_success(turn_txn_of(to_span(reissued->bytes)), relayed, srflx, 600);
        const auto key = byoio::stun::long_term_key_md5("alice", "example.org", "secret", crypto);
        REQUIRE(byoio::stun::add_message_integrity(ok, to_span(key), crypto));
        CHECK(g.handle_read(GatherInboundDatagram{iface, turn_server, std::move(ok)}));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev->candidate.type == CandidateType::Relay);
        CHECK(ev->candidate.address == relayed);
        CHECK(ev->candidate.base == relayed);
        IceAgentConfig agent_config;
        agent_config.local = {"local", "local-password"};
        agent_config.remote = {"remote", "remote-password"};
        IceAgent<> agent(agent_config);
        REQUIRE(agent.handle_write(add_local_candidate(gathered_host->candidate)));
        REQUIRE(agent.handle_write(add_local_candidate(ev->candidate)));
        Candidate remote = gathered_host->candidate;
        remote.address = v4(203, 0, 113, 20, 6000);
        remote.base = remote.address;
        REQUIRE(agent.handle_write(add_remote_candidate(remote)));
        REQUIRE(agent.handle_write(start_ice_checks()));
        REQUIRE(agent.checklist().pairs().size() == 2);
        bool has_relay = false;
        for (const auto& pair : agent.checklist().pairs())
            has_relay |= pair.local.type == CandidateType::Relay;
        CHECK(has_relay);

        REQUIRE(ev->candidate.related_address.has_value());
        CHECK(*ev->candidate.related_address == srflx);

        auto complete = g.poll_read();
        REQUIRE(complete.has_value());
        CHECK(complete->kind == GatheredCandidate::Kind::Complete);
    }

    TEST_CASE("an Allocate error yields no relay candidate but still signals Complete") {
        const auto iface = v4(10, 0, 0, 5, 5000);
        const auto turn_server = v4(198, 51, 100, 2, 3478);
        GatherConfig cfg;
        cfg.turn_servers = {TurnServerConfig{turn_server, "alice", "secret"}};
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{iface}})));
        (void)g.poll_read();  // host candidate

        auto out = g.poll_write();
        REQUIRE(out.has_value());
        const auto txn = turn_txn_of(to_span(out->bytes));
        CHECK(g.handle_read(GatherInboundDatagram{
            iface, turn_server, make_alloc_error(txn, 486, "Allocation Quota Reached")}));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Complete);
    }
}

TEST_SUITE("CandidateGatherer mDNS opt-in (M11c)") {
    TEST_CASE("a host candidate gets an mdns_name and a RegisterMdnsName request when mdns=true") {
        GatherConfig cfg;
        cfg.mdns = true;
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        auto enum_req = g.poll_event();
        REQUIRE(enum_req.has_value());
        CHECK(enum_req->kind == GatherRequest::Kind::EnumerateInterfaces);

        const auto addr = v4(10, 0, 0, 5, 5000);
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{addr}})));

        auto reg_req = g.poll_event();
        REQUIRE(reg_req.has_value());

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Candidate);
        REQUIRE(ev->candidate.mdns_name.has_value());
        CHECK(*ev->candidate.mdns_name == reg_req->mdns_name);
        // The real address is still tracked locally for pairing purposes.
        CHECK(ev->candidate.address == addr);
        CHECK(ev->candidate.base == addr);
    }

    TEST_CASE("without mdns=true, no RegisterMdnsName request is ever emitted") {
        CandidateGatherer<> g;
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{v4(10, 0, 0, 5, 5000)}})));

        CHECK(!g.poll_event().has_value());
        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(!ev->candidate.mdns_name.has_value());
    }

    TEST_CASE("two interfaces get distinct mdns names") {
        GatherConfig cfg;
        cfg.mdns = true;
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces(
            {InterfaceAddress{v4(10, 0, 0, 5, 5000)}, InterfaceAddress{v4(10, 0, 0, 6, 5000)}})));

        auto reg1 = g.poll_event();
        auto reg2 = g.poll_event();
        REQUIRE(reg1.has_value());
        REQUIRE(reg2.has_value());
        CHECK(reg1->kind == GatherRequest::Kind::RegisterMdnsName);
        CHECK(reg2->kind == GatherRequest::Kind::RegisterMdnsName);
        CHECK(reg1->mdns_name != reg2->mdns_name);
    }
}

TEST_SUITE("CandidateGatherer server-reflexive/relay slow-server interplay") {
    TEST_CASE("a slow TURN server doesn't block a STUN server's srflx candidate") {
        const auto iface = v4(10, 0, 0, 5, 5000);
        const auto stun_server = v4(198, 51, 100, 1, 3478);
        const auto turn_server = v4(198, 51, 100, 2, 3478);
        GatherConfig cfg;
        cfg.stun_servers = {StunServerConfig{stun_server}};
        cfg.turn_servers = {TurnServerConfig{turn_server, "alice", "secret"}};
        CandidateGatherer<> g{cfg};
        CHECK(g.handle_write(start_gathering()));
        (void)g.poll_event();
        CHECK(g.handle_write(supply_interfaces({InterfaceAddress{iface}})));
        (void)g.poll_read();  // host candidate

        // Two outbound datagrams: one Binding (to stun_server), one Allocate
        // (to turn_server); resolve only the STUN one.
        std::optional<Bytes> stun_bytes;
        std::optional<Bytes> turn_bytes;
        while (auto out = g.poll_write()) {
            if (out->to == stun_server) {
                stun_bytes = out->bytes;
            } else if (out->to == turn_server) {
                turn_bytes = out->bytes;
            }
        }
        REQUIRE(stun_bytes.has_value());
        REQUIRE(turn_bytes.has_value());

        const auto srflx_addr = v4(203, 0, 113, 9, 40000);
        CHECK(g.handle_read(GatherInboundDatagram{
            iface, stun_server,
            make_binding_success(stun_txn_of(to_span(*stun_bytes)), srflx_addr)}));

        auto ev = g.poll_read();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == GatheredCandidate::Kind::Candidate);
        CHECK(ev->candidate.type == CandidateType::ServerReflexive);
        // Not Complete yet: the TURN allocation is still outstanding.
        CHECK(!g.poll_read().has_value());
    }
}

TEST_CASE("a srflx candidate equal to the interface address is not emitted (RFC 8445 §5.1.3)") {
    const auto iface = v4(10, 0, 0, 5, 5000);
    const auto stun_server = v4(198, 51, 100, 1, 3478);
    GatherConfig cfg;
    cfg.stun_servers = {StunServerConfig{stun_server}};
    CandidateGatherer<> g{cfg};
    CHECK(g.handle_write(start_gathering()));
    (void)g.poll_event();
    CHECK(g.handle_write(supply_interfaces({InterfaceAddress{iface}})));
    (void)g.poll_read();  // host candidate

    auto out = g.poll_write();
    REQUIRE(out.has_value());
    // No NAT: the mapping equals the interface address. RFC 8445 §5.1.3:
    // redundant with the host candidate -- the gatherer must not signal it.
    CHECK(g.handle_read(GatherInboundDatagram{
        iface, stun_server, make_binding_success(stun_txn_of(to_span(out->bytes)), iface)}));
    const auto ev = g.poll_read();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == GatheredCandidate::Kind::Complete);  // no srflx Candidate in between
}

TEST_CASE("STUN and TURN on one shared endpoint both gather (coturn-style)") {
    const auto iface = v4(10, 0, 0, 5, 5000);
    const auto shared = v4(198, 51, 100, 2, 3478);
    GatherConfig cfg;
    cfg.stun_servers = {StunServerConfig{shared}};
    cfg.turn_servers = {TurnServerConfig{shared, "alice", "secret"}};
    CandidateGatherer<> gath{cfg};
    CHECK(gath.handle_write(start_gathering()));
    (void)gath.poll_event();
    CHECK(gath.handle_write(supply_interfaces({InterfaceAddress{iface}})));
    (void)gath.poll_read();  // host candidate

    // Both a Binding request and an Allocate go to the same endpoint.
    std::optional<Bytes> stun_req, turn_req;
    while (auto out = gath.poll_write()) {
        if (byoio::stun::decode(to_span(out->bytes)).value().method ==
            byoio::stun::kMethodBinding) {
            stun_req = out->bytes;
        } else {
            turn_req = out->bytes;
        }
    }
    REQUIRE(stun_req.has_value());
    REQUIRE(turn_req.has_value());

    // Regression: routing was first-match-return, so the STUN transaction
    // swallowed every datagram from the shared endpoint and TURN gathering
    // starved.
    const auto srflx_addr = v4(203, 0, 113, 9, 40000);
    CHECK(gath.handle_read(GatherInboundDatagram{
        iface, shared, make_binding_success(stun_txn_of(to_span(*stun_req)), srflx_addr)}));
    auto ev = gath.poll_read();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == GatheredCandidate::Kind::Candidate);
    CHECK(ev->candidate.type == CandidateType::ServerReflexive);

    // Full 401 dance for the TURN allocation on the same endpoint.
    byoio::crypto::OpenSSLCrypto crypto;
    {
        byoio::turn::TurnMessage challenge;
        challenge.method = byoio::turn::kMethodAllocate;
        challenge.cls = byoio::stun::MsgClass::Error;
        challenge.txn_id = turn_txn_of(to_span(*turn_req));
        challenge.attrs.push_back(
            shared_attr(byoio::stun::kAttrErrorCode,
                        byoio::stun::AttrValue{byoio::stun::ErrorCode{401, "Unauthenticated"}}));
        challenge.attrs.push_back(shared_attr(
            byoio::stun::kAttrRealm, byoio::stun::AttrValue{byoio::stun::TextAttr{"example.org"}}));
        challenge.attrs.push_back(shared_attr(
            byoio::stun::kAttrNonce, byoio::stun::AttrValue{byoio::stun::TextAttr{"nonce-1"}}));
        CHECK(gath.handle_read(
            GatherInboundDatagram{iface, shared, byoio::turn::encode(challenge).value()}));
    }
    auto reissued = gath.poll_write();
    REQUIRE(reissued.has_value());
    const auto relayed = v4(203, 0, 113, 20, 50000);
    auto ok = make_alloc_success(turn_txn_of(to_span(reissued->bytes)), relayed, srflx_addr, 600);
    const auto key = byoio::stun::long_term_key_md5("alice", "example.org", "secret", crypto);
    REQUIRE(byoio::stun::add_message_integrity(ok, to_span(key), crypto));
    CHECK(gath.handle_read(GatherInboundDatagram{iface, shared, std::move(ok)}));
    ev = gath.poll_read();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == GatheredCandidate::Kind::Candidate);
    CHECK(ev->candidate.type == CandidateType::Relay);
}

// P3-1 (v0.6.0 review): releasing a TURN allocation still in flight handed
// out an allocating client and shrank the bookkeeping so completion could
// be signaled over a slot that never resolved (false Complete). The
// release must be refused until that (interface, server) slot finished.
TEST_CASE("an in-flight TURN allocation is not released and blocks completion") {
    const auto iface = v4(10, 0, 0, 5, 5000);
    const auto server = v4(198, 51, 100, 2, 3478);
    GatherConfig cfg;
    cfg.turn_servers = {TurnServerConfig{server, "alice", "secret"}};
    CandidateGatherer<> gath{cfg};
    CHECK(gath.handle_write(start_gathering()));
    (void)gath.poll_event();
    CHECK(gath.handle_write(supply_interfaces({InterfaceAddress{iface}})));

    std::optional<Bytes> turn_req;
    while (auto out = gath.poll_write()) turn_req = out->bytes;
    REQUIRE(turn_req.has_value());

    // Allocate in flight: no release, no Complete.
    CHECK(!gath.release_turn_client(0, 0).has_value());
    while (auto e = gath.poll_read()) {
        CHECK(e->kind != GatheredCandidate::Kind::Complete);
    }

    // Full 401 dance; only then does the slot finish.
    byoio::crypto::OpenSSLCrypto crypto;
    {
        byoio::turn::TurnMessage challenge;
        challenge.method = byoio::turn::kMethodAllocate;
        challenge.cls = byoio::stun::MsgClass::Error;
        challenge.txn_id = turn_txn_of(to_span(*turn_req));
        challenge.attrs.push_back(
            shared_attr(byoio::stun::kAttrErrorCode,
                        byoio::stun::AttrValue{byoio::stun::ErrorCode{401, "Unauthenticated"}}));
        challenge.attrs.push_back(shared_attr(
            byoio::stun::kAttrRealm, byoio::stun::AttrValue{byoio::stun::TextAttr{"example.org"}}));
        challenge.attrs.push_back(shared_attr(
            byoio::stun::kAttrNonce, byoio::stun::AttrValue{byoio::stun::TextAttr{"nonce-1"}}));
        CHECK(gath.handle_read(
            GatherInboundDatagram{iface, server, byoio::turn::encode(challenge).value()}));
    }
    auto reissued = gath.poll_write();
    REQUIRE(reissued.has_value());
    auto ok = make_alloc_success(turn_txn_of(to_span(reissued->bytes)), v4(203, 0, 113, 20, 50000),
                                 {}, 600);
    const auto key = byoio::stun::long_term_key_md5("alice", "example.org", "secret", crypto);
    REQUIRE(byoio::stun::add_message_integrity(ok, to_span(key), crypto));
    CHECK(gath.handle_read(GatherInboundDatagram{iface, server, std::move(ok)}));

    bool saw_relay = false, saw_complete = false;
    while (auto e = gath.poll_read()) {
        saw_relay |= e->kind == GatheredCandidate::Kind::Candidate &&
                     e->candidate.type == CandidateType::Relay;
        saw_complete |= e->kind == GatheredCandidate::Kind::Complete;
    }
    CHECK(saw_relay);
    CHECK(saw_complete);

    // Finished slot: the handoff works now.
    CHECK(gath.release_turn_client(0, 0).has_value());
    CHECK(!gath.release_turn_client(0, 0).has_value());  // already moved
}

TEST_CASE("cancel() flushes queued candidates, requests and datagrams") {
    const auto iface = v4(10, 0, 0, 5, 5000);
    const auto stun_server = v4(198, 51, 100, 1, 3478);
    GatherConfig cfg;
    cfg.stun_servers = {StunServerConfig{stun_server}};
    CandidateGatherer<> gath{cfg};
    CHECK(gath.handle_write(start_gathering()));
    (void)gath.poll_event();  // consume the EnumerateInterfaces request
    CHECK(gath.handle_write(supply_interfaces({InterfaceAddress{iface}})));
    // Host candidate + Binding request are queued but not yet consumed.
    CHECK(gath.handle_write(cancel_gathering()));
    CHECK(!gath.poll_read().has_value());
    CHECK(!gath.poll_write().has_value());
    CHECK(!gath.poll_event().has_value());
}

// v0.6 value clocks: moving a CandidateGatherer must be safe. The v0.4/v0.5
// design handed &gather_now_ to the embedded STUN/TURN machines; moving the
// gatherer left them pointing into the dead original (ASan heap-use-after-
// free on the first 401-driven reissue).
TEST_CASE("a moved CandidateGatherer stays functional (no dangling clock)") {
    const auto iface = v4(10, 0, 0, 5, 5000);
    const auto stun_server = v4(198, 51, 100, 1, 3478);
    GatherConfig cfg;
    cfg.stun_servers = {StunServerConfig{stun_server}};
    CandidateGatherer<> moved{[&] {
        CandidateGatherer<> original{cfg};
        CHECK(original.handle_write(start_gathering()));
        (void)original.poll_event();
        CHECK(original.handle_write(supply_interfaces({InterfaceAddress{iface}})));
        (void)original.poll_read();  // host candidate
        // Move-construct; `original` is destroyed at this scope's exit while
        // the moved-to object must stay fully functional.
        return CandidateGatherer<>{std::move(original)};
    }()};

    auto out = moved.poll_write();
    REQUIRE(out.has_value());
    const auto srflx_addr = v4(203, 0, 113, 9, 40000);
    CHECK(moved.handle_read(GatherInboundDatagram{
        iface, stun_server, make_binding_success(stun_txn_of(to_span(out->bytes)), srflx_addr)}));
    auto ev = moved.poll_read();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == GatheredCandidate::Kind::Candidate);
    CHECK(ev->candidate.type == CandidateType::ServerReflexive);
}

// P1-3: the gatherer's clock is seeded at construction, so the first
// retransmission deadline is in the future, not the epoch (one early
// duplicate request, or an instant give-up under max_total_time).
TEST_CASE("gatherer requests are armed on the construction-time clock") {
    const auto iface = v4(10, 0, 0, 5, 5000);
    const auto stun_server = v4(198, 51, 100, 1, 3478);
    GatherConfig cfg;
    cfg.stun_servers = {StunServerConfig{stun_server}};
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::seconds(1)};
    CandidateGatherer<> gath{cfg};
    const auto construction = byoio::stun::Clock::now();
    CHECK(gath.handle_write(start_gathering()));
    (void)gath.poll_event();
    CHECK(gath.handle_write(supply_interfaces({InterfaceAddress{iface}})));
    (void)gath.poll_read();

    // The first retransmission sits ~one RTO after arming (which happened
    // at/after construction), not at the epoch.
    auto out = gath.poll_write();
    REQUIRE(out.has_value());
    const auto deadline = gath.poll_timeout();
    REQUIRE(deadline.has_value());
    CHECK(*deadline >= construction);
}

// P1-2 (v0.7.0 review): a virtual-clock gatherer must run entirely on the
// adapter's clock. The v0.7.0 SuppliedInterfaces handler read Clock::now()
// directly, silently switching a virtual-time session into the real clock
// domain -- deadlines landed far in the virtual past/future and virtual
// timeout drives never retransmitted or terminated.
TEST_CASE("a virtual-clock gatherer runs entirely on the adapter's clock") {
    const auto iface = v4(10, 0, 0, 5, 5000);
    const auto stun_server = v4(198, 51, 100, 1, 3478);
    GatherConfig cfg;
    cfg.stun_servers = {StunServerConfig{stun_server}};
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(100),
                                 .max_total_time = std::chrono::milliseconds(1000)};
    CandidateGatherer<> gath{cfg};
    // Anchor the virtual clock well away from the real one.
    const auto virt = byoio::stun::Clock::now() + std::chrono::hours(1);

    gath.set_now(virt);
    CHECK(gath.handle_write(start_gathering()));
    (void)gath.poll_event();
    gath.set_now(virt + std::chrono::milliseconds(700));  // slow enumeration
    CHECK(gath.handle_write(supply_interfaces({InterfaceAddress{iface}})));
    (void)gath.poll_read();  // host candidate

    auto out = gath.poll_write();
    REQUIRE(out.has_value());
    const auto deadline = gath.poll_timeout();
    REQUIRE(deadline.has_value());
    CHECK(*deadline >= virt + std::chrono::milliseconds(700));  // armed from arrival
    CHECK(*deadline < virt + std::chrono::seconds(2));          // not the real clock domain

    // Virtual drives alone retransmit and terminate (STUN give-up -> the
    // srflx slot finishes -> Complete) with no real-time sleep.
    auto now = virt + std::chrono::milliseconds(700);
    while (now < virt + std::chrono::seconds(3)) {
        now += std::chrono::milliseconds(50);
        gath.set_now(now);
        (void)gath.handle_timeout(now);
    }
    bool complete = false;
    while (auto e = gath.poll_read()) {
        complete |= e->kind == GatheredCandidate::Kind::Complete;
    }
    CHECK(complete);
}

// P1-2 (v0.7.0 review): a delayed TURN challenge response must arm its
// reissue from arrival time. The embedded TurnClient kept the creation-time
// clock, so a 401 arriving 700 ms in armed an already-overdue retry.
TEST_CASE("a delayed TURN challenge re-arms from arrival time under virtual time") {
    const auto iface = v4(10, 0, 0, 5, 5000);
    const auto server = v4(198, 51, 100, 2, 3478);
    GatherConfig cfg;
    cfg.turn_servers = {TurnServerConfig{server, "alice", "secret"}};
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(500)};
    CandidateGatherer<> gath{cfg};
    const auto virt = byoio::stun::Clock::now() + std::chrono::hours(2);

    gath.set_now(virt);
    CHECK(gath.handle_write(start_gathering()));
    (void)gath.poll_event();
    CHECK(gath.handle_write(supply_interfaces({InterfaceAddress{iface}})));

    std::optional<Bytes> turn_req;
    while (auto o = gath.poll_write()) turn_req = o->bytes;
    REQUIRE(turn_req.has_value());

    // The 401 arrives 700 ms after the Allocate was sent.
    const auto arrival = virt + std::chrono::milliseconds(700);
    gath.set_now(arrival);
    byoio::turn::TurnMessage challenge;
    challenge.method = byoio::turn::kMethodAllocate;
    challenge.cls = byoio::stun::MsgClass::Error;
    challenge.txn_id = turn_txn_of(to_span(*turn_req));
    challenge.attrs.push_back(
        shared_attr(byoio::stun::kAttrErrorCode,
                    byoio::stun::AttrValue{byoio::stun::ErrorCode{401, "Unauthenticated"}}));
    challenge.attrs.push_back(shared_attr(
        byoio::stun::kAttrRealm, byoio::stun::AttrValue{byoio::stun::TextAttr{"example.org"}}));
    challenge.attrs.push_back(shared_attr(
        byoio::stun::kAttrNonce, byoio::stun::AttrValue{byoio::stun::TextAttr{"nonce-1"}}));
    CHECK(gath.handle_read(
        GatherInboundDatagram{iface, server, byoio::turn::encode(challenge).value()}));

    auto reissued = gath.poll_write();
    REQUIRE(reissued.has_value());
    const auto deadline = gath.poll_timeout();
    REQUIRE(deadline.has_value());
    // The retransmission deadline counts from the challenge's arrival, not
    // from the original Allocate's send time.
    CHECK(*deadline >= arrival + std::chrono::milliseconds(400));
}

// P1-2 (v0.7.0 review): two gatherers on two different virtual clocks must
// not interfere (guards the pre-v0.6 static-clock regression class).
TEST_CASE("two gatherers keep independent clocks") {
    const auto iface = v4(10, 0, 0, 5, 5000);
    const auto stun_server = v4(198, 51, 100, 1, 3478);
    GatherConfig cfg;
    cfg.stun_servers = {StunServerConfig{stun_server}};
    cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(100)};
    CandidateGatherer<> a{cfg}, b{cfg};
    const auto base = byoio::stun::Clock::now();
    const auto t_a = base + std::chrono::hours(1);
    const auto t_b = base - std::chrono::hours(1);

    for (auto& [g, t] : {std::pair{&a, t_a}, std::pair{&b, t_b}}) {
        g->set_now(t);
        CHECK(g->handle_write(start_gathering()));
        (void)g->poll_event();
        g->set_now(t);
        CHECK(g->handle_write(supply_interfaces({InterfaceAddress{iface}})));
        (void)g->poll_read();
    }
    const auto da = a.poll_timeout();
    const auto db = b.poll_timeout();
    REQUIRE(da.has_value());
    REQUIRE(db.has_value());
    CHECK(*da >= t_a);
    CHECK(*db < t_a - std::chrono::minutes(50));
}

TEST_CASE("cancel() flushes queued adapter requests (EnumerateInterfaces/mDNS)") {
    const auto stun_server = v4(198, 51, 100, 1, 3478);
    GatherConfig cfg;
    cfg.stun_servers = {StunServerConfig{stun_server}};
    CandidateGatherer<> g{cfg};
    CHECK(g.handle_write(start_gathering()));
    // The EnumerateInterfaces request is queued but not yet consumed.
    REQUIRE(g.poll_event().has_value());
    CHECK(g.handle_write(cancel_gathering()));
    CHECK(!g.poll_event().has_value());  // nothing observable after cancel
}
