// M12d: the payoff of the whole M12 effort -- CandidateGatherer + IceAgent,
// completely unmodified, driven end to end over byoio::netsim's simulated
// NAT topologies. Where M12c proved the STUN/TURN *building blocks* produce
// correct results under NAT, this file proves the full ICE state machine
// converges (or correctly fails to converge) across a matrix of NAT-traversal
// scenarios.
//
// ---- Harness shape ----
// `Peer` bundles one SimSocket + CandidateGatherer + IceAgent, mirroring
// ice_echo.cpp's per-side state but gathering real srflx/relay candidates
// via configured STUN/TURN servers first (as netsim_stun_tests.cpp and
// netsim_turn_tests.cpp already proved works correctly under NAT). A
// gathered datagram is routed to the gatherer if its sender matches a
// configured STUN/TURN server address, else to the IceAgent -- the same
// demux a real multiplexing adapter would need once gathering keeps a TURN
// allocation alive in the background while ICE checks run.
//
// ---- Relayed candidates ----
// A relay candidate's base is the relayed address itself (RFC 8445 §4,
// "Base"), for a gathered candidate as for the ones a test builds by hand.
// Only the TURN allocation can send from that address, so an adapter has to
// take every agent datagram whose `local` is the relay address to the
// `TurnClient` that owns the allocation. `byoio::ice::RelayBridge`
// (relay_bridge.hpp) is that translation, and a `CandidateGatherer` hands
// its allocation to the application through `release_turn_client()`; the
// last case in this file drives gathered candidate, handoff and bridge end
// to end. The TURN-rescue scenario predates both and does the same by
// hand: its `RelayPeer` owns a standalone `TurnClient` next to its
// `IceAgent` and moves the datagrams between them itself. The routing
// contract is in docs/conformance.md, "Relay candidate bases and adapter
// routing".
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <algorithm>
#include <chrono>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/gather.hpp"
#include "byoio/ice/relay_bridge.hpp"
#include "byoio/netsim/ice_interface_adapter.hpp"
#include "byoio/netsim/nat.hpp"
#include "byoio/netsim/network.hpp"
#include "byoio/netsim/socket.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/server.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/server.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::netsim;
using namespace byoio::ice;
using namespace byoio::stun;
using namespace byoio::turn;

namespace {

constexpr auto kStep = std::chrono::milliseconds(20);

// A tight retransmission policy for every IceAgent in this file: doomed
// pairs (e.g. a Host pair targeting an address across a NAT boundary with
// no live mapping) must still fully time out before IceAgent::maybe_conclude()
// can declare Completed/Failed (active checks are drained to completion
// first -- see agent.hpp's maybe_conclude()), so a tight policy keeps every
// scenario's virtual-time deadline small without weakening what's tested.
RetxPolicy fast_retx() {
    return RetxPolicy{
        .rto = std::chrono::milliseconds(30), .max_retrans = 3, .final_wait_multiplier = 1.0};
}

// A relay round trip costs several hops' worth of "schedule now, deliver on
// the next advance()" latency (client -> server -> peer's relay socket ->
// peer's client, and back), typically ~120-200ms of virtual time even with
// zero configured link latency. RFC 8445 §7.3.1.4 has the *receiving* side
// re-trigger a pair whenever another copy of a peer's request arrives for
// it, so on a path slower than the pacing interval a pair's in-flight check
// is replaced, at every Ta tick, before any response can land. That used
// to starve the pair forever: the re-trigger discarded the in-flight check
// and its response with it. IceAgent now retires a superseded check instead
// (retired_checks_; see kRelayTa below), so the re-trigger is harmless.
//
// relay_retx() dates from before that fix and is kept as it was: an RTO
// near one round trip means a relayed check is rarely retransmitted, and
// every retransmitted copy re-triggers the peer's check. It is not needed
// for convergence -- with fast_retx()'s values (30ms, 3 retransmissions)
// the TURN-rescue scenario below passes as well (every case in this file
// did, checked 2026-12-07).
RetxPolicy relay_retx() {
    return RetxPolicy{
        .rto = std::chrono::milliseconds(200), .max_retrans = 5, .final_wait_multiplier = 1.0};
}
// Default pacing: RFC 8445 §7.3.1.4's retire-but-still-answer semantics (see
// IceAgent's retired_checks_) make repeated triggers on the slow relay path
// safe, so the old 1s-workaround pacing is no longer needed.
constexpr auto kRelayTa = std::chrono::milliseconds(50);

SegmentId make_public(SimNetwork& net) {
    return net.add_segment("public", Ipv4{{203, 0, 113, 0}});
}

// ---- STUN server helper ----
struct StunServer {
    SimSocket sock;
    StunServerAgent<> agent;
    TransportAddress addr;

    StunServer(SimNetwork& net, SegmentId seg) : sock(net, seg) { addr = sock.bind(); }

    void tick() {
        while (auto pkt = sock.recvfrom()) {
            (void)agent.handle_read({pkt->first, std::move(pkt->second)});
        }
        while (auto out = agent.poll_write()) sock.sendto(out->to, to_span(out->bytes));
    }
};

// ---- TURN server helper (mirrors netsim_turn_tests.cpp's SimRelayAdapter) ----
class LoopbackCreds : public CredentialPolicy {
public:
    LoopbackCreds(std::string user, std::string realm, std::string pass)
        : user_(std::move(user)), realm_(std::move(realm)), pass_(std::move(pass)) {}
    [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view username,
                                                     std::string_view realm) const override {
        if (username == user_ && realm == realm_)
            return long_term_key_md5(user_, realm_, pass_, crypto_);
        return std::nullopt;
    }

private:
    std::string user_, realm_, pass_;
    byoio::crypto::OpenSSLCrypto crypto_{};
};

class SimRelayAdapter {
public:
    explicit SimRelayAdapter(SimNetwork& net, SegmentId relay_segment)
        : net_(net), relay_segment_(relay_segment) {}

    void execute(TurnServerAgent<>& agent, const ServerAction& a) {
        switch (a.kind) {
            case ServerAction::Kind::AllocateRelaySocket: {
                SimSocket sock{net_, relay_segment_};
                const TransportAddress relayed = sock.bind();
                relays_.emplace(relayed, std::move(sock));
                TurnServerEvent ev{};
                ev.kind = TurnServerEvent::Kind::RelaySocketBound;
                ev.client = a.client;
                ev.relayed = relayed;
                ev.operation = a.operation;
                (void)agent.handle_event(ev);
                break;
            }
            case ServerAction::Kind::FreeRelaySocket:
                relays_.erase(a.relayed);
                break;
            case ServerAction::Kind::SendToPeer: {
                auto it = relays_.find(a.relayed);
                if (it != relays_.end()) it->second.sendto(a.peer, to_span(a.data));
                break;
            }
            case ServerAction::Kind::InstallPermission:
            case ServerAction::Kind::RemovePermission:
            case ServerAction::Kind::BindChannel:
            case ServerAction::Kind::RefreshAllocation:
            case ServerAction::Kind::AllocationExpired:
                break;
        }
    }

    void drain_peers(TurnServerAgent<>& agent) {
        for (auto& [relayed, sock] : relays_) {
            while (auto pkt = sock.recvfrom()) {
                TurnServerEvent ev{};
                ev.kind = TurnServerEvent::Kind::PeerDatagram;
                ev.relayed = relayed;
                ev.peer = pkt->first;
                ev.data = std::move(pkt->second);
                (void)agent.handle_event(ev);
            }
        }
    }

private:
    SimNetwork& net_;
    SegmentId relay_segment_;
    std::map<TransportAddress, SimSocket> relays_;
};

struct TurnServer {
    LoopbackCreds creds;
    SimSocket sock;
    TurnServerAgent<> agent;
    SimRelayAdapter relay;
    TransportAddress addr;

    TurnServer(SimNetwork& net, SegmentId seg, std::string user = "alice",
               std::string realm = "example.org", std::string pass = "secret")
        : creds(std::move(user), std::move(realm), std::move(pass)),
          sock(net, seg),
          agent(&creds),
          relay(net, seg) {
        addr = sock.bind();
    }

    void tick(TimePoint now) {
        agent.set_now(now);
        while (auto pkt = sock.recvfrom()) {
            (void)agent.handle_read({pkt->first, std::move(pkt->second)});
        }
        relay.drain_peers(agent);
        (void)agent.handle_timeout(now);
        while (auto a = agent.poll_read()) relay.execute(agent, *a);
        while (auto out = agent.poll_write()) sock.sendto(out->to, to_span(out->bytes));
    }
};

// ---- A gathering + ICE-checking peer (host/srflx/relay-via-CandidateGatherer) ----
struct Peer {
    SimSocket sock;
    CandidateGatherer<> gatherer;
    IceAgent<> agent;
    std::vector<Candidate> candidates;
    std::vector<IceAgentEvent> events;
    std::vector<TransportAddress> server_addrs;  // for inbound demux during/after gathering
    TransportAddress local_addr;
    bool gather_done = false;
    bool completed = false;
    bool failed = false;

    Peer(SimNetwork& net, SegmentId seg, GatherConfig gcfg, IceAgentConfig icfg)
        : sock(net, seg), gatherer(gcfg), agent(std::move(icfg)) {
        for (auto& s : gcfg.stun_servers) server_addrs.push_back(s.address);
        for (auto& s : gcfg.turn_servers) server_addrs.push_back(s.address);
        local_addr = sock.bind();
    }

    void start_gathering(TimePoint now) {
        gatherer.set_now(now);  // arm from the virtual clock, not the seed
        (void)gatherer.handle_write(byoio::ice::start_gathering());
        (void)gatherer.poll_event();  // EnumerateInterfacesRequest
        // Real SimInterfaceEnumerator + the netsim/ice adapter, exercising the
        // actual advertised integration instead of hand-building the interface
        // list -- see include/byoio/netsim/ice_interface_adapter.hpp.
        SimInterfaceEnumerator sim_enumerator{{byoio::netsim::InterfaceAddress{local_addr}}};
        IceInterfaceEnumeratorAdapter adapter{std::move(sim_enumerator)};
        auto ifaces = adapter.enumerate();
        REQUIRE(ifaces.has_value());
        gatherer.set_now(now);
        (void)gatherer.handle_write(byoio::ice::supply_interfaces(ifaces.value()));
        drain_gather();
    }

    void drain_gather() {
        while (auto out = gatherer.poll_write()) sock.sendto(out->to, to_span(out->bytes));
        while (auto ev = gatherer.poll_read()) {
            if (ev->kind == GatheredCandidate::Kind::Candidate) {
                candidates.push_back(ev->candidate);
            } else {
                gather_done = true;
            }
        }
    }

    void tick_gather(TimePoint now) {
        if (gather_done) return;
        (void)gatherer.handle_timeout(now);
        drain_gather();
    }

    void tick_ice(TimePoint now) {
        (void)agent.handle_timeout(now);
        while (auto out = agent.poll_write()) sock.sendto(out->to, to_span(out->bytes));
        while (auto ev = agent.poll_read()) {
            events.push_back(*ev);
            if (ev->kind == IceAgentEvent::Kind::Completed) completed = true;
            if (ev->kind == IceAgentEvent::Kind::Failed) failed = true;
        }
    }

    void drain_socket(TimePoint now) {
        while (auto pkt = sock.recvfrom()) {
            const bool from_server = std::find(server_addrs.begin(), server_addrs.end(),
                                               pkt->first) != server_addrs.end();
            if (from_server) {
                // Clock contract: a challenge response re-arms the TURN
                // transaction from arrival time.
                gatherer.set_now(now);
                (void)gatherer.handle_read(
                    GatherInboundDatagram{local_addr, pkt->first, std::move(pkt->second)});
                drain_gather();
            } else {
                agent.set_now(now);
                (void)agent.handle_read(
                    IceInboundDatagram{local_addr, pkt->first, std::move(pkt->second)});
            }
        }
    }

    [[nodiscard]] const Candidate* find(CandidateType t) const {
        for (auto& c : candidates) {
            if (c.type == t) return &c;
        }
        return nullptr;
    }
};

void run_gathering(SimNetwork& net, std::vector<Peer*> peers, std::vector<StunServer*> stuns,
                   std::vector<TurnServer*> turns, TimePoint deadline) {
    for (auto* p : peers) p->start_gathering(net.now());
    auto all_done = [&] {
        return std::all_of(peers.begin(), peers.end(), [](Peer* p) { return p->gather_done; });
    };
    while (!all_done() && net.now() < deadline) {
        net.advance(kStep);
        for (auto* s : stuns) s->tick();
        for (auto* t : turns) t->tick(net.now());
        for (auto* p : peers) {
            p->tick_gather(net.now());
            p->drain_socket(net.now());
        }
    }
}

// Exchanges gathered candidates and starts both agents (non-trickle: every
// candidate added before Start()). `include_host` lets a test withhold Host
// candidates from the exchange (see the hairpinning test below, which needs
// a pairing that can only succeed through the NAT's own external mapping).
void start_ice(Peer& a, Peer& b, bool include_host = true) {
    auto filtered = [&](const std::vector<Candidate>& cands) {
        std::vector<Candidate> out;
        for (auto& c : cands) {
            if (!include_host && c.type == CandidateType::Host) continue;
            out.push_back(c);
        }
        return out;
    };
    const auto a_cands = filtered(a.candidates);
    const auto b_cands = filtered(b.candidates);

    for (auto& c : a_cands) (void)a.agent.handle_write(add_local_candidate(c));
    for (auto& c : b_cands) (void)a.agent.handle_write(add_remote_candidate(c));
    (void)a.agent.handle_write(start_ice_checks());
    (void)a.agent.handle_write(local_candidates_done());
    (void)a.agent.handle_write(remote_candidates_done());

    for (auto& c : b_cands) (void)b.agent.handle_write(add_local_candidate(c));
    for (auto& c : a_cands) (void)b.agent.handle_write(add_remote_candidate(c));
    (void)b.agent.handle_write(start_ice_checks());
    (void)b.agent.handle_write(local_candidates_done());
    (void)b.agent.handle_write(remote_candidates_done());
}

void run_ice(SimNetwork& net, std::vector<Peer*> peers, std::vector<StunServer*> stuns,
             std::vector<TurnServer*> turns, TimePoint deadline) {
    auto all_terminal = [&] {
        return std::all_of(peers.begin(), peers.end(),
                           [](Peer* p) { return p->completed || p->failed; });
    };
    for (auto* p : peers) p->tick_ice(net.now());
    while (!all_terminal() && net.now() < deadline) {
        net.advance(kStep);
        for (auto* s : stuns) s->tick();
        for (auto* t : turns) t->tick(net.now());
        for (auto* p : peers) {
            p->tick_gather(net.now());
            p->drain_socket(net.now());
            p->tick_ice(net.now());
        }
    }
}

IceAgentConfig controlling_cfg() {
    IceAgentConfig cfg;
    cfg.local = {"aufrag", "apwd"};
    cfg.remote = {"bufrag", "bpwd"};
    cfg.role = IceRole::Controlling;
    cfg.tiebreaker = 0x1122334455667788ull;
    cfg.retx_policy = fast_retx();
    return cfg;
}

IceAgentConfig controlled_cfg() {
    IceAgentConfig cfg;
    cfg.local = {"bufrag", "bpwd"};
    cfg.remote = {"aufrag", "apwd"};
    cfg.role = IceRole::Controlled;
    cfg.tiebreaker = 0x8877665544332211ull;
    cfg.retx_policy = fast_retx();
    return cfg;
}

// ---- A peer that owns a standalone TurnClient next to its IceAgent and
// moves datagrams between them by hand (the file comment says how this
// relates to RelayBridge). ----
struct RelayPeer {
    SimSocket sock;
    TransportAddress server_addr;
    TurnClient<> turn;
    IceAgent<> agent;
    Candidate host_candidate;
    Candidate relay_candidate;
    bool allocated = false;
    bool completed = false;
    bool failed = false;

    RelayPeer(SimNetwork& net, SegmentId seg, TransportAddress server, std::string user,
              std::string pass, IceAgentConfig icfg)
        : sock(net, seg),
          server_addr(server),
          turn(server, TurnClient<>::Credentials{std::move(user), "", std::move(pass), ""},
               fast_retx()),
          agent(std::move(icfg)) {
        const auto local = sock.bind();
        host_candidate.type = CandidateType::Host;
        host_candidate.address = local;
        host_candidate.base = local;
        host_candidate.component = kComponentRtp;
        host_candidate.foundation = "host";
        host_candidate.priority =
            compute_priority(CandidateType::Host, kDefaultLocalPreference, kComponentRtp);
    }

    void start_allocate() {
        TurnClientCmd cmd;
        cmd.kind = TurnClientCmd::Kind::Allocate;
        (void)turn.handle_write(cmd);
        drain_turn();
    }

    void permit(const TransportAddress& peer) {
        TurnClientCmd cmd;
        cmd.kind = TurnClientCmd::Kind::CreatePermission;
        cmd.peer = peer;
        (void)turn.handle_write(cmd);
        drain_turn();
    }

    void drain_turn() {
        while (auto out = turn.poll_write()) sock.sendto(server_addr, to_span(out->bytes));
        while (auto ev = turn.poll_read()) {
            switch (ev->kind) {
                case TurnClientEvent::Kind::Allocated: {
                    relay_candidate.type = CandidateType::Relay;
                    relay_candidate.address = ev->relayed;
                    // RFC 8445 §4 ("Base"): a relay candidate is its own
                    // base -- the application sends via the relay, not via
                    // a local socket. Same as for a gathered one.
                    relay_candidate.base = ev->relayed;
                    relay_candidate.related_address = ev->srflx;
                    relay_candidate.component = kComponentRtp;
                    relay_candidate.foundation = "relay";
                    relay_candidate.priority = compute_priority(
                        CandidateType::Relay, kDefaultLocalPreference, kComponentRtp);
                    allocated = true;
                    break;
                }
                case TurnClientEvent::Kind::DataFromPeer:
                    agent.set_now(turn.now());  // peer data arrived at the TURN layer's time
                    (void)agent.handle_read(
                        IceInboundDatagram{relay_candidate.base, ev->peer, ev->data});
                    break;
                default:
                    break;
            }
        }
    }

    void tick(TimePoint now) {
        (void)turn.handle_timeout(now);
        drain_turn();
        (void)agent.handle_timeout(now);
        while (auto out = agent.poll_write()) {
            if (out->local == relay_candidate.base) {
                TurnClientCmd cmd;
                cmd.kind = TurnClientCmd::Kind::SendTo;
                cmd.peer = out->to;
                cmd.data = out->bytes;
                (void)turn.handle_write(cmd);
                drain_turn();
            } else {
                sock.sendto(out->to, to_span(out->bytes));
            }
        }
        while (auto ev = agent.poll_read()) {
            if (ev->kind == IceAgentEvent::Kind::Completed) completed = true;
            if (ev->kind == IceAgentEvent::Kind::Failed) failed = true;
        }
    }

    void drain_socket(TimePoint now) {
        while (auto pkt = sock.recvfrom()) {
            if (pkt->first == server_addr) {
                turn.set_now(now);  // clock contract: challenge reissues arm from arrival
                (void)turn.handle_read({pkt->first, std::move(pkt->second)});
                drain_turn();
            } else {
                agent.set_now(now);
                (void)agent.handle_read(
                    IceInboundDatagram{host_candidate.base, pkt->first, std::move(pkt->second)});
            }
        }
    }
};

void run_relay_allocate(SimNetwork& net, std::vector<RelayPeer*> peers, TurnServer& server,
                        TimePoint deadline) {
    for (auto* p : peers) p->start_allocate();
    auto all_allocated = [&] {
        return std::all_of(peers.begin(), peers.end(), [](RelayPeer* p) { return p->allocated; });
    };
    while (!all_allocated() && net.now() < deadline) {
        net.advance(kStep);
        server.tick(net.now());
        for (auto* p : peers) p->drain_socket(net.now());
    }
}

// Unconditionally pumps the network for `dur` of virtual time -- used to let
// a just-issued command (e.g. CreatePermission) settle when there's no
// simple boolean condition to wait on (unlike run_relay_allocate(), which
// can watch `allocated`, a CreatePermission's completion isn't tracked on
// RelayPeer, and by this point `allocated` is already true for both peers
// so reusing that loop would exit immediately without pumping at all).
void pump_relay_for(SimNetwork& net, std::vector<RelayPeer*> peers, TurnServer& server,
                    Duration dur) {
    const auto deadline = net.now() + dur;
    while (net.now() < deadline) {
        net.advance(kStep);
        server.tick(net.now());
        for (auto* p : peers) p->drain_socket(net.now());
    }
}

void run_relay_ice(SimNetwork& net, std::vector<RelayPeer*> peers, TurnServer& server,
                   TimePoint deadline) {
    auto all_terminal = [&] {
        return std::all_of(peers.begin(), peers.end(),
                           [](RelayPeer* p) { return p->completed || p->failed; });
    };
    for (auto* p : peers) p->tick(net.now());
    while (!all_terminal() && net.now() < deadline) {
        net.advance(kStep);
        server.tick(net.now());
        for (auto* p : peers) {
            p->drain_socket(net.now());
            p->tick(net.now());
        }
    }
}

}  // namespace

TEST_SUITE("ICE over SimNetwork: full NAT-traversal scenario matrix (M12d)") {
    TEST_CASE("no-NAT control: both peers on the public segment complete via host candidates") {
        SimNetwork net;
        const SegmentId pub = make_public(net);

        Peer alice{net, pub, GatherConfig{}, controlling_cfg()};
        Peer bob{net, pub, GatherConfig{}, controlled_cfg()};
        run_gathering(net, {&alice, &bob}, {}, {}, net.now() + std::chrono::seconds(5));
        REQUIRE(alice.gather_done);
        REQUIRE(bob.gather_done);

        start_ice(alice, bob);
        run_ice(net, {&alice, &bob}, {}, {}, net.now() + std::chrono::seconds(10));

        REQUIRE(alice.completed);
        REQUIRE(bob.completed);
        CHECK_FALSE(alice.failed);
        CHECK_FALSE(bob.failed);
    }

    TEST_CASE("Full Cone client reaches a public peer via its server-reflexive candidate") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("alice-lan", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(lan, pub, NatPresets::full_cone());

        StunServer stun{net, pub};

        GatherConfig alice_cfg;
        alice_cfg.stun_servers.push_back({stun.addr});
        Peer alice{net, lan, alice_cfg, controlling_cfg()};
        Peer bob{net, pub, GatherConfig{}, controlled_cfg()};

        run_gathering(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(5));
        REQUIRE(alice.find(CandidateType::ServerReflexive) != nullptr);

        start_ice(alice, bob);
        run_ice(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(10));

        REQUIRE(alice.completed);
        REQUIRE(bob.completed);
        // The nominated pair used Alice's srflx, not her unreachable private
        // host address -- Bob's view of "remote" is Alice's srflx address.
        auto alice_nominated = std::find_if(
            bob.events.begin(), bob.events.end(),
            [](const IceAgentEvent& e) { return e.kind == IceAgentEvent::Kind::Nominated; });
        REQUIRE(alice_nominated != bob.events.end());
        CHECK(alice_nominated->remote == alice.find(CandidateType::ServerReflexive)->address);
    }

    TEST_CASE("Port-Restricted Cone peer reaches a Full Cone peer (the common two-router case)") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId alice_lan = net.add_segment("alice-lan", Ipv4{{192, 168, 1, 0}});
        const SegmentId bob_lan = net.add_segment("bob-lan", Ipv4{{192, 168, 2, 0}});
        net.attach_nat(alice_lan, pub, NatPresets::port_restricted_cone());
        net.attach_nat(bob_lan, pub, NatPresets::full_cone());

        StunServer stun{net, pub};
        GatherConfig gcfg;
        gcfg.stun_servers.push_back({stun.addr});

        Peer alice{net, alice_lan, gcfg, controlling_cfg()};
        Peer bob{net, bob_lan, gcfg, controlled_cfg()};
        run_gathering(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(5));
        REQUIRE(alice.find(CandidateType::ServerReflexive) != nullptr);
        REQUIRE(bob.find(CandidateType::ServerReflexive) != nullptr);

        start_ice(alice, bob);
        run_ice(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(10));

        REQUIRE(alice.completed);
        REQUIRE(bob.completed);
    }

    // One Symmetric NAT on its own is no obstacle: the client's own check to
    // the public peer opens a mapping the peer's answer comes back through.
    // (What the peer cannot use is the srflx address the client's STUN
    // server saw: a Symmetric NAT gives every destination a mapped port of
    // its own, so checks to that address are filtered.)
    TEST_CASE(
        "a Symmetric NAT client still reaches a public peer: its own check opens the mapping") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("alice-lan", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(lan, pub, NatPresets::symmetric());

        StunServer stun{net, pub};
        GatherConfig gcfg;
        gcfg.stun_servers.push_back({stun.addr});

        Peer alice{net, lan, gcfg, controlling_cfg()};
        Peer bob{net, pub, GatherConfig{}, controlled_cfg()};
        run_gathering(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(5));
        REQUIRE(alice.find(CandidateType::ServerReflexive) != nullptr);

        start_ice(alice, bob);
        run_ice(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(10));

        REQUIRE(alice.completed);
        REQUIRE(bob.completed);
        // The address Bob nominated is neither Alice's private host address
        // nor the srflx one her STUN server saw: it is the port the NAT gave
        // to Alice's own check to Bob, which Bob learned as peer reflexive.
        const auto* srflx = alice.find(CandidateType::ServerReflexive);
        REQUIRE(srflx != nullptr);
        const auto* host = alice.find(CandidateType::Host);
        REQUIRE(host != nullptr);
        auto bob_nominated = std::find_if(
            bob.events.begin(), bob.events.end(),
            [](const IceAgentEvent& e) { return e.kind == IceAgentEvent::Kind::Nominated; });
        REQUIRE(bob_nominated != bob.events.end());
        CHECK(bob_nominated->remote != srflx->address);
        CHECK(bob_nominated->remote != host->address);
    }

    TEST_CASE(
        "both peers behind independent Symmetric NATs, no TURN: ICE MUST fail, not time out "
        "silently") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId alice_lan = net.add_segment("alice-lan", Ipv4{{192, 168, 1, 0}});
        const SegmentId bob_lan = net.add_segment("bob-lan", Ipv4{{192, 168, 2, 0}});
        net.attach_nat(alice_lan, pub, NatPresets::symmetric());
        net.attach_nat(bob_lan, pub, NatPresets::symmetric());

        StunServer stun{net, pub};
        GatherConfig gcfg;
        gcfg.stun_servers.push_back({stun.addr});

        Peer alice{net, alice_lan, gcfg, controlling_cfg()};
        Peer bob{net, bob_lan, gcfg, controlled_cfg()};
        run_gathering(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(5));
        REQUIRE(alice.find(CandidateType::ServerReflexive) != nullptr);
        REQUIRE(bob.find(CandidateType::ServerReflexive) != nullptr);

        start_ice(alice, bob);
        run_ice(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(15));

        // Each side's gathered srflx was minted for the STUN server as a
        // destination; neither side's receiving NAT ever permitted the
        // other's apparent (per-destination) address, so no pair -- Host
        // (private, unroutable) or Srflx (filtered) -- can ever succeed.
        REQUIRE(alice.failed);
        REQUIRE(bob.failed);
        CHECK_FALSE(alice.completed);
        CHECK_FALSE(bob.completed);
    }

    TEST_CASE("the same scenario, rescued by TURN: ICE MUST complete via relayed candidates") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId alice_lan = net.add_segment("alice-lan", Ipv4{{192, 168, 1, 0}});
        const SegmentId bob_lan = net.add_segment("bob-lan", Ipv4{{192, 168, 2, 0}});
        net.attach_nat(alice_lan, pub, NatPresets::symmetric());
        net.attach_nat(bob_lan, pub, NatPresets::symmetric());

        TurnServer turn_server{net, pub};

        IceAgentConfig alice_ice_cfg = controlling_cfg();
        alice_ice_cfg.retx_policy = relay_retx();
        alice_ice_cfg.ta = kRelayTa;
        IceAgentConfig bob_ice_cfg = controlled_cfg();
        bob_ice_cfg.retx_policy = relay_retx();
        bob_ice_cfg.ta = kRelayTa;
        RelayPeer alice{net, alice_lan, turn_server.addr, "alice", "secret", alice_ice_cfg};
        RelayPeer bob{net, bob_lan, turn_server.addr, "alice", "secret", bob_ice_cfg};
        run_relay_allocate(net, {&alice, &bob}, turn_server, net.now() + std::chrono::seconds(10));
        REQUIRE(alice.allocated);
        REQUIRE(bob.allocated);

        // Each side permits the other's relayed address before checks start
        // -- the TURN-side analog of exchanging candidates/signaling.
        alice.permit(bob.relay_candidate.address);
        bob.permit(alice.relay_candidate.address);
        pump_relay_for(net, {&alice, &bob}, turn_server, std::chrono::seconds(1));

        for (auto* c : {&alice.host_candidate, &alice.relay_candidate}) {
            (void)alice.agent.handle_write(add_local_candidate(*c));
        }
        for (auto* c : {&bob.host_candidate, &bob.relay_candidate}) {
            (void)alice.agent.handle_write(add_remote_candidate(*c));
        }
        (void)alice.agent.handle_write(start_ice_checks());
        (void)alice.agent.handle_write(local_candidates_done());
        (void)alice.agent.handle_write(remote_candidates_done());

        for (auto* c : {&bob.host_candidate, &bob.relay_candidate}) {
            (void)bob.agent.handle_write(add_local_candidate(*c));
        }
        for (auto* c : {&alice.host_candidate, &alice.relay_candidate}) {
            (void)bob.agent.handle_write(add_remote_candidate(*c));
        }
        (void)bob.agent.handle_write(start_ice_checks());
        (void)bob.agent.handle_write(local_candidates_done());
        (void)bob.agent.handle_write(remote_candidates_done());

        run_relay_ice(net, {&alice, &bob}, turn_server, net.now() + std::chrono::seconds(15));

        REQUIRE(alice.completed);
        REQUIRE(bob.completed);
    }

    TEST_CASE(
        "two hosts on the same LAN behind one shared NAT connect directly via host candidates") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("shared-lan", Ipv4{{192, 168, 1, 0}});
        // Even a Symmetric NAT never gets involved: same-segment delivery is
        // resolved before any NAT translation (see network.hpp's routing
        // algorithm), so host candidates should connect directly regardless
        // of how restrictive the shared NAT's uplink is configured.
        net.attach_nat(lan, pub, NatPresets::symmetric());

        Peer alice{net, lan, GatherConfig{}, controlling_cfg()};
        Peer bob{net, lan, GatherConfig{}, controlled_cfg()};
        run_gathering(net, {&alice, &bob}, {}, {}, net.now() + std::chrono::seconds(5));

        start_ice(alice, bob);
        run_ice(net, {&alice, &bob}, {}, {}, net.now() + std::chrono::seconds(10));

        REQUIRE(alice.completed);
        REQUIRE(bob.completed);
        auto nominated = std::find_if(
            alice.events.begin(), alice.events.end(),
            [](const IceAgentEvent& e) { return e.kind == IceAgentEvent::Kind::Nominated; });
        REQUIRE(nominated != alice.events.end());
        CHECK(nominated->remote == bob.find(CandidateType::Host)->address);
    }

    TEST_CASE(
        "hairpinning: two hosts behind one NAT reach each other via srflx only when hairpinning is "
        "enabled") {
        auto run_hairpin_scenario = [](bool hairpinning) {
            SimNetwork net;
            const SegmentId pub = make_public(net);
            const SegmentId lan = net.add_segment("shared-lan", Ipv4{{192, 168, 1, 0}});
            NatBoxConfig cfg = NatPresets::full_cone();
            cfg.hairpinning = hairpinning;
            net.attach_nat(lan, pub, cfg);

            StunServer stun{net, pub};
            GatherConfig gcfg;
            gcfg.stun_servers.push_back({stun.addr});

            Peer alice{net, lan, gcfg, controlling_cfg()};
            Peer bob{net, lan, gcfg, controlled_cfg()};
            run_gathering(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(5));
            REQUIRE(alice.find(CandidateType::ServerReflexive) != nullptr);
            REQUIRE(bob.find(CandidateType::ServerReflexive) != nullptr);

            // Withhold Host candidates: the only pair left is srflx<->srflx,
            // which can only ever resolve through this shared NAT's own
            // hairpinning behavior (see NatBox's class comment in nat.hpp).
            start_ice(alice, bob, /*include_host=*/false);
            run_ice(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(15));
            return std::pair{alice.completed, alice.failed};
        };

        SUBCASE("enabled: the NAT loops the srflx-addressed packet back internally") {
            auto [completed, failed] = run_hairpin_scenario(true);
            CHECK(completed);
            CHECK_FALSE(failed);
        }
        SUBCASE("disabled: srflx<->srflx is unroutable, so ICE fails") {
            auto [completed, failed] = run_hairpin_scenario(false);
            CHECK_FALSE(completed);
            CHECK(failed);
        }
    }

    TEST_CASE(
        "double-NAT / NAT444 chain: two Cone hops still converge via the doubly-translated srflx") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId mid_a = net.add_segment("alice-mid", Ipv4{{10, 0, 1, 0}});
        const SegmentId inner_a = net.add_segment("alice-inner", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(mid_a, pub, NatPresets::full_cone());
        net.attach_nat(inner_a, mid_a, NatPresets::full_cone());
        const SegmentId bob_lan = net.add_segment("bob-lan", Ipv4{{192, 168, 2, 0}});
        net.attach_nat(bob_lan, pub, NatPresets::full_cone());

        StunServer stun{net, pub};
        GatherConfig gcfg;
        gcfg.stun_servers.push_back({stun.addr});

        Peer alice{net, inner_a, gcfg, controlling_cfg()};
        Peer bob{net, bob_lan, gcfg, controlled_cfg()};
        run_gathering(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(5));
        REQUIRE(alice.find(CandidateType::ServerReflexive) != nullptr);
        REQUIRE(bob.find(CandidateType::ServerReflexive) != nullptr);
        // Alice's srflx really is on the public segment's pool -- both hops
        // were actually traversed and translated, not short-circuited.
        CHECK(net.segment_of(alice.sock.id()) == inner_a);

        start_ice(alice, bob);
        run_ice(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(10));

        REQUIRE(alice.completed);
        REQUIRE(bob.completed);
    }

    // Both sides are NAT'd on purpose: with a Symmetric NAT on one side
    // only, the client's own check to the public peer opens the mapping the
    // peer answers through ("a Symmetric NAT client still reaches a public
    // peer", above). With one on each side, each check arrives at the
    // receiver's NAT from an address its filtering has never seen -- the
    // mechanism tests/netsim_nat_tests.cpp pins down.
    TEST_CASE("double-NAT chain with a Symmetric hop, no TURN: ICE fails (both sides NAT'd)") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId mid_a = net.add_segment("alice-mid", Ipv4{{10, 0, 1, 0}});
        const SegmentId inner_a = net.add_segment("alice-inner", Ipv4{{192, 168, 1, 0}});
        net.attach_nat(mid_a, pub, NatPresets::full_cone());
        // The Symmetric hop is the one closer to the public Internet --
        // where it sits in the chain doesn't matter (translate_outbound is
        // applied hop by hop regardless), only that at least one hop on
        // each independently-NAT'd side enforces Address-and-Port-Dependent
        // filtering.
        net.attach_nat(inner_a, mid_a, NatPresets::symmetric());
        const SegmentId bob_lan = net.add_segment("bob-lan", Ipv4{{192, 168, 2, 0}});
        net.attach_nat(bob_lan, pub, NatPresets::symmetric());

        StunServer stun{net, pub};
        GatherConfig gcfg;
        gcfg.stun_servers.push_back({stun.addr});

        Peer alice{net, inner_a, gcfg, controlling_cfg()};
        Peer bob{net, bob_lan, gcfg, controlled_cfg()};
        run_gathering(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(5));
        REQUIRE(alice.find(CandidateType::ServerReflexive) != nullptr);
        REQUIRE(bob.find(CandidateType::ServerReflexive) != nullptr);

        start_ice(alice, bob);
        run_ice(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(15));

        REQUIRE(alice.failed);
        REQUIRE(bob.failed);
    }

    TEST_CASE(
        "consent freshness keeps a Cone NAT's mapping alive past its own binding timeout; "
        "without it, the mapping expires") {
        auto run_consent_scenario = [](bool consent) {
            SimNetwork net;
            const SegmentId pub = make_public(net);
            const SegmentId lan = net.add_segment("alice-lan", Ipv4{{192, 168, 1, 0}});
            NatBoxConfig nat_cfg = NatPresets::full_cone();
            nat_cfg.binding_timeout = std::chrono::seconds(1);
            net.attach_nat(lan, pub, nat_cfg);

            StunServer stun{net, pub};
            GatherConfig gcfg;
            gcfg.stun_servers.push_back({stun.addr});

            IceAgentConfig alice_cfg = controlling_cfg();
            alice_cfg.consent = consent;
            alice_cfg.consent_period = std::chrono::milliseconds(300);
            alice_cfg.consent_timeout = std::chrono::seconds(5);

            Peer alice{net, lan, gcfg, alice_cfg};
            Peer bob{net, pub, gcfg, controlled_cfg()};
            run_gathering(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(5));
            const Candidate* srflx = alice.find(CandidateType::ServerReflexive);
            REQUIRE(srflx != nullptr);
            const TransportAddress srflx_addr = srflx->address;

            start_ice(alice, bob);
            run_ice(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(10));
            REQUIRE(alice.completed);
            REQUIRE(bob.completed);

            // Keep advancing well past the NAT's 1s binding_timeout with no
            // further application traffic -- only `alice`'s own consent
            // schedule (if enabled) sends anything from here on.
            const auto deadline = net.now() + std::chrono::seconds(3);
            while (net.now() < deadline) {
                net.advance(kStep);
                stun.tick();
                alice.tick_ice(net.now());
                alice.drain_socket(net.now());
                bob.tick_ice(net.now());
                bob.drain_socket(net.now());
            }

            const NatBox* box = net.nat_box(lan);
            REQUIRE(box != nullptr);
            const bool mapping_alive = box->peek_internal(srflx_addr, net.now()).has_value();
            const bool consent_lost = std::any_of(
                alice.events.begin(), alice.events.end(),
                [](const IceAgentEvent& e) { return e.kind == IceAgentEvent::Kind::ConsentLost; });
            return std::pair{mapping_alive, consent_lost};
        };

        SUBCASE("consent enabled: periodic checks refresh the mapping, never lost") {
            auto [mapping_alive, consent_lost] = run_consent_scenario(true);
            CHECK(mapping_alive);
            CHECK_FALSE(consent_lost);
        }
        SUBCASE("consent disabled: no keepalive traffic, the mapping ages out") {
            auto [mapping_alive, consent_lost] = run_consent_scenario(false);
            CHECK_FALSE(mapping_alive);
            // ConsentLost is only ever emitted when consent is configured.
            CHECK_FALSE(consent_lost);
        }
    }

    TEST_CASE(
        "gathering produces a correct srflx candidate regardless of the NAT's port-assignment "
        "policy") {
        auto run_port_assignment_scenario = [](PortAssignment policy) {
            SimNetwork net;
            const SegmentId pub = make_public(net);
            const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
            NatBoxConfig cfg = NatPresets::full_cone();
            cfg.port_assignment = policy;
            net.attach_nat(lan, pub, cfg);

            StunServer stun{net, pub};
            GatherConfig gcfg;
            gcfg.stun_servers.push_back({stun.addr});
            Peer client{net, lan, gcfg, controlling_cfg()};
            run_gathering(net, {&client}, {&stun}, {}, net.now() + std::chrono::seconds(5));

            const Candidate* srflx = client.find(CandidateType::ServerReflexive);
            REQUIRE(srflx != nullptr);
            const NatBox* box = net.nat_box(lan);
            REQUIRE(box != nullptr);
            const auto internal = box->peek_internal(srflx->address, net.now());
            REQUIRE(internal.has_value());
            // Gathering never assumes port preservation -- it always learns
            // the real mapped port from the STUN response, so this holds
            // regardless of `policy`.
            CHECK(*internal == client.local_addr);
        };

        SUBCASE("sequential") {
            run_port_assignment_scenario(PortAssignment::NoPreservationSequential);
        }
        SUBCASE("random") {
            run_port_assignment_scenario(PortAssignment::NoPreservationRandom);
        }
        SUBCASE("preservation") {
            run_port_assignment_scenario(PortAssignment::Preservation);
        }
    }

    TEST_CASE(
        "a lossy, latent, reordering-prone Cone-NAT path still converges (RetxPolicy copes)") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId lan = net.add_segment("alice-lan", Ipv4{{192, 168, 1, 0}});
        LinkConfig impaired;
        impaired.latency = std::chrono::milliseconds(15);
        impaired.jitter = std::chrono::milliseconds(10);
        impaired.loss_probability = 0.2;
        impaired.duplication_probability = 0.1;
        net.attach_nat(lan, pub, NatPresets::full_cone(), impaired);

        StunServer stun{net, pub};
        GatherConfig gcfg;
        gcfg.stun_servers.push_back({stun.addr});
        // A slightly less aggressive retx policy than fast_retx() here: with
        // real loss in the path, a too-tight RTO/retrans budget could
        // plausibly exhaust itself on a genuinely unlucky run. max_total_time
        // keeps a hard cap while still allowing enough retransmits to ride
        // out the configured 20% loss rate.
        IceAgentConfig alice_cfg = controlling_cfg();
        alice_cfg.retx_policy = RetxPolicy{.rto = std::chrono::milliseconds(50),
                                           .max_retrans = 8,
                                           .max_total_time = std::chrono::seconds(5),
                                           .final_wait_multiplier = 1.0};
        IceAgentConfig bob_cfg = controlled_cfg();
        bob_cfg.retx_policy = alice_cfg.retx_policy;

        Peer alice{net, lan, gcfg, alice_cfg};
        Peer bob{net, pub, gcfg, bob_cfg};
        run_gathering(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(10));
        REQUIRE(alice.find(CandidateType::ServerReflexive) != nullptr);

        start_ice(alice, bob);
        run_ice(net, {&alice, &bob}, {&stun}, {}, net.now() + std::chrono::seconds(20));

        REQUIRE(alice.completed);
        REQUIRE(bob.completed);
    }
}

// The full gathered-relay pipeline: CandidateGatherer allocates the relay
// over netsim, the application takes the TurnClient through
// release_turn_client(), and RelayBridge routes agent traffic through it in
// both directions.
TEST_CASE(
    "gathered relay handoff: RelayBridge routes agent traffic through the gatherer's allocation") {
    SimNetwork net;
    const SegmentId pub = make_public(net);
    const SegmentId lan = net.add_segment("lan", Ipv4{{192, 168, 1, 0}});
    net.attach_nat(lan, pub, NatPresets::full_cone());
    TurnServer turn_server{net, pub};

    // The peer lives on the public segment.
    SimSocket peer_sock{net, pub};
    const auto peer_addr = peer_sock.bind();

    // Gather host + relay for one agent on the private LAN.
    GatherConfig gcfg;
    gcfg.turn_servers = {TurnServerConfig{turn_server.addr, "alice", "secret"}};
    CandidateGatherer<> gatherer{gcfg};
    (void)gatherer.handle_write(start_gathering());
    (void)gatherer.poll_event();
    SimSocket sock{net, lan};
    const auto local = sock.bind();
    REQUIRE(gatherer.handle_write(supply_interfaces({byoio::ice::InterfaceAddress{local}})));
    std::optional<Candidate> relay_candidate;
    bool gather_done = false;
    while (auto c = gatherer.poll_read()) {
        if (c->kind == GatheredCandidate::Kind::Candidate &&
            c->candidate.type == CandidateType::Relay) {
            relay_candidate = c->candidate;
        }
        gather_done |= c->kind == GatheredCandidate::Kind::Complete;
    }
    // Drive the 401 dance + allocation to completion.
    for (int i = 0; i < 100 && !gather_done; ++i) {
        net.advance(std::chrono::milliseconds(10));
        turn_server.tick(net.now());
        while (auto pkt = sock.recvfrom()) {
            (void)gatherer.handle_read(
                GatherInboundDatagram{local, pkt->first, std::move(pkt->second)});
        }
        (void)gatherer.handle_timeout(net.now());
        while (auto c = gatherer.poll_read()) {
            if (c->kind == GatheredCandidate::Kind::Candidate &&
                c->candidate.type == CandidateType::Relay) {
                relay_candidate = c->candidate;
            }
            gather_done |= c->kind == GatheredCandidate::Kind::Complete;
        }
        while (auto out = gatherer.poll_write()) {
            sock.sendto(out->to, to_span(out->bytes));
        }
    }
    REQUIRE(gather_done);
    REQUIRE(relay_candidate.has_value());

    // Handoff: take the allocation's TurnClient out of the gatherer.
    auto turn = gatherer.release_turn_client(0, 0);
    REQUIRE(turn.has_value());
    byoio::ice::RelayBridge bridge{relay_candidate->address};
    turn->set_now(net.now());

    // Install a permission for the peer through the taken-over client.
    TurnClientCmd perm{};
    perm.kind = TurnClientCmd::Kind::CreatePermission;
    perm.peer = peer_addr;
    REQUIRE(turn->handle_write(perm));

    // The agent's outbound datagram for the relay pair goes through the
    // bridge: relay-local -> TURN SendTo command.
    IceOutboundDatagram agent_out{
        Bytes{std::byte{0x68}, std::byte{0x65}, std::byte{0x6c}, std::byte{0x6c}, std::byte{0x6f}},
        relay_candidate->address, peer_addr};
    auto t = bridge.translate(std::move(agent_out));
    REQUIRE(!t.direct);
    REQUIRE(t.cmd.kind == TurnClientCmd::Kind::SendTo);
    REQUIRE(t.cmd.data.size() == 5);
    turn->set_now(net.now());
    REQUIRE(turn->handle_write(t.cmd));

    // Pump: client->server requests, relay delivery, peer echo, and the
    // Data indication routed back through the bridge into agent shape.
    bool peer_got_hello = false;
    std::optional<IceInboundDatagram> inbound;
    for (int i = 0; i < 100 && !inbound; ++i) {
        net.advance(std::chrono::milliseconds(10));
        turn_server.tick(net.now());
        while (auto out = turn->poll_write()) {
            sock.sendto(turn_server.addr, to_span(out->bytes));
        }
        while (auto pkt = sock.recvfrom()) {
            (void)turn->handle_read({pkt->first, std::move(pkt->second)});
        }
        while (auto pkt = peer_sock.recvfrom()) {
            if (pkt->second.size() == 5 && pkt->second[0] == std::byte{0x68}) peer_got_hello = true;
            // Echo straight back to the relayed address.
            peer_sock.sendto(relay_candidate->address, to_span(pkt->second));
        }
        turn->set_now(net.now());
        (void)turn->handle_timeout(net.now());
        while (auto ev = turn->poll_read()) {
            if (auto dg = bridge.turn_event(*ev)) inbound = std::move(dg);
        }
    }
    REQUIRE(peer_got_hello);
    REQUIRE(inbound.has_value());
    // Bridge stamps the relay base as local and the peer as the source.
    CHECK(inbound->local == relay_candidate->address);
    CHECK(inbound->from == peer_addr);
    CHECK(inbound->data.size() == 5);
    CHECK(inbound->data[0] == std::byte{0x68});
}
