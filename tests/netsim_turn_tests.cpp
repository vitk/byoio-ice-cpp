// M12c: drives the *real* TurnClient + TurnServerAgent sans-IO machines over
// a SimNetwork/SimSocket instead of real loopback UDP (compare to
// examples/turn_echo.cpp, which this mirrors -- same RelayAdapter shape and
// client-side command sequence, just backed by SimSocket and a virtual clock
// instead of a real relay socket and wall time).
//
// The payoff scenario is the client behind a *Symmetric* NAT: the one
// topology netsim_nat_tests.cpp already proved unassisted ICE cannot solve
// (see "Symmetric NAT on both sides: direct connectivity fails without a
// relay" there). This file proves the other half of that story end to end
// with the real TURN client/server state machines: a relay candidate is not
// subject to the client's own NAT's mapping/filtering at all, so Allocate,
// CreatePermission, ChannelBind, and the full data-relay path all succeed
// regardless of how restrictive the client's NAT is.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <map>
#include <optional>
#include <string>
#include <utility>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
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
using namespace byoio::stun;
using namespace byoio::turn;

namespace {

SegmentId make_public(SimNetwork& net) {
    return net.add_segment("public", Ipv4{{203, 0, 113, 0}});
}

Bytes from_hex(std::string_view h) {
    auto hv = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return 0;
    };
    Bytes out;
    out.reserve(h.size() / 2);
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
        out.push_back(std::byte{static_cast<std::uint8_t>((hv(h[i]) << 4) | hv(h[i + 1]))});
    }
    return out;
}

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

// Mirrors turn_echo.cpp's RelayAdapter, substituting SimSocket for UdpSocket:
// owns one SimSocket per allocation's relay, all created on `relay_segment`
// (normally the public segment -- a real TURN deployment's relay sockets are
// just as publicly reachable as the server's own listening socket).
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
                break;  // policy-only; enforced in core
        }
    }

    // The segment a relay socket was bound on: the one the adapter was
    // constructed with, for every allocation it owns.
    [[nodiscard]] SegmentId segment_of(const TransportAddress& relayed) const {
        return net_.segment_of(relays_.at(relayed).id());
    }

    // Feeds any datagrams that arrived on relay sockets back to the agent as
    // PeerDatagram events. Call once per tick from the driving loop.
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

TurnClientCmd make_cmd(TurnClientCmd::Kind kind, TransportAddress peer = {},
                       std::uint16_t channel = 0, Bytes data = {}) {
    return {.kind = kind,
            .peer = peer,
            .channel = channel,
            .data = std::move(data),
            .lifetime = {},
            .requested_family = {},
            .reservation_token = {}};
}

// Drives the client, the TurnServerAgent, and its relay adapter together
// until `expected` (or a terminal error) is observed on the client, or
// `deadline` elapses. Also reflects anything the echo peer socket receives
// straight back to the relayed address, mirroring turn_echo.cpp's peer loop.
std::optional<TurnClientEvent> pump(SimNetwork& net, TurnClient<>& client, SimSocket& client_sock,
                                    const TransportAddress& server_addr, TurnServerAgent<>& server,
                                    SimSocket& server_sock, SimRelayAdapter& relay,
                                    SimSocket& echo_peer, const TransportAddress& relayed,
                                    TurnClientEvent::Kind expected, TimePoint deadline) {
    auto drain_client = [&]() {
        while (auto o = client.poll_write()) client_sock.sendto(server_addr, to_span(o->bytes));
    };
    auto drain_server = [&]() {
        while (auto a = server.poll_read()) relay.execute(server, *a);
        while (auto o = server.poll_write()) server_sock.sendto(o->to, to_span(o->bytes));
    };
    auto poll_terminal = [&]() -> std::optional<TurnClientEvent> {
        while (auto ev = client.poll_read()) {
            if (ev->kind == expected || ev->kind == TurnClientEvent::Kind::Error ||
                ev->kind == TurnClientEvent::Kind::PermissionError) {
                return ev;
            }
        }
        return std::nullopt;
    };
    auto reflect_echo = [&]() {
        while (auto pkt = echo_peer.recvfrom()) echo_peer.sendto(relayed, to_span(pkt->second));
    };

    drain_client();
    if (auto ev = poll_terminal()) return ev;

    const auto step = std::chrono::milliseconds(20);
    while (net.now() < deadline) {
        net.advance(step);
        (void)client.handle_timeout(net.now());
        drain_client();
        if (auto ev = poll_terminal()) return ev;

        while (auto pkt = server_sock.recvfrom()) {
            server.set_now(net.now());
            (void)server.handle_read({pkt->first, std::move(pkt->second)});
        }
        server.set_now(net.now());  // peer datagrams are relay events: they arm expiry
        relay.drain_peers(server);
        (void)server.handle_timeout(net.now());
        drain_server();
        reflect_echo();

        while (auto pkt = client_sock.recvfrom()) {
            client.set_now(net.now());
            (void)client.handle_read({pkt->first, std::move(pkt->second)});
            drain_client();
            if (auto ev = poll_terminal()) return ev;
        }
    }
    return std::nullopt;
}

}  // namespace

TEST_SUITE("SimNetwork + TURN: relay candidate bypasses the client's NAT (M12c)") {
    TEST_CASE(
        "client behind a Symmetric NAT: full Allocate/Bind/echo/Refresh/Delete lifecycle "
        "succeeds via the relay") {
        SimNetwork net;
        const SegmentId pub = make_public(net);
        const SegmentId client_lan = net.add_segment("client-lan", Ipv4{{192, 168, 1, 0}});
        // The one NAT type netsim_nat_tests.cpp already proved defeats
        // unassisted peer-to-peer connectivity.
        net.attach_nat(client_lan, pub, NatPresets::symmetric());

        LoopbackCreds server_creds{"alice", "example.org", "secret"};
        TurnServerAgent<> server{&server_creds};
        SimSocket server_sock{net, pub};
        const auto server_addr = server_sock.bind();
        SimRelayAdapter relay{net, pub};

        SimSocket client_sock{net, client_lan};
        client_sock.bind();
        RetxPolicy rp;
        rp.max_total_time = std::chrono::seconds(10);
        const TurnClient<>::Credentials creds{"alice", "example.org", "secret", ""};
        TurnClient<> client{server_addr, creds, rp};

        SimSocket echo_peer{net, pub};
        const auto peer_addr = echo_peer.bind();

        const auto deadline = [&]() { return net.now() + std::chrono::seconds(10); };

        // 1. Allocate (401 challenge + re-auth handled transparently).
        client.set_now(net.now());  // arm from the virtual clock, not the seed
        (void)client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate));
        auto ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                       {}, TurnClientEvent::Kind::Allocated, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::Allocated);
        REQUIRE(client.allocated());
        const TransportAddress relayed = ev->relayed;

        // The relayed address is a public-segment endpoint: the adapter bound
        // its relay socket on `pub`, so a peer reaches it without any mapping
        // of the client's own (symmetric) NAT. The client itself stays on its
        // LAN segment.
        CHECK(relay.segment_of(relayed) == pub);
        CHECK(net.segment_of(client_sock.id()) == client_lan);

        // 2. CreatePermission for the echo peer.
        (void)client.handle_write(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_addr));
        ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                  relayed, TurnClientEvent::Kind::PermissionOk, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::PermissionOk);

        // 3. ChannelBind to the echo peer.
        (void)client.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, peer_addr, 0x4100));
        ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                  relayed, TurnClientEvent::Kind::ChannelBound, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::ChannelBound);

        // 4. Send ChannelData; the echo peer reflects it back through the
        // relay, and the client should observe DataFromPeer.
        const Bytes payload = from_hex("cafebabe");
        (void)client.handle_write(
            make_cmd(TurnClientCmd::Kind::SendDataChannel, peer_addr, 0x4100, payload));
        ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                  relayed, TurnClientEvent::Kind::DataFromPeer, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::DataFromPeer);
        CHECK(ev->data == payload);

        // 5. Refresh.
        (void)client.handle_write(make_cmd(TurnClientCmd::Kind::Refresh));
        ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                  relayed, TurnClientEvent::Kind::AllocationRefreshed, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::AllocationRefreshed);

        // 6. Delete (Refresh with LIFETIME=0).
        (void)client.handle_write(make_cmd(TurnClientCmd::Kind::Delete));
        ev = pump(net, client, client_sock, server_addr, server, server_sock, relay, echo_peer,
                  relayed, TurnClientEvent::Kind::AllocationClosed, deadline());
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(client.closed());
    }
}
