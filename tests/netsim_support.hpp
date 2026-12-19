// Fixtures shared by the tests that drive the protocol machines over a
// SimNetwork: netsim_nat_tests.cpp, netsim_stun_tests.cpp,
// netsim_turn_tests.cpp, netsim_turn_stream_tests.cpp and
// ice_nat_sim_tests.cpp.
//
// make_public, LoopbackCreds and SimRelayAdapter were defined once in each
// file that used them: three files each, four for make_public. The copies
// were the same, except that netsim_turn_tests.cpp's SimRelayAdapter had an
// accessor (segment_of) the other two lacked. One definition of each is
// here, in `byoio::test`; make_public is `inline` because more than one
// translation unit includes the header.
#pragma once

#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/netsim/network.hpp"
#include "byoio/netsim/socket.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/turn/server.hpp"
#include "doctest.h"

namespace byoio::test {

// The segment every simulated public host lives on.
inline byoio::netsim::SegmentId make_public(byoio::netsim::SimNetwork& net) {
    return net.add_segment("public", byoio::netsim::Ipv4{{203, 0, 113, 0}});
}

// A TURN credential policy with one user, one realm and one password.
class LoopbackCreds : public byoio::stun::CredentialPolicy {
public:
    LoopbackCreds(std::string user, std::string realm, std::string pass)
        : user_(std::move(user)), realm_(std::move(realm)), pass_(std::move(pass)) {}
    [[nodiscard]] std::optional<byoio::core::Bytes> long_term_key(
        std::string_view username, std::string_view realm) const override {
        if (username == user_ && realm == realm_)
            return byoio::stun::long_term_key_md5(user_, realm_, pass_, crypto_);
        return std::nullopt;
    }

private:
    std::string user_, realm_, pass_;
    byoio::crypto::OpenSSLCrypto crypto_{};
};

// Mirrors turn_echo.cpp's RelayAdapter, substituting SimSocket for UdpSocket:
// owns one SimSocket per allocation's relay, all created on `relay_segment`
// (normally the public segment -- a real TURN deployment's relay sockets are
// just as publicly reachable as the server's own listening socket). An
// AllocateRelaySocket that asks for an even port (RFC 8656 §7.2) is answered
// with one: the socket is bound again while the network hands out an odd port.
class SimRelayAdapter {
public:
    explicit SimRelayAdapter(byoio::netsim::SimNetwork& net, byoio::netsim::SegmentId relay_segment)
        : net_(net), relay_segment_(relay_segment) {}

    void execute(byoio::turn::TurnServerAgent<>& agent, const byoio::turn::ServerAction& a) {
        using byoio::turn::ServerAction;
        using byoio::turn::TurnServerEvent;
        switch (a.kind) {
            case ServerAction::Kind::AllocateRelaySocket: {
                // turn_echo.cpp binds up to 64 times for an even port, a real
                // system's being even half the time; this network's ports
                // follow one another, so the second bind is even whenever the
                // first was odd, and the bound is here only for a network
                // that handed out something else. None even is a failed bind,
                // which the agent answers 508.
                byoio::netsim::SimSocket sock{net_, relay_segment_};
                byoio::core::TransportAddress relayed = sock.bind();
                for (unsigned attempt = 1;
                     a.even_port && relayed.port % 2 != 0 && attempt < kEvenPortAttempts;
                     ++attempt) {
                    sock = byoio::netsim::SimSocket{net_, relay_segment_};
                    relayed = sock.bind();
                }
                TurnServerEvent ev{};
                if (a.even_port && relayed.port % 2 != 0) {
                    ev.kind = TurnServerEvent::Kind::RelaySocketError;
                } else {
                    relays_.emplace(relayed, std::move(sock));
                    ev.kind = TurnServerEvent::Kind::RelaySocketBound;
                    ev.relayed = relayed;
                }
                ev.client = a.client;
                ev.operation = a.operation;
                (void)agent.handle_event(ev);
                break;
            }
            case ServerAction::Kind::FreeRelaySocket:
                relays_.erase(a.relayed);
                break;
            case ServerAction::Kind::SendToPeer: {
                auto it = relays_.find(a.relayed);
                if (it != relays_.end()) it->second.sendto(a.peer, byoio::core::to_span(a.data));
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
    [[nodiscard]] byoio::netsim::SegmentId segment_of(
        const byoio::core::TransportAddress& relayed) const {
        return net_.segment_of(relays_.at(relayed).id());
    }

    // Feeds any datagrams that arrived on relay sockets back to the agent as
    // PeerDatagram events. Call once per tick from the driving loop.
    void drain_peers(byoio::turn::TurnServerAgent<>& agent) {
        for (auto& [relayed, sock] : relays_) {
            while (auto pkt = sock.recvfrom()) {
                byoio::turn::TurnServerEvent ev{};
                ev.kind = byoio::turn::TurnServerEvent::Kind::PeerDatagram;
                ev.relayed = relayed;
                ev.peer = pkt->first;
                ev.data = std::move(pkt->second);
                (void)agent.handle_event(ev);
            }
        }
    }

private:
    // How many times an even port is bound for before the bind is reported failed.
    static constexpr unsigned kEvenPortAttempts = 8;
    byoio::netsim::SimNetwork& net_;
    byoio::netsim::SegmentId relay_segment_;
    std::map<byoio::core::TransportAddress, byoio::netsim::SimSocket> relays_;
};

}  // namespace byoio::test
