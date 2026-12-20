// turn-echo — self-contained loopback integration of the TURN client + server.
//
// Runs a TurnServerAgent (with a real relay adapter that binds UDP relay sockets
// and relays client<->peer data) in a server thread on 127.0.0.1:0, then runs a
// TurnClient in the main thread that allocates on it, binds a channel to a local
// echo peer, sends "cafebabe" via ChannelData, and asserts the echo peer reflects
// it back through the relay as a DataFromPeer event.  Finally Refreshes and
// Deletes the allocation.
//
// This is the M3 turn-echo example from the design plan: it exercises the entire
// sans-IO stack (client + server state machines + TURN codec + long-term auth +
// ChannelData framing + the relay-action model) end to end with real OpenSSL
// HMAC and real loopback UDP, but needs NO external coturn — the server is our
// own TurnServerAgent driven by a blocking adapter.  Registered with ctest;
// exits 0 on success, 1 on failure.
//
// Flow:
//   server thread: TurnServerAgent + RelayAdapter on 127.0.0.1:0
//   main thread:
//     1. Allocate -> 401 challenge -> re-auth -> Allocated{relayed, srflx}
//     2. CreatePermission for the echo peer -> PermissionOk
//     3. ChannelBind 0x4100 to the echo peer -> ChannelBound
//     4. Send ChannelData "cafebabe" -> relayed to echo peer
//     5. Echo peer reflects "cafebabe" back to the relayed address
//     6. Server relays peer->client as ChannelData -> DataFromPeer{cafebabe}
//     7. Refresh -> AllocationRefreshed
//     8. Delete (Refresh LIFETIME=0) -> AllocationClosed
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <future>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/server.hpp"
#include "byoio/transport/blocking_udp.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/server.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;
using namespace byoio::transport;

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "turn-echo FAIL: %s\n", msg);
    return 1;
}

// Long-term credential policy for the loopback server: returns the ha1 key for
// the configured user/realm/pass, computed with real OpenSSL.  Any other user
// is rejected (the agent answers 441 Wrong Credentials).
class LoopbackCreds : public CredentialPolicy {
public:
    LoopbackCreds(std::string user, std::string realm, std::string pass)
        : user_(std::move(user)), realm_(std::move(realm)), pass_(std::move(pass)) {}
    [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view username,
                                                     std::string_view realm) const override {
        if (username == user_ && realm == realm_) {
            return long_term_key_md5(user_, realm_, pass_, crypto_);
        }
        return std::nullopt;
    }

private:
    std::string user_, realm_, pass_;
    byoio::crypto::OpenSSLCrypto crypto_{};
};

// How many times a relay socket is bound before the request is reported as
// one no socket could be bound for. The port the system picks is even half
// the time: the longest run of odd ports seen in 20,000 binds on one host was
// 12, so 64 is past any run a test will meet.
constexpr unsigned kRelayBindAttempts = 64;

// Real relay adapter for the TurnServerAgent: owns one UDP relay socket per
// allocation.  AllocateRelaySocket binds a real socket -- on an even port when
// the action asks for one, and never on the listening socket's port or on one
// another relay holds -- and reports the address back; SendToPeer transmits
// from the relay socket; FreeRelaySocket closes it.
// Permissions/channels are policy-only (enforced in core), so the adapter is a
// no-op for them.  Incoming peer datagrams on a relay socket are fed back to
// the agent as PeerDatagram events by the server loop below
// (run_blocking_turn_server), not by execute().
class RelayAdapter {
public:
    // `listener`: the port of the socket the agent's requests come to.
    explicit RelayAdapter(std::uint16_t listener) : listener_(listener) {}

    std::map<TransportAddress, UdpSocket> relays;

    void execute(TurnServerAgent<>& agent, const ServerAction& a) {
        switch (a.kind) {
            case ServerAction::Kind::AllocateRelaySocket: {
                // RFC 8656 §7.2: a request with EVEN-PORT and R = 0 is given an
                // even port, so bind again while the system picks an odd one.
                // Bind again while it picks the listening socket's port, which
                // is not available, and while the map refuses a second relay on
                // a port it holds: every socket here sets SO_REUSEADDR, so a
                // bind to a port another holds succeeds, and a datagram to the
                // port then reaches one of the two, whichever was bound last. A
                // socket refused is open for an instant only, each attempt
                // having a socket of its own, closed as the attempt ends. If
                // none of kRelayBindAttempts binds keeps a socket, that is a
                // failure to bind, which the agent answers 508.
                TransportAddress relayed;
                bool kept = false;
                for (unsigned attempt = 0; attempt < kRelayBindAttempts && !kept; ++attempt) {
                    UdpSocket sock;
                    sock.open(Family::IPv4);
                    sock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
                    relayed = sock.local_addr();
                    if (relayed.port == listener_ ||
                        !relays.emplace(relayed, std::move(sock)).second)
                        continue;
                    if (!a.even_port || relayed.port % 2 == 0) {
                        kept = true;
                        break;
                    }
                    relays.erase(relayed);  // an odd port, an even one asked for
                }
                TurnServerEvent ev{};
                ev.client = a.client;
                ev.operation = a.operation;
                if (kept) {
                    ev.kind = TurnServerEvent::Kind::RelaySocketBound;
                    ev.relayed = relayed;
                } else {
                    ev.kind = TurnServerEvent::Kind::RelaySocketError;
                }
                resync_instance_clock(agent);  // relay-bound arms allocation expiry
                (void)agent.handle_event(ev);
                break;
            }
            case ServerAction::Kind::FreeRelaySocket:
                relays.erase(a.relayed);
                break;
            case ServerAction::Kind::SendToPeer: {
                auto it = relays.find(a.relayed);
                if (it != relays.end()) it->second.sendto(a.peer, to_span(a.data));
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

private:
    std::uint16_t listener_;
};

// Drive the TURN server agent + relay adapter over a blocking listening socket
// until `deadline` or `stop`.  Polls the listening socket and every relay
// socket together so peer data is relayed promptly.
void run_blocking_turn_server(UdpSocket& listen, TurnServerAgent<>& agent, RelayAdapter& relay,
                              TimePoint deadline, const std::atomic_bool& stop) {
    auto drain = [&]() {
        while (auto a = agent.poll_read()) relay.execute(agent, *a);
        while (auto o = agent.poll_write()) listen.sendto(o->to, to_span(o->bytes));
    };
    while (!stop.load(std::memory_order_relaxed) && Clock::now() < deadline) {
        agent.set_now(Clock::now());
        std::vector<pollfd> pfds;
        pollfd lp{};
        lp.fd = listen.fd();
        lp.events = POLLIN;
        pfds.push_back(lp);
        for (const auto& [r, s] : relay.relays) {
            pollfd p{};
            p.fd = s.fd();
            p.events = POLLIN;
            pfds.push_back(p);
        }
        TimePoint wake = deadline;
        if (auto pt = agent.poll_timeout(); pt && *pt < wake) wake = *pt;
        auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(wake - Clock::now());
        if (wait < std::chrono::milliseconds(0)) wait = std::chrono::milliseconds(0);
        if (wait > std::chrono::milliseconds(100)) wait = std::chrono::milliseconds(100);
        const int rr = ::poll(pfds.data(), pfds.size(), static_cast<int>(wait.count()));
        if (rr < 0) {
            if (errno == EINTR) continue;
            return;
        }
        if (pfds[0].revents & POLLIN) {
            if (auto dg = listen.recvfrom(2048)) {
                resync_instance_clock(agent);
                (void)agent.handle_read({dg->first, std::move(dg->second)});
            }
        }
        for (std::size_t i = 1; i < pfds.size(); ++i) {
            if (!(pfds[i].revents & POLLIN)) continue;
            for (auto& [relayed, sock] : relay.relays) {
                if (sock.fd() != pfds[i].fd) continue;
                // Relay sockets are blocking: guard every recvfrom with
                // wait_readable(0) so we don't hang after draining the socket.
                while (sock.wait_readable(std::chrono::milliseconds(0))) {
                    auto dg = sock.recvfrom(2048);
                    if (!dg) break;
                    TurnServerEvent ev{};
                    ev.kind = TurnServerEvent::Kind::PeerDatagram;
                    ev.relayed = relayed;
                    ev.peer = dg->first;
                    ev.data = std::move(dg->second);
                    resync_instance_clock(agent);
                    (void)agent.handle_event(ev);
                }
                break;
            }
        }
        agent.set_now(Clock::now());
        (void)agent.handle_timeout(Clock::now());
        drain();
    }
}

Bytes from_hex(std::string_view h) {
    auto hv = [](char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    Bytes out;
    out.reserve(h.size() / 2);
    for (std::size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(std::byte{static_cast<uint8_t>((hv(h[i]) << 4) | hv(h[i + 1]))});
    return out;
}

// Build a TurnClientCmd with all fields initialized (avoids
// -Wmissing-field-initializers under -Wextra with designated initializers).
TurnClientCmd make_cmd(TurnClientCmd::Kind kind, TransportAddress peer = {},
                       std::uint16_t channel = 0, Bytes data = {}) {
    return {.kind = kind,
            .peer = peer,
            .channel = channel,
            .data = std::move(data),
            .lifetime = {},
            .requested_family = {},
            .reservation_token = {},
            .even_port = false,
            .reserve_pair = false};
}

// ---- client-side pump (mirrors turn_coturn_test) ----

void drain_write(TurnClient<>& tc, UdpSocket& sock, TransportAddress server) {
    while (auto o = tc.poll_write()) sock.sendto(server, to_span(o->bytes));
}

// One I/O cycle: fire timeouts, drain writes, poll the client socket, feed
// reads, drain events.  Returns the first matching or error event.  `peer_echo`
// is checked each cycle: when the echo peer has data, it is reflected back to
// the relayed address (closing the echo loop).
bool pump(TurnClient<>& tc, UdpSocket& csock, UdpSocket& psock, TransportAddress server,
          TransportAddress relayed, TimePoint deadline, TurnClientEvent::Kind expected,
          std::optional<TurnClientEvent>& out) {
    auto drain_events = [&]() -> bool {
        while (auto e = tc.poll_read()) {
            if (e->kind == expected || e->kind == TurnClientEvent::Kind::Error ||
                e->kind == TurnClientEvent::Kind::PermissionError) {
                out = std::move(e);
                return true;
            }
        }
        return false;
    };

    tc.set_now(Clock::now());
    drain_write(tc, csock, server);
    if (drain_events()) return true;

    while (Clock::now() < deadline) {
        tc.set_now(Clock::now());
        tc.handle_timeout(Clock::now());
        drain_write(tc, csock, server);
        if (drain_events()) return true;

        // Echo peer: reflect anything it received back to the relayed address.
        while (psock.wait_readable(std::chrono::milliseconds(0))) {
            auto dg = psock.recvfrom(2048);
            if (!dg) break;
            psock.sendto(relayed, to_span(dg->second));
        }

        pollfd pfds[2];
        pfds[0].fd = csock.fd();
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = psock.fd();
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        auto remaining = deadline - Clock::now();
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(remaining);
        if (ms.count() < 0) break;
        if (ms.count() > 200) ms = std::chrono::milliseconds(200);
        const int r = ::poll(pfds, 2, static_cast<int>(ms.count()));
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (pfds[0].revents & POLLIN) {
            if (auto dg = csock.recvfrom(2048)) {
                resync_instance_clock(tc);
                tc.handle_read({dg->first, std::move(dg->second)});
                drain_write(tc, csock, server);
                if (drain_events()) return true;
            }
        }
        if (pfds[1].revents & POLLIN) {
            while (psock.wait_readable(std::chrono::milliseconds(0))) {
                auto dg = psock.recvfrom(2048);
                if (!dg) break;
                psock.sendto(relayed, to_span(dg->second));
            }
        }
    }
    return false;
}

std::optional<TurnClientEvent> cmd_and_wait(const char* label, TurnClient<>& tc, TurnClientCmd cmd,
                                            TurnClientEvent::Kind expected, UdpSocket& csock,
                                            UdpSocket& psock, TransportAddress server,
                                            TransportAddress relayed, TimePoint deadline) {
    resync_instance_clock(tc);  // writes arm retransmissions from now
    (void)tc.handle_write(std::move(cmd));
    std::optional<TurnClientEvent> ev;
    if (!pump(tc, csock, psock, server, relayed, deadline, expected, ev)) {
        fail((std::string("timed out waiting for ") + label).c_str());
        return std::nullopt;
    }
    if (ev->kind == TurnClientEvent::Kind::Error ||
        ev->kind == TurnClientEvent::Kind::PermissionError) {
        fail((std::string("got TURN error code ") + std::to_string(ev->error.code) + ": " +
              ev->error.message.value_or("(no detail)"))
                 .c_str());
        return std::nullopt;
    }
    return ev;
}

}  // namespace

int main() {
    const TransportAddress any4 = TransportAddress::ipv4({127, 0, 0, 1}, 0);
    const TurnClient<>::Credentials creds{"alice", "example.org", "secret", ""};
    LoopbackCreds server_creds{"alice", "example.org", "secret"};

    std::promise<TransportAddress> bound;
    auto bound_fut = bound.get_future();
    std::atomic_bool stop{false};

    // ---- server thread: TurnServerAgent + real relay adapter ----
    std::thread srv([&]() {
        try {
            UdpSocket listen;
            listen.open(Family::IPv4);
            listen.bind(any4);
            bound.set_value(listen.local_addr());
            TurnServerAgent<> agent{&server_creds};
            RelayAdapter relay{listen.local_addr().port};
            run_blocking_turn_server(listen, agent, relay, Clock::now() + std::chrono::seconds(15),
                                     stop);
        } catch (...) {
            bound.set_value(TransportAddress{});
        }
    });

    const TransportAddress server = bound_fut.get();
    if (server.port == 0) {
        stop = true;
        srv.join();
        return fail("server failed to bind");
    }
    // Let the server enter its recv loop.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    int rc = 0;
    try {
        // Short retransmission cap so the test can't hang on a silent server.
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        TurnClient<> tc{server, creds, rp};

        UdpSocket csock;
        csock.open(Family::IPv4);
        csock.bind(any4);

        UdpSocket psock;  // the echo peer
        psock.open(Family::IPv4);
        psock.bind(any4);
        const TransportAddress peer_addr = psock.local_addr();

        const auto step_deadline = [&]() { return Clock::now() + std::chrono::seconds(5); };

        // 1. Allocate (401 re-auth handled transparently by TurnClient).
        auto ev = cmd_and_wait("Allocated", tc, make_cmd(TurnClientCmd::Kind::Allocate),
                               TurnClientEvent::Kind::Allocated, csock, psock, server, {},
                               step_deadline());
        if (!ev) {
            rc = 1;
            throw std::runtime_error("allocate failed");
        }
        if (!tc.allocated()) {
            rc = fail("not in Allocated state after Allocated event");
            throw std::runtime_error("not allocated");
        }
        const TransportAddress relayed = ev->relayed;
        std::printf("turn-echo: Allocated relayed=%s srflx=%s lifetime=%u\n",
                    format_address(relayed).c_str(), format_address(ev->srflx).c_str(),
                    ev->lifetime);

        // 2. CreatePermission for the echo peer.
        ev = cmd_and_wait(
            "PermissionOk", tc, make_cmd(TurnClientCmd::Kind::CreatePermission, peer_addr),
            TurnClientEvent::Kind::PermissionOk, csock, psock, server, relayed, step_deadline());
        if (!ev) {
            rc = 1;
            throw std::runtime_error("create permission failed");
        }
        std::printf("turn-echo: CreatePermission ok for %s\n", format_address(peer_addr).c_str());

        // 3. ChannelBind 0x4100 to the echo peer.
        ev = cmd_and_wait(
            "ChannelBound", tc, make_cmd(TurnClientCmd::Kind::ChannelBind, peer_addr, 0x4100),
            TurnClientEvent::Kind::ChannelBound, csock, psock, server, relayed, step_deadline());
        if (!ev) {
            rc = 1;
            throw std::runtime_error("channel bind failed");
        }
        std::printf("turn-echo: ChannelBound 0x4100 -> %s\n", format_address(peer_addr).c_str());

        // 4+5+6. Send ChannelData "cafebabe"; the echo peer reflects it back
        //        through the relay; the client should get DataFromPeer.
        const Bytes payload = from_hex("cafebabe");
        resync_instance_clock(tc);
        (void)tc.handle_write(
            make_cmd(TurnClientCmd::Kind::SendDataChannel, peer_addr, 0x4100, payload));
        {
            std::optional<TurnClientEvent> ev2;
            if (!pump(tc, csock, psock, server, relayed, step_deadline(),
                      TurnClientEvent::Kind::DataFromPeer, ev2)) {
                rc = fail("timed out waiting for DataFromPeer");
                throw std::runtime_error("no echo");
            }
            if (ev2->kind == TurnClientEvent::Kind::Error ||
                ev2->kind == TurnClientEvent::Kind::PermissionError) {
                rc = fail((std::string("got TURN error code ") + std::to_string(ev2->error.code) +
                           ": " + ev2->error.message.value_or("(no detail)"))
                              .c_str());
                throw std::runtime_error("error during echo");
            }
            if (ev2->data != payload) {
                std::fprintf(stderr, "turn-echo FAIL: echo mismatch (%zu vs %zu)\n",
                             ev2->data.size(), payload.size());
                rc = 1;
                throw std::runtime_error("echo mismatch");
            }
            std::printf("turn-echo: client->peer->client echo OK (cafebabe)\n");
        }

        // 7. Refresh.
        ev = cmd_and_wait("AllocationRefreshed", tc, make_cmd(TurnClientCmd::Kind::Refresh),
                          TurnClientEvent::Kind::AllocationRefreshed, csock, psock, server, relayed,
                          step_deadline());
        if (!ev) {
            rc = 1;
            throw std::runtime_error("refresh failed");
        }
        std::printf("turn-echo: Refreshed, lifetime=%u\n", ev->lifetime);

        // 8. Delete (Refresh LIFETIME=0).
        ev = cmd_and_wait("AllocationClosed", tc, make_cmd(TurnClientCmd::Kind::Delete),
                          TurnClientEvent::Kind::AllocationClosed, csock, psock, server, relayed,
                          step_deadline());
        if (!ev) {
            rc = 1;
            throw std::runtime_error("delete failed");
        }
        if (!tc.closed()) {
            rc = fail("not Closed after AllocationClosed event");
            throw std::runtime_error("not closed");
        }
        std::printf("turn-echo: AllocationClosed\n");
        std::printf("turn-echo PASS: full TURN echo lifecycle over loopback\n");
    } catch (const std::exception& e) {
        if (rc == 0) rc = fail(e.what());
    }

    stop = true;
    srv.join();
    return rc;
}
