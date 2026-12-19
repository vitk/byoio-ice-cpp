// turn-coturn-test — integration test against a real coturn TURN server.
//
// Exercises the full TURN allocation lifecycle with real OpenSSL HMAC against a
// coturn instance reachable at an env-configurable address (defaults to
// 127.0.0.1:3478, user "alice" / pass "secret" / realm "example.org").  If
// coturn is not reachable the test SKIPs (ctest exit code 77) so it is safe to
// register with ctest in CI environments that have no coturn.
//
// Flow:
//   1. Allocate -> 401 challenge -> re-auth -> Allocated{relayed, srflx}
//   2. CreatePermission for the peer -> PermissionOk
//   3. ChannelBind 0x4100 -> ChannelBound
//   4. Client sends ChannelData "cafebabe" -> peer socket receives it
//   5. Peer sends "5254504f" to the relayed address -> DataFromPeer
//   6. Refresh -> AllocationRefreshed
//   7. Delete (Refresh LIFETIME=0) -> AllocationClosed
//
// The test is a standalone main() (like stun_loopback_test) — not doctest —
// because it drives real network I/O with timeouts.  Built under
// -DBYOIO_BUILD_EXAMPLES=ON.
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/transport/blocking_udp.hpp"
#include "byoio/turn/client.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;
using namespace byoio::transport;

namespace {

// The checked encoders return result<Bytes, Error>; every message built
// here is known-small, so unwrap once (fail loudly on the impossible).
template <class T>
T unwrap(byoio::core::result<T, byoio::core::Error> r) {
    if (!r) throw std::runtime_error(r.error().message.value_or("encode failed"));
    return std::move(r.value());
}
}  // namespace

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "turn-coturn-test FAIL: %s\n", msg);
    return 1;
}

int skip(const char* msg) {
    std::printf("turn-coturn-test SKIP: %s\n", msg);
    return 77;  // ctest convention for "skipped"
}

// ---- env-configurable coturn endpoint ----

const char* env(const char* name, const char* fallback) {
    const char* v = std::getenv(name);
    return v ? v : fallback;
}

uint16_t env_port(const char* name, uint16_t fallback) {
    const char* v = std::getenv(name);
    if (!v) return fallback;
    long p = std::strtol(v, nullptr, 10);
    if (p <= 0 || p > 65535) return fallback;
    return static_cast<uint16_t>(p);
}

struct CoturnCfg {
    std::string host;
    uint16_t port;
    std::string user;
    std::string pass;
    std::string realm;
};

CoturnCfg read_cfg() {
    return {env("BYOIO_COTURN_HOST", "127.0.0.1"), env_port("BYOIO_COTURN_PORT", 3478),
            env("BYOIO_COTURN_USER", "alice"), env("BYOIO_COTURN_PASS", "secret"),
            env("BYOIO_COTURN_REALM", "example.org")};
}

// Probe coturn with a bare STUN Binding request.  Returns true if it answers.
bool coturn_alive(const TransportAddress& addr) {
    UdpSocket sock;
    sock.open(Family::IPv4);
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    Bytes req = unwrap(encode(m));
    sock.sendto(addr, to_span(req));
    if (!sock.wait_readable(std::chrono::seconds(2))) return false;
    return sock.recvfrom(2048).has_value();
}

// ---- pump loop: drive the TurnClient + peer socket until a condition ----

// Drain all outbound bytes from the client to the server.
void drain_write(TurnClient<>& tc, UdpSocket& sock, TransportAddress server) {
    while (auto o = tc.poll_write()) sock.sendto(server, to_span(o->bytes));
}

// One I/O cycle: fire timeouts, drain writes, poll both sockets, feed reads,
// drain events.  Returns true with `out` set to the first event of the
// expected kind, or to the first Error/PermissionError, so that a rejection
// does not wait for the deadline; fills `peer_rx` with data received on the
// peer socket.  Returns false if the deadline passed with no match.
bool pump(TurnClient<>& tc, UdpSocket& csock, UdpSocket& psock, TransportAddress server,
          TimePoint deadline, TurnClientEvent::Kind expected, Bytes& peer_rx,
          std::optional<TurnClientEvent>& out) {
    auto drain_events = [&]() -> bool {
        while (auto e = tc.poll_read()) {
            if (e->kind == expected) {
                out = std::move(e);
                return true;
            }
            // An unexpected Error/PermissionError means the server rejected
            // the request — fail immediately with the actual error code
            // instead of falling through to a confusing 5s timeout.
            if (e->kind == TurnClientEvent::Kind::Error ||
                e->kind == TurnClientEvent::Kind::PermissionError) {
                out = std::move(e);
                return true;
            }
            // Consume and ignore other events (e.g. timer-driven refreshes).
        }
        return false;
    };

    tc.set_now(Clock::now());
    drain_write(tc, csock, server);
    if (drain_events()) return true;

    while (Clock::now() < deadline) {
        // Keep the client's injectable clock synced with the wall clock so its
        // retransmission and refresh timers use real elapsed time.
        tc.set_now(Clock::now());
        tc.handle_timeout(Clock::now());
        drain_write(tc, csock, server);
        if (drain_events()) return true;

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
        // Cap the wait so we periodically re-fire timers and drain writes.
        if (ms.count() > 200) ms = std::chrono::milliseconds(200);

        int r = ::poll(pfds, 2, static_cast<int>(ms.count()));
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
            if (auto dg = psock.recvfrom(2048)) {
                peer_rx = std::move(dg->second);
            }
        }
    }
    return false;
}

// Helper: send a command, pump until the expected event arrives or deadline.
std::optional<TurnClientEvent> cmd_and_wait(const char* label, TurnClient<>& tc, TurnClientCmd cmd,
                                            TurnClientEvent::Kind expected, UdpSocket& csock,
                                            UdpSocket& psock, TransportAddress server,
                                            TimePoint deadline, Bytes& peer_rx) {
    resync_instance_clock(tc);  // writes arm retransmissions from now
    (void)tc.handle_write(std::move(cmd));
    std::optional<TurnClientEvent> ev;
    if (!pump(tc, csock, psock, server, deadline, expected, peer_rx, ev)) {
        fail((std::string("timed out waiting for ") + label).c_str());
        return std::nullopt;
    }
    // If we got an error event instead of the expected one, fail with it.
    if (ev->kind == TurnClientEvent::Kind::Error ||
        ev->kind == TurnClientEvent::Kind::PermissionError) {
        fail((std::string("got TURN error code ") + std::to_string(ev->error.code) + ": " +
              ev->error.message.value_or("(no detail)"))
                 .c_str());
        return std::nullopt;
    }
    return ev;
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

}  // namespace

int main() try {
    const auto cfg = read_cfg();
    const TransportAddress server = resolve(cfg.host, cfg.port, Family::IPv4);

    // 1. Reachability check — skip if coturn is not answering.
    if (!coturn_alive(server)) {
        return skip(
            "coturn not reachable (set BYOIO_COTURN_HOST/PORT to point at a running "
            "coturn instance)");
    }

    // Use a short retransmission cap so the test can't hang for minutes on a
    // silent server.  TURN retransmits with exponential backoff; 10s is enough
    // for a localhost round-trip plus one or two retransmits.
    RetxPolicy rp{};
    rp.max_total_time = std::chrono::seconds(10);
    TurnClient<> tc{server, {cfg.user, cfg.realm, cfg.pass, ""}, rp};

    UdpSocket csock;
    csock.open(Family::IPv4);
    csock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));

    UdpSocket psock;
    psock.open(Family::IPv4);
    psock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
    const TransportAddress peer_addr = psock.local_addr();

    Bytes peer_rx;
    const auto t0 = Clock::now();
    const auto step_deadline = [&]() { return Clock::now() + std::chrono::seconds(5); };

    // 2. Allocate (401 re-auth is handled transparently by TurnClient).
    auto ev = cmd_and_wait("Allocated", tc, make_cmd(TurnClientCmd::Kind::Allocate),
                           TurnClientEvent::Kind::Allocated, csock, psock, server, step_deadline(),
                           peer_rx);
    if (!ev) return 1;
    if (!tc.allocated()) return fail("not in Allocated state after Allocated event");
    const TransportAddress relayed = ev->relayed;
    std::printf("turn-coturn-test: Allocated relayed=%s srflx=%s lifetime=%u\n",
                format_address(relayed).c_str(), format_address(ev->srflx).c_str(), ev->lifetime);
    if (ev->lifetime == 0) return fail("granted lifetime is 0");
    if (relayed.family != Family::IPv4) return fail("relayed address is not IPv4");

    // 3. CreatePermission for the peer.
    ev = cmd_and_wait(
        "PermissionOk", tc, make_cmd(TurnClientCmd::Kind::CreatePermission, peer_addr),
        TurnClientEvent::Kind::PermissionOk, csock, psock, server, step_deadline(), peer_rx);
    if (!ev) return 1;
    if (!(ev->peer == peer_addr)) return fail("PermissionOk peer mismatch");
    std::printf("turn-coturn-test: CreatePermission ok for %s\n",
                format_address(peer_addr).c_str());

    // 4. ChannelBind 0x4100 to the peer.
    ev = cmd_and_wait(
        "ChannelBound", tc, make_cmd(TurnClientCmd::Kind::ChannelBind, peer_addr, 0x4100),
        TurnClientEvent::Kind::ChannelBound, csock, psock, server, step_deadline(), peer_rx);
    if (!ev) return 1;
    if (ev->channel != 0x4100) return fail("ChannelBound channel mismatch");
    std::printf("turn-coturn-test: ChannelBound 0x4100 -> %s\n", format_address(peer_addr).c_str());

    // 5. Client sends ChannelData; the peer socket should receive it (coturn
    //    relays client->peer via the bound channel).
    peer_rx.clear();
    resync_instance_clock(tc);
    (void)tc.handle_write(
        make_cmd(TurnClientCmd::Kind::SendDataChannel, peer_addr, 0x4100, from_hex("cafebabe")));
    {
        // No client event for ChannelData send — pump until peer_rx is non-empty.
        TimePoint dl = step_deadline();
        while (peer_rx.empty() && Clock::now() < dl) {
            tc.set_now(Clock::now());
            drain_write(tc, csock, server);
            if (!psock.wait_readable(std::chrono::milliseconds(200))) continue;
            if (auto dg = psock.recvfrom(2048)) peer_rx = std::move(dg->second);
        }
    }
    if (peer_rx != from_hex("cafebabe")) {
        std::fprintf(stderr, "turn-coturn-test FAIL: peer got %zu bytes, expected 4 (cafebabe)\n",
                     peer_rx.size());
        return 1;
    }
    std::printf("turn-coturn-test: client->peer ChannelData relayed OK (cafebabe)\n");

    // 6. Peer sends data to the relayed address; the client should get
    //    DataFromPeer (coturn relays peer->client via the bound channel).
    //    No client command is needed — just pump the client while the peer sends.
    const Bytes peer_payload = from_hex("5254504f");
    psock.sendto(relayed, to_span(peer_payload));
    {
        std::optional<TurnClientEvent> ev2;
        if (!pump(tc, csock, psock, server, step_deadline(), TurnClientEvent::Kind::DataFromPeer,
                  peer_rx, ev2)) {
            return fail("timed out waiting for DataFromPeer");
        }
        if (ev2->kind == TurnClientEvent::Kind::Error ||
            ev2->kind == TurnClientEvent::Kind::PermissionError) {
            return fail((std::string("got TURN error code ") + std::to_string(ev2->error.code) +
                         ": " + ev2->error.message.value_or("(no detail)"))
                            .c_str());
        }
        ev = ev2;
    }
    if (!ev) return fail("no DataFromPeer event");
    if (ev->data != peer_payload) {
        std::fprintf(stderr, "turn-coturn-test FAIL: DataFromPeer data mismatch (%zu vs %zu)\n",
                     ev->data.size(), peer_payload.size());
        return 1;
    }
    std::printf("turn-coturn-test: peer->client data relayed OK (5254504f)\n");

    // 7. Refresh the allocation.
    ev = cmd_and_wait("AllocationRefreshed", tc, make_cmd(TurnClientCmd::Kind::Refresh),
                      TurnClientEvent::Kind::AllocationRefreshed, csock, psock, server,
                      step_deadline(), peer_rx);
    if (!ev) return 1;
    std::printf("turn-coturn-test: Refreshed, lifetime=%u\n", ev->lifetime);

    // 8. Delete (Refresh with LIFETIME=0).
    ev = cmd_and_wait("AllocationClosed", tc, make_cmd(TurnClientCmd::Kind::Delete),
                      TurnClientEvent::Kind::AllocationClosed, csock, psock, server,
                      step_deadline(), peer_rx);
    if (!ev) return 1;
    if (!tc.closed()) return fail("not Closed after AllocationClosed event");
    std::printf("turn-coturn-test: AllocationClosed\n");

    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0);
    std::printf("turn-coturn-test PASS: full TURN lifecycle in %lld ms\n",
                static_cast<long long>(elapsed.count()));
    return 0;
} catch (const std::exception& error) {
    return fail(error.what());
}
