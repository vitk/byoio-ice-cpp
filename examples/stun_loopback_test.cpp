// stun-loopback-test — loopback integration of the blocking STUN client+server.
//
// Runs an StunServerAgent in a thread on 127.0.0.1:0 (ephemeral port), then runs
// an StunClientTransaction Binding in the main thread against it, and asserts
// the returned server-reflexive address equals the client socket's local
// address.  Exercises the real UDP adapter + OpenSSL crypto end to end.  Registered
// with ctest; exits 0 on success, 1 on failure.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <future>
#include <stdexcept>
#include <thread>
#include <utility>

#include "byoio/core/transport_address.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/server.hpp"
#include "byoio/transport/blocking_udp.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::transport;

namespace {
int fail(const char* msg) {
    std::fprintf(stderr, "stun-loopback-test FAIL: %s\n", msg);
    return 1;
}
}  // namespace

int main() {
    // Self-check: the sockaddr conversions preserve the IPv6 scope id --
    // without it, a link-local address learned from recvfrom() round-trips
    // to an unservable scope 0 -- and reject unknown families instead of
    // silently decoding them as garbage IPv6.
    {
        TransportAddress ll;
        ll.family = Family::IPv6;
        Ipv6 ip;
        ip.octets[0] = 0xfe;
        ip.octets[1] = 0x80;
        ip.scope_id = 3;
        ll.ip = ip;
        ll.port = 5555;
        sockaddr_storage ss{};
        (void)to_sockaddr(ll, ss);
        const auto back = from_sockaddr(ss);
        if (!(back == ll) || std::get<Ipv6>(back.ip).scope_id != 3) {
            return fail("sockaddr IPv6 scope-id round-trip");
        }
        sockaddr_storage zero{};  // AF_UNSPEC
        bool threw = false;
        try {
            (void)from_sockaddr(zero);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        if (!threw) return fail("from_sockaddr accepts unsupported families");
    }

    std::promise<TransportAddress> bound;
    auto bound_fut = bound.get_future();
    std::atomic_bool stop{false};

    // Server thread: bind 127.0.0.1:0, publish the bound address, run the loop.
    std::thread srv([&]() {
        try {
            UdpSocket sock;
            sock.open(Family::IPv4);
            sock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
            bound.set_value(sock.local_addr());
            StunServerAgent<> agent;
            run_blocking_server(sock, agent, Clock::now() + std::chrono::seconds(5), stop);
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
        UdpSocket csock;
        csock.open(Family::IPv4);
        // Bind to a concrete loopback address so getsockname reports 127.0.0.1
        // (an unbound socket reports 0.0.0.0), matching the server-reflexive IP.
        csock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
        StunClientTransaction<> client;
        StunClientCmd cmd;
        cmd.server = server;
        cmd.fingerprint = true;

        const auto result = run_blocking_client(client, csock, server, std::move(cmd),
                                                Clock::now() + std::chrono::seconds(3));
        if (!result) {
            rc = fail("no result within deadline");
        } else if (result->kind != StunClientEvent::Kind::Success) {
            rc = fail("expected Success");
        } else {
            const TransportAddress clocal = csock.local_addr();
            if (!(result->srflx == clocal)) {
                std::fprintf(stderr, "srflx %s != client local %s\n",
                             format_address(result->srflx).c_str(), format_address(clocal).c_str());
                rc = fail("srflx != client local address");
            } else {
                std::printf("stun-loopback-test PASS: srflx = %s\n",
                            format_address(result->srflx).c_str());
            }
        }
    } catch (const std::exception& e) {
        rc = fail(e.what());
    }

    stop = true;
    srv.join();
    return rc;
}
