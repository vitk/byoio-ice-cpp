// blocking-udp-clock-test — regression test for run_blocking_client's clock
// resync ordering: the injectable static clock must be resynced *before*
// handle_write(cmd) arms the retransmission deadline, not after -- otherwise
// a long-idle static clock baseline produces an already-due initial
// retransmit timer (see include/byoio/transport/blocking_udp.hpp). Exits 0
// on success, 1 on failure; registered with ctest.
#include <chrono>
#include <cstdio>
#include <utility>

#include "byoio/core/transport_address.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/transport/blocking_udp.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::transport;

namespace {
int fail(const char* msg) {
    std::fprintf(stderr, "blocking-udp-clock-test FAIL: %s\n", msg);
    return 1;
}
}  // namespace

int main() {
    try {
        UdpSocket sock;
        sock.open(Family::IPv4);
        sock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
        // Nothing listens here: the request is sent but no response will
        // ever arrive, so run_blocking_client runs until `deadline`.
        const TransportAddress unreachable = TransportAddress::ipv4({127, 0, 0, 1}, 1);

        StunClientTransaction<> client;
        // Simulate a long-idle process: the static injectable clock is 10s
        // stale relative to the real clock at the moment this transaction
        // starts (run_blocking_client has not run yet, so nothing has
        // resynced it since process start / the last use).
        client.set_now(Clock::now() - std::chrono::seconds(10));

        StunClientCmd cmd;
        cmd.server = unreachable;

        // Fast policy so the wire behavior is assertable in bounded time:
        // with a 60ms RTO and a 50ms run only the initial request may be
        // sent. A stale clock would fire retransmissions immediately and
        // put several datagrams on the wire (the pre-v0.6 failure mode).
        const RetxPolicy fast{.rto = std::chrono::milliseconds(60),
                              .max_retrans = 2,
                              .backoff_factor = 1.0,
                              .final_wait_multiplier = 1.0};
        StunClientTransaction<> timed{StunClientCmd{}, fast};
        timed.set_now(Clock::now() - std::chrono::seconds(10));
        StunClientCmd timed_cmd;
        timed_cmd.server = unreachable;

        int sent = 0;
        const auto before = Clock::now();
        const auto deadline = before + std::chrono::milliseconds(50);
        {
            // Wrap the socket to count actual sendto() calls.
            struct CountingSocket : UdpSocket {
                int* count;
                CountingSocket(int* c) : count(c) {}
                void sendto(const TransportAddress& to, ByteSpan data) {
                    ++*count;
                    UdpSocket::sendto(to, data);
                }
            };
            CountingSocket csock{&sent};
            csock.open(Family::IPv4);
            csock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
            (void)run_blocking_client(timed, csock, unreachable, std::move(timed_cmd), deadline);
        }

        // Deadline math: arming at `before`, RTO 60ms > the 50ms budget, so
        // exactly one datagram (the initial request) is legitimate.
        if (sent == 0) {
            return fail("no datagram sent at all (initial request missing)");
        }
        if (sent != 1) {
            std::printf("expected exactly 1 datagram in 50ms with 60ms RTO, got %d\n", sent);
            return fail("stale-clock retransmission burst");
        }
        auto pt = timed.poll_timeout();
        if (!pt) return fail("expected an active retransmission timer");
        if (*pt < before) {
            return fail("retransmit deadline is stale (already in the past)");
        }

        std::printf("blocking-udp-clock-test PASS (1 datagram in 50ms window)\n");
        return 0;
    } catch (const std::exception& e) {
        return fail(e.what());
    }
}
