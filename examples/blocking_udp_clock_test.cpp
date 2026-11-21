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
        StunClientTransaction<>::default_now() = Clock::now() - std::chrono::seconds(10);

        StunClientCmd cmd;
        cmd.server = unreachable;

        const auto before = Clock::now();
        const auto deadline = before + std::chrono::milliseconds(50);
        (void)run_blocking_client(client, sock, unreachable, std::move(cmd), deadline);

        // The retransmission deadline must have been computed from a
        // resynced (current) clock, not the 10s-stale one -- i.e. it must
        // not be in the past relative to when this call started.
        auto pt = client.poll_timeout();
        if (!pt) return fail("expected an active retransmission timer");
        if (*pt < before) {
            return fail("initial retransmit deadline is stale (already in the past)");
        }

        std::printf("blocking-udp-clock-test PASS\n");
        return 0;
    } catch (const std::exception& e) {
        return fail(e.what());
    }
}
