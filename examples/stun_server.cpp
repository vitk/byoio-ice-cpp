// stun-server — a minimal blocking STUN Binding server.
//
// Usage: stun-server [port=3478] [4|6]
//
// Binds a UDP socket, runs byoio::stun::StunServerAgent over the blocking-UDP
// loop, and answers Binding requests with XOR-MAPPED-ADDRESS = the request's
// source address (RFC 8489).  Retransmissions are answered idempotently from
// the agent's 40s transaction-id cache.  No protocol logic here — the agent
// owns decoding, dispatch, authentication, and response building.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <string>

#include "byoio/core/transport_address.hpp"
#include "byoio/stun/server.hpp"
#include "byoio/transport/blocking_udp.hpp"
#include "example_args.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::transport;

int main(int argc, char** argv) {
    try {
        if (argc > 3) throw std::invalid_argument("usage: stun-server [port=3478] [4|6]");
        const std::uint16_t port = argc > 1 ? example_args::port(argv[1]) : 3478;
        const Family fam = example_args::family(argc > 2 ? argv[2] : "4");

        UdpSocket sock;
        sock.open(fam);
        const TransportAddress bind_addr =
            fam == Family::IPv6
                ? TransportAddress::ipv6({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, port)
                : TransportAddress::ipv4({0, 0, 0, 0}, port);
        sock.bind(bind_addr);
        std::printf("stun-server listening on %s\n", format_address(sock.local_addr()).c_str());

        StunServerAgent<> agent;
        std::atomic_bool stop{false};
        // Run for a long time; Ctrl-C terminates the process.
        run_blocking_server(sock, agent, Clock::now() + std::chrono::hours(24), stop);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    return 0;
}
