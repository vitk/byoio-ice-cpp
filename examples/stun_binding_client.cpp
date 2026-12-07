// stun-binding-client — send a STUN Binding request to a server and print the
// server-reflexive address returned in XOR-MAPPED-ADDRESS.
//
// Usage: stun-binding-client <host> <port> [4|6]
//
// A thin adapter over byoio::stun::StunClientTransaction: resolve the server,
// open a UDP socket, run one Binding transaction (with FINGERPRINT) over the
// blocking-UDP loop, and print the result.  No protocol logic here — the
// state machine owns retransmission, response correlation, and decoding.
// Exit status 0 for a server-reflexive address, 1 for anything else, a wrong
// usage included: the contract of examples/asio/stun_binding_client_async.cpp.
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <string>
#include <utility>

#include "byoio/core/transport_address.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/transport/blocking_udp.hpp"
#include "example_args.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::transport;

int main(int argc, char** argv) {
    if (argc < 3 || argc > 4) {
        std::fprintf(stderr, "usage: %s <host> <port> [4|6]\n", argv[0]);
        return 1;
    }

    try {
        const std::string host = argv[1];
        const std::uint16_t port = example_args::port(argv[2]);
        const Family fam = example_args::family(argc == 4 ? argv[3] : "4");

        const TransportAddress server = resolve(host, port, fam);
        UdpSocket sock;
        sock.open(server.family);

        StunClientTransaction<> client;
        StunClientCmd cmd;
        cmd.server = server;
        cmd.fingerprint = true;

        const auto deadline = Clock::now() + std::chrono::seconds(5);
        const auto result = run_blocking_client(client, sock, server, std::move(cmd), deadline);
        if (!result) {
            std::fprintf(stderr, "error: no response within 5s\n");
            return 1;
        }
        switch (result->kind) {
            case StunClientEvent::Kind::Success:
                std::printf("srflx = %s\n", format_address(result->srflx).c_str());
                return 0;
            case StunClientEvent::Kind::AlternateServer:
                // A 300 ends the transaction without an address: RFC 8489
                // §6.3.4 has the client "SHOULD consider the transaction as
                // failed unless the ALTERNATE-SERVER extension (Section 10)
                // is being used". This client does not follow a redirect, so
                // the offer is an error message, not a result.
                std::fprintf(stderr, "alternate-server = %s\n",
                             format_address(result->alternate).c_str());
                return 1;
            case StunClientEvent::Kind::Error:
                std::fprintf(stderr, "error: STUN error %u\n", result->error_code);
                return 1;
            case StunClientEvent::Kind::Timeout:
                std::fprintf(stderr, "error: transaction timeout\n");
                return 1;
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    return 1;
}
