#include <iostream>

#include "../example_args.hpp"
#include "async_udp.hpp"
#include "byoio/stun/client.hpp"

int main(int argc, char** argv) {
    try {
        if (argc < 3 || argc > 4) {
            std::cerr << "usage: stun_binding_client_async <host> <port> [4|6]\n";
            return 1;
        }
        const auto service = std::to_string(example_args::port(argv[2]));
        const std::string family = argc == 4 ? argv[3] : "4";
        if (family != "4" && family != "6") throw std::invalid_argument("family must be 4 or 6");
        using namespace async_example;
        asio::io_context io;
        udp::resolver resolver(io);
        int status = 1;
        using Client = AsyncUdp<byoio::stun::StunClientTransaction<>>;
        auto client = std::make_shared<Client>(
            io, udp::endpoint(family == "4" ? udp::v4() : udp::v6(), 0),
            [&](auto event) {
                if (event.kind == byoio::stun::StunClientEvent::Kind::Success) {
                    std::cout << "srflx = " << endpoint(event.srflx) << '\n';
                    status = 0;
                } else if (event.kind == byoio::stun::StunClientEvent::Kind::AlternateServer) {
                    std::cerr << "alternate-server = " << endpoint(event.alternate) << '\n';
                } else
                    std::cerr << "STUN failed: " << event.error_code << '\n';
                resolver.cancel();
                return true;
            },
            [&](std::string error) {
                std::cerr << error << '\n';
                resolver.cancel();
            });
        client->start();
        client->expires_after(std::chrono::seconds(5));  // Includes DNS resolution.
        resolver.async_resolve(
            family == "4" ? udp::v4() : udp::v6(), argv[1], service,
            [client](auto ec, auto results) {
                if (client->stopped()) return;
                if (ec) {
                    client->fail(ec.message());
                    return;
                }
                const auto peer = results.begin()->endpoint();
                if (peer.address().is_v6() && peer.address().to_v6().scope_id()) {
                    client->fail("scoped IPv6 is unsupported");
                    return;
                }
                byoio::stun::StunClientCmd cmd;
                cmd.server = address(peer);
                cmd.fingerprint = true;
                client->write(std::move(cmd), peer);
            });
        io.run();  // Exactly one thread; no polling, sleeps, or blocking socket calls.
        return status;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
