#include <csignal>
#include <iostream>

#include "../example_args.hpp"
#include "async_udp.hpp"
#include "byoio/stun/server.hpp"

int main(int argc, char** argv) {
    try {
        if (argc > 3) throw std::invalid_argument("usage: stun_server_async [port=3478] [4|6]");
        const auto listen_port = argc > 1 ? example_args::port(argv[1]) : 3478;
        const std::string family = argc > 2 ? argv[2] : "4";
        if (family != "4" && family != "6") throw std::invalid_argument("family must be 4 or 6");
        using namespace async_example;
        asio::io_context io;
        asio::signal_set signals(io, SIGINT, SIGTERM);
        int status = 0;
        using Server = AsyncUdp<byoio::stun::StunServerAgent<>>;
        auto server = std::make_shared<Server>(
            io, udp::endpoint(family == "4" ? udp::v4() : udp::v6(), listen_port),
            [](auto) { return false; },
            [&](std::string error) {
                std::cerr << error << '\n';
                status = 1;
                signals.cancel();
            });
        std::cout << "listening on " << server->local_endpoint() << '\n' << std::flush;
        server->start();
        signals.async_wait([server](auto ec, int) {
            if (!ec) server->stop();
        });
        io.run();
        return status;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
