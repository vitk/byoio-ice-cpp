#include <iostream>

#include "async_udp.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/server.hpp"

using namespace async_example;
using Client = AsyncUdp<byoio::stun::StunClientTransaction<>>;
using Server = AsyncUdp<byoio::stun::StunServerAgent<>>;
using namespace std::chrono_literals;
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

void binding(bool v6) {
    asio::io_context io;
    int results = 0, errors = 0;
    const auto loopback = v6 ? asio::ip::address(asio::ip::address_v6::loopback())
                             : asio::ip::address(asio::ip::address_v4::loopback());
    auto server = std::make_shared<Server>(
        io, udp::endpoint(loopback, 0), [](auto) { return false; }, [&](auto) { ++errors; });
    server->start();
    TransportAddress expected;
    auto client = std::make_shared<Client>(
        io, udp::endpoint(loopback, 0),
        [&](auto event) {
            require(event.kind == byoio::stun::StunClientEvent::Kind::Success, "Binding failed");
            require(event.srflx == expected, "wrong mapped endpoint");
            ++results;
            server->stop();
            return true;
        },
        [&](auto) {
            ++errors;
            server->stop();
        });
    const auto local = client->local_endpoint();
    expected = address(local);
    client->start();
    client->expires_after(1s);
    byoio::stun::StunClientCmd cmd;
    cmd.server = address(server->local_endpoint());
    cmd.fingerprint = true;
    client->write(cmd, server->local_endpoint());
    io.run();
    require(results == 1 && errors == 0 && client->stopped(), "completion/cancellation failed");
    require(local.port() != 0, "socket not bound");
}

// Drop the first request, reply to the retransmission with the real sans-IO server.
void retransmission() {
    asio::io_context io;
    udp::socket socket(io, udp::endpoint(asio::ip::address_v4::loopback(), 0));
    udp::endpoint source;
    std::array<std::byte, 65536> input;
    byoio::stun::StunServerAgent<> server;
    int packets = 0, results = 0, errors = 0;
    std::function<void()> receive;
    receive = [&] {
        socket.async_receive_from(asio::buffer(input), source, [&](auto ec, std::size_t n) {
            if (ec) return;
            if (++packets == 1) {
                receive();
                return;
            }
            byoio::stun::StunServerAgent<>::default_now() = byoio::stun::Clock::now();
            require(bool(server.handle_read({address(source), {input.begin(), input.begin() + n}})),
                    "server read failed");
            auto out = server.poll_write();
            require(out.has_value(), "missing server output");
            auto bytes = std::make_shared<byoio::core::Bytes>(std::move(out->bytes));
            socket.async_send_to(asio::buffer(*bytes), endpoint(out->to),
                                 [bytes](auto e, auto) { require(!e, "response send failed"); });
        });
    };
    receive();
    byoio::stun::RetxPolicy policy;
    policy.rto = 20ms;
    auto client = std::make_shared<Client>(
        io, udp::endpoint(udp::v4(), 0),
        [&](auto event) {
            require(event.kind == byoio::stun::StunClientEvent::Kind::Success, "retry failed");
            ++results;
            socket.close();
            return true;
        },
        [&](auto) {
            ++errors;
            socket.close();
        },
        byoio::stun::StunClientTransaction<>(byoio::stun::StunClientCmd{}, policy));
    client->start();
    client->expires_after(1s);
    byoio::stun::StunClientCmd cmd;
    cmd.server = address(socket.local_endpoint());
    client->write(cmd, socket.local_endpoint());
    io.run();
    require(packets == 2 && results == 1 && errors == 0, "retransmission counts wrong");
}

void deadline_and_stop(bool deadline) {
    asio::io_context io;
    // Bound but never receiving: no platform-specific ICMP connection-refused behavior.
    udp::socket blackhole(io, udp::endpoint(asio::ip::address_v4::loopback(), 0));
    int results = 0, errors = 0;
    auto client = std::make_shared<Client>(
        io, udp::endpoint(udp::v4(), 0),
        [&](auto) {
            ++results;
            return true;
        },
        [&](auto) { ++errors; });
    client->start();
    client->expires_after(30ms);
    byoio::stun::StunClientCmd cmd;
    cmd.server = address(blackhole.local_endpoint());
    client->write(cmd, blackhole.local_endpoint());
    if (!deadline) client->stop();  // Pending receive, send, and both timers.
    io.run();
    require(results == 0 && errors == (deadline ? 1 : 0) && client->stopped(),
            "stop/deadline callbacks wrong");
}

void protocol_timeout() {
    asio::io_context io;
    udp::socket blackhole(io, udp::endpoint(asio::ip::address_v4::loopback(), 0));
    int results = 0, errors = 0;
    byoio::stun::RetxPolicy policy;
    policy.rto = 10ms;
    policy.max_retrans = 1;
    auto client = std::make_shared<Client>(
        io, udp::endpoint(udp::v4(), 0),
        [&](auto event) {
            require(event.kind == byoio::stun::StunClientEvent::Kind::Timeout,
                    "wrong timeout result");
            ++results;
            return true;
        },
        [&](auto) { ++errors; },
        byoio::stun::StunClientTransaction<>(byoio::stun::StunClientCmd{}, policy));
    client->start();
    client->expires_after(1s);
    byoio::stun::StunClientCmd cmd;
    cmd.server = address(blackhole.local_endpoint());
    client->write(cmd, blackhole.local_endpoint());
    std::weak_ptr<Client> lifetime = client;
    client.reset();  // Pending handlers must keep the operation alive until completion.
    io.run();
    require(results == 1 && errors == 0 && lifetime.expired(), "timeout or ownership failed");
}
int main() {
    try {
        binding(false);
        binding(true);
        retransmission();
        deadline_and_stop(true);
        deadline_and_stop(false);
        protocol_timeout();
        std::cout << "async IPv4/IPv6 Binding, retransmission, deadlines, cancellation and "
                     "ownership passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
