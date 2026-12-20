// The lines the interoperability driver (tests/run_coturn_auth.py) reads.
//
//   READY   what a server bound, as key=value pairs
//   SEND    a datagram a program is about to send: its socket's name and hex
//   RECV    a datagram a program has received: its socket's name and hex
//   EVENT   what a client's machine reported
//   RESULT  how the program ended; always the last line
//   RELAY   what auth_server did with a relay socket's bind that it refused
//
// A datagram is written after this library's encoder built it and before
// its decoder reads it, so that the driver reads the wire with a reader of
// its own (tests/interop_auth/stun_wire.py) and never through the library.
#pragma once

#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/transport/blocking_udp.hpp"

namespace interop {

// A datagram as lowercase hexadecimal.
inline std::string hex(byoio::core::ByteSpan data) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(2 * data.size());
    for (const auto byte : data) {
        const auto value = std::to_integer<unsigned>(byte);
        out.push_back(digits[value >> 4]);
        out.push_back(digits[value & 15u]);
    }
    return out;
}

// One line, written whole and flushed: the driver reads while the program
// is still running.
inline void say(const std::string& line) {
    std::fwrite(line.data(), 1, line.size(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

// A datagram that crossed a socket the driver watches.
inline void datagram(const char* way, const char* socket, byoio::core::ByteSpan data) {
    say(std::string{way} + ' ' + socket + ' ' + hex(data));
}

// An address as text: 127.0.0.1:53853 for IPv4.
inline std::string address(const byoio::core::TransportAddress& a) {
    return byoio::transport::format_address(a);
}

// A UDP socket that writes each datagram before it sends it.
class LoggedSocket : public byoio::transport::UdpSocket {
public:
    const char* name = "";

    void sendto(const byoio::core::TransportAddress& to, byoio::core::ByteSpan data) override {
        datagram("SEND", name, data);
        byoio::transport::UdpSocket::sendto(to, data);
    }

    // Reads one datagram, writes it, and hands it on. Nothing when the
    // wakeup was spurious or a signal arrived.
    std::optional<std::pair<byoio::core::TransportAddress, byoio::core::Bytes>> receive() {
        auto received = byoio::transport::UdpSocket::recvfrom(2048);
        if (received) datagram("RECV", name, byoio::core::to_span(received->second));
        return received;
    }
};

}  // namespace interop
