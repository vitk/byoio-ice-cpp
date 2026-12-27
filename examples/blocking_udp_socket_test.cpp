// blocking-udp-socket-test -- checks for the blocking-UDP adapter's socket
// and address helpers. They need real sockets, so this lives with the
// examples (BYOIO_BUILD_EXAMPLES) next to blocking_udp_clock_test. Exits 0
// on success, 1 on failure; registered with ctest.
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>

#include "byoio/core/transport_address.hpp"
#include "byoio/transport/blocking_udp.hpp"

using namespace byoio::core;
using namespace byoio::transport;

namespace {

int failures = 0;

void check(bool ok, const char* what) {
    if (ok) return;
    ++failures;
    std::fprintf(stderr, "blocking-udp-socket-test FAIL: %s\n", what);
}

// Whether a descriptor is open. Asking the kernel is the only sound way: a
// leaked number can be handed out again by a later open, so "fd >= 0" or a
// saved copy of the number proves nothing.
bool fd_is_open(int fd) {
    errno = 0;
    const int r = fcntl(fd, F_GETFD);
    return r >= 0 || errno != EBADF;
}

// UdpSocket::open() on a socket that is already open closes the old one. It
// used to overwrite the member and leak the previous descriptor.
void open_twice_closes_the_previous_socket() {
    UdpSocket s;
    s.open(Family::IPv4);
    const int first = s.fd();
    check(first >= 0, "open() returns a descriptor");
    s.open(Family::IPv4);
    check(!fd_is_open(first), "open() on an open socket leaks the previous descriptor");
    check(s.fd() >= 0 && s.fd() != first, "the socket does not hold the new descriptor");
    bool usable = true;
    try {
        s.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
        usable = s.local_addr().port != 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "  bind after a second open(): %s\n", e.what());
        usable = false;
    }
    check(usable, "the socket is not usable after a second open()");
}

// open() leaves the socket exclusive: SO_REUSEADDR is not set on it (until
// v0.24.0 it was), so a second socket cannot be bound to the address and port
// the first one holds. With the option on both, that bind succeeded and the
// two shared the port, a datagram to it reaching whichever was bound last.
void open_binds_exclusively() {
    UdpSocket first;
    first.open(Family::IPv4);
    int reuse = 1;
    socklen_t len = sizeof(reuse);
    const int r = ::getsockopt(first.fd(), SOL_SOCKET, SO_REUSEADDR, &reuse, &len);
    check(r == 0 && reuse == 0, "open() leaves SO_REUSEADDR set");
    first.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
    const auto held = first.local_addr();

    UdpSocket second;
    second.open(Family::IPv4);
    int error = 0;
    try {
        second.bind(held);
    } catch (const std::system_error& e) {
        error = e.code().value();
    }
    check(error == EADDRINUSE,
          "a second socket is bound to the address and port the first one holds");

    // So a datagram to the port is the first one's alone: it reads what was
    // sent there, from the address the sender names.
    UdpSocket sender;
    sender.open(Family::IPv4);
    sender.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
    const std::array<std::byte, 3> payload{std::byte{0xCA}, std::byte{0xFE}, std::byte{0xBA}};
    sender.sendto(held, payload);
    const auto got =
        first.wait_readable(std::chrono::seconds(2)) ? first.recvfrom(64) : std::nullopt;
    check(got && got->first == sender.local_addr() &&
              got->second == Bytes(payload.begin(), payload.end()),
          "a datagram to the port is not read by the socket that holds it");
}

// An open() that cannot get a new socket throws and leaves the object as it
// was. It used to assign the failed (-1) descriptor first, so the socket the
// object held was both lost and leaked. The descriptor limit makes the
// failure real: one above the open descriptor, socket() fails with EMFILE.
void failed_open_keeps_the_previous_socket() {
    UdpSocket s;
    s.open(Family::IPv4);
    const int first = s.fd();
    rlimit limit{};
    if (::getrlimit(RLIMIT_NOFILE, &limit) != 0) {
        check(false, "getrlimit(RLIMIT_NOFILE) failed");
        return;
    }
    const rlimit saved = limit;
    limit.rlim_cur = static_cast<rlim_t>(first + 1);
    if (::setrlimit(RLIMIT_NOFILE, &limit) != 0) {
        check(false, "setrlimit(RLIMIT_NOFILE) failed");
        return;
    }
    int error = 0;
    try {
        s.open(Family::IPv4);
    } catch (const std::system_error& e) {
        error = e.code().value();
    } catch (...) {
    }
    (void)::setrlimit(RLIMIT_NOFILE, &saved);

    check(error == EMFILE, "open() at the descriptor limit does not throw system_error(EMFILE)");
    check(s.fd() == first, "a failed open() drops the descriptor the socket already held");
    check(fd_is_open(first), "a failed open() leaks the descriptor the socket already held");
    bool usable = true;
    try {
        s.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
        usable = s.local_addr().port != 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "  bind after a failed open(): %s\n", e.what());
        usable = false;
    }
    check(usable, "the socket is not usable after a failed open()");
}

// format_address() is for diagnostics, which must not be what aborts a run.
// An address whose family its `ip` does not hold used to throw
// std::bad_variant_access from std::get; it now formats as <invalid>, the
// same answer a failing inet_ntop gets.
void format_address_holds_up() {
    check(format_address(TransportAddress::ipv4({127, 0, 0, 1}, 1234)) == "127.0.0.1:1234",
          "format_address() of an IPv4 address");
    std::array<std::uint8_t, 16> loop6{};
    loop6[15] = 1;
    check(format_address(TransportAddress::ipv6(loop6, 443)) == "[::1]:443",
          "format_address() of an IPv6 address");

    auto half_filled = TransportAddress::ipv4({127, 0, 0, 1}, 1);
    half_filled.family = Family::IPv6;
    std::string got;
    try {
        got = format_address(half_filled);
    } catch (const std::exception& e) {
        got = e.what();
    }
    check(got == "<invalid>", "format_address() of an inconsistent address is not <invalid>");
}

// resolve() of a numeric address asks no name server, so these hold with or
// without a network.
void resolve_holds_up() {
    const auto v4 = resolve("127.0.0.1", 3478, Family::IPv4);
    check(v4 == TransportAddress::ipv4({127, 0, 0, 1}, 3478), "resolve() of an IPv4 literal");
    std::array<std::uint8_t, 16> loop6{};
    loop6[15] = 1;
    const auto v6 = resolve("::1", 3478, Family::IPv6);
    check(v6 == TransportAddress::ipv6(loop6, 3478), "resolve() of an IPv6 literal");

    // A literal asked for in the other family is refused by getaddrinfo
    // itself (EAI_ADDRFAMILY). The address list is released on that path.
    bool threw = false;
    try {
        (void)resolve("::1", 3478, Family::IPv4);
    } catch (const std::runtime_error&) {
        threw = true;
    }
    check(threw, "resolve() does not report getaddrinfo's error");
}

}  // namespace

int main() {
    const struct {
        const char* name;
        void (*fn)();
    } cases[] = {
        {"open() twice", open_twice_closes_the_previous_socket},
        {"open() binds exclusively", open_binds_exclusively},
        {"open() fails", failed_open_keeps_the_previous_socket},
        {"format_address()", format_address_holds_up},
        {"resolve()", resolve_holds_up},
    };
    for (const auto& c : cases) {
        const int before = failures;
        try {
            c.fn();
        } catch (const std::exception& e) {
            ++failures;
            std::fprintf(stderr, "blocking-udp-socket-test FAIL: %s threw %s\n", c.name, e.what());
        }
        std::printf("blocking-udp-socket-test %s: %s\n", c.name,
                    failures == before ? "PASS" : "FAIL");
    }
    return failures == 0 ? 0 : 1;
}
