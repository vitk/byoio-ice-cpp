// byoio::transport — blocking-UDP I/O adapter for the sans-IO machines.
//
// The protocol layers (byoio::core/byoio::stun/byoio::turn) are pure state machines
// with no sockets.  This header is the *adapter* side: UdpSocket owns a real
// UDP socket and converts between byoio::core::TransportAddress and sockaddr;
// run_blocking_client / run_blocking_server drive a sans-IO Protocol machine
// with recvfrom/sendto under the real wall clock (retransmission timers via
// poll_timeout + ::poll).
//
// This is example/integration code, not core: nothing in byoio::core/byoio::stun/
// byoio::turn includes this header or any OS socket header.  It lives under
// byoio::transport and is gated behind BYOIO_BUILD_EXAMPLES in CMake.
#pragma once

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <concepts>
#include <cstring>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"

namespace byoio::transport {

using byoio::core::Bytes;
using byoio::core::ByteSpan;
using byoio::core::Family;
using byoio::core::Ipv4;
using byoio::core::Ipv6;
using byoio::core::to_span;
using byoio::core::TransportAddress;

using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;

// Since v0.6 the machines own their clock as a value: seeded from the real
// clock at construction, advanced by `handle_timeout(t)`, and exposed as an
// instance-level `set_now(time_type)` hook. Inputs that arm timers (writes,
// challenge responses, relay-bound events) read that value, so a loop driver
// must resync it to the real clock before every input -- not just before
// timeouts -- or a machine idle since its last drive arms new deadlines from
// a stale baseline. The hand-rolled example loops (turn_echo.cpp,
// turn_coturn_test.cpp, ice_echo.cpp, ice_nice_interop_test.cpp) resync at
// each input themselves; this concept lets the generic loops below do the
// same for any `P` that exposes such a clock, without requiring it (the
// Protocol concept itself does not). See the README's clock contract.
template <class P>
concept HasInstanceClock = requires(P& p) { p.set_now(std::declval<typename P::time_type>()); };

// v0.6 value clocks: sync the machine's own clock to the real one before an
// input it will arm timers from (its last-seen time may be stale if the
// adapter gap before this drive exceeded the machine's granularity).
template <class P>
void resync_instance_clock(P& machine) {
    if constexpr (HasInstanceClock<P>) {
        machine.set_now(Clock::now());
    }
}

// ---- TransportAddress <-> sockaddr ----

inline socklen_t to_sockaddr(const TransportAddress& a, sockaddr_storage& ss) {
    std::memset(&ss, 0, sizeof(ss));
    if (a.family == Family::IPv4) {
        auto& sin = reinterpret_cast<sockaddr_in&>(ss);
        sin.sin_family = AF_INET;
        sin.sin_port = htons(a.port);
        const auto& ip = std::get<Ipv4>(a.ip);
        std::memcpy(&sin.sin_addr, ip.octets.data(), sizeof(sin.sin_addr));
        return sizeof(sin);
    }
    auto& sin6 = reinterpret_cast<sockaddr_in6&>(ss);
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(a.port);
    const auto& ip = std::get<Ipv6>(a.ip);
    std::memcpy(&sin6.sin6_addr, ip.octets.data(), sizeof(sin6.sin6_addr));
    sin6.sin6_scope_id = ip.scope_id;
    return sizeof(sin6);
}

inline TransportAddress from_sockaddr(const sockaddr_storage& ss) {
    TransportAddress a;
    if (ss.ss_family == AF_INET) {
        const auto& sin = reinterpret_cast<const sockaddr_in&>(ss);
        a.family = Family::IPv4;
        Ipv4 ip;
        std::memcpy(ip.octets.data(), &sin.sin_addr, sizeof(sin.sin_addr));
        a.ip = ip;
        a.port = ntohs(sin.sin_port);
        return a;
    }
    if (ss.ss_family != AF_INET6) {
        // Anything else (AF_UNSPEC from a zeroed storage, AF_PACKET, ...)
        // would silently decode as garbage IPv6.
        throw std::invalid_argument("from_sockaddr: unsupported family");
    }
    const auto& sin6 = reinterpret_cast<const sockaddr_in6&>(ss);
    a.family = Family::IPv6;
    Ipv6 ip;
    std::memcpy(ip.octets.data(), &sin6.sin6_addr, sizeof(sin6.sin6_addr));
    ip.scope_id = sin6.sin6_scope_id;
    a.ip = ip;
    a.port = ntohs(sin6.sin6_port);
    return a;
}

// Human-readable "a.b.c.d:port" or "[v6]:port". This is for diagnostics, so
// an address it cannot format (a family its `ip` does not hold) is reported
// as <invalid> instead of throwing: a log line must not be what stops a run.
inline std::string format_address(const TransportAddress& a) {
    char buf[INET6_ADDRSTRLEN];
    const void* src = nullptr;
    int af = AF_UNSPEC;
    if (a.family == Family::IPv4) {
        if (const auto* ip = std::get_if<Ipv4>(&a.ip)) {
            af = AF_INET;
            src = ip->octets.data();
        }
    } else if (const auto* ip = std::get_if<Ipv6>(&a.ip)) {
        af = AF_INET6;
        src = ip->octets.data();
    }
    if (src == nullptr || ::inet_ntop(af, src, buf, sizeof(buf)) == nullptr) {
        return "<invalid>";
    }
    const std::string text{buf};
    return a.family == Family::IPv4 ? text + ":" + std::to_string(a.port)
                                    : "[" + text + "]:" + std::to_string(a.port);
}

// Blocking DNS resolution of host:port to a TransportAddress (UDP).
// `pref` selects IPv4 or IPv6; the first matching address is returned.
// Throws std::runtime_error if getaddrinfo() fails or returns no address.
inline TransportAddress resolve(std::string_view host, std::uint16_t port, Family pref) {
    addrinfo hints{};
    hints.ai_family = pref == Family::IPv6 ? AF_INET6 : AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    const std::string hoststr{host};
    const std::string portstr = std::to_string(port);
    addrinfo* res = nullptr;
    const int r = ::getaddrinfo(hoststr.c_str(), portstr.c_str(), &hints, &res);
    if (r != 0) {
        throw std::runtime_error(std::string("getaddrinfo(") + hoststr + "): " + gai_strerror(r));
    }
    // getaddrinfo() succeeded, so the list is this function's to release on
    // every way out.
    struct Release {
        addrinfo* list;
        ~Release() {
            if (list) ::freeaddrinfo(list);
        }
    } release{res};
    if (res == nullptr || res->ai_addr == nullptr) {
        throw std::runtime_error(std::string("getaddrinfo(") + hoststr + "): no address returned");
    }
    // ai_addr is only ai_addrlen bytes long (16 for IPv4, 28 for IPv6), less
    // than a sockaddr_storage. Copy those bytes into a zeroed one; reading a
    // whole storage through a pointer to it ran past the object.
    sockaddr_storage ss{};
    std::memcpy(&ss, res->ai_addr, std::min<std::size_t>(res->ai_addrlen, sizeof(ss)));
    return from_sockaddr(ss);
}

// ---- A minimal RAII UDP socket ----

class UdpSocket {
public:
    UdpSocket() = default;
    virtual ~UdpSocket() { close(); }
    UdpSocket(const UdpSocket&) = delete;
    UdpSocket& operator=(const UdpSocket&) = delete;
    UdpSocket(UdpSocket&& o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
    UdpSocket& operator=(UdpSocket&& o) noexcept {
        if (this != &o) {
            close();
            fd_ = o.fd_;
            o.fd_ = -1;
        }
        return *this;
    }

    // Takes ownership of a new socket; one already held is closed. If the
    // new socket cannot be made, this throws std::system_error and the socket
    // already held, if any, is left as it was: nothing is touched until the
    // replacement exists. Nothing is set on the new socket: it binds
    // exclusively, so a bind() to an address and port another socket holds
    // fails with EADDRINUSE. Until v0.24.0 this set SO_REUSEADDR, and two
    // sockets of one program could be bound to one port and share it, a
    // datagram to the port reaching whichever was bound last. An application
    // that wants that sets the option itself, through fd(), on each socket
    // that is to share the port, before bind().
    void open(Family fam) {
        const int af = fam == Family::IPv6 ? AF_INET6 : AF_INET;
        const int fd = ::socket(af, SOCK_DGRAM, 0);
        if (fd < 0) throw std::system_error(errno, std::system_category(), "socket");
        close();
        fd_ = fd;
    }

    void bind(const TransportAddress& a) {
        sockaddr_storage ss{};
        const socklen_t len = to_sockaddr(a, ss);
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&ss), len) < 0) {
            throw std::system_error(errno, std::system_category(), "bind");
        }
    }

    [[nodiscard]] TransportAddress local_addr() const {
        sockaddr_storage ss{};
        socklen_t len = sizeof(ss);
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&ss), &len) < 0) {
            throw std::system_error(errno, std::system_category(), "getsockname");
        }
        return from_sockaddr(ss);
    }

    // Block until the socket is readable or `timeout` elapses.  Returns true if
    // a datagram is available (call recvfrom), false on timeout.  A signal
    // (EINTR) restarts the wait with the remaining time rather than being
    // folded into a timeout.
    template <class Rep, class Period>
    bool wait_readable(std::chrono::duration<Rep, Period> timeout) {
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(timeout);
        if (ms.count() < 0) ms = std::chrono::milliseconds(0);
        const auto deadline = std::chrono::steady_clock::now() + ms;
        for (;;) {
            pollfd pfd{};
            pfd.fd = fd_;
            pfd.events = POLLIN;
            // poll's timeout is a signed int in milliseconds; clamp anything
            // larger (a negative cast would block forever) and let the
            // deadline arithmetic below keep the true remaining time.
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                                       deadline - std::chrono::steady_clock::now())
                                       .count();
            const int wait_ms = remaining > INT_MAX ? INT_MAX
                                : remaining < 0     ? 0
                                                    : static_cast<int>(remaining);
            const int r = ::poll(&pfd, 1, wait_ms);
            if (r > 0) return (pfd.revents & POLLIN) != 0;
            if (r == 0) return false;
            if (errno == EINTR) {
                if (std::chrono::steady_clock::now() >= deadline) return false;
                continue;
            }
            throw std::system_error(errno, std::system_category(), "poll");
        }
    }

    virtual void sendto(const TransportAddress& to, ByteSpan data) {
        sockaddr_storage ss{};
        const socklen_t len = to_sockaddr(to, ss);
        // A signal delivered mid-send must not kill the loop driver: retry
        // the interruption here. recvfrom() below does not retry; it reports
        // EINTR like a spurious wakeup and the loop drivers go round again.
        for (;;) {
            const ssize_t n =
                ::sendto(fd_, data.data(), data.size(), 0, reinterpret_cast<sockaddr*>(&ss), len);
            if (n >= 0) return;
            if (errno != EINTR) throw std::system_error(errno, std::system_category(), "sendto");
        }
    }

    // Receive one datagram (assumes wait_readable() returned true).  Returns
    // nullopt on a spurious wakeup (EAGAIN/EWOULDBLOCK) and when a signal
    // interrupted the call (EINTR): nothing was read, so poll again.
    std::optional<std::pair<TransportAddress, Bytes>> recvfrom(std::size_t max_len) {
        Bytes buf(max_len);
        sockaddr_storage ss{};
        socklen_t len = sizeof(ss);
        const ssize_t n =
            ::recvfrom(fd_, buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&ss), &len);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return std::nullopt;
            throw std::system_error(errno, std::system_category(), "recvfrom");
        }
        buf.resize(static_cast<std::size_t>(n));
        return std::make_pair(from_sockaddr(ss), std::move(buf));
    }

    [[nodiscard]] int fd() const noexcept { return fd_; }

    void close() {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    int fd_{-1};
};

// ---- Loop drivers (run a sans-IO Protocol machine over a blocking socket) ----

// Drive a client transaction to completion: resyncs the machine's own clock
// and *then* calls handle_write(cmd) to arm and enqueue the request (in that
// order -- resyncing afterwards would leave the retransmission deadline
// computed from a stale, possibly long-idle clock value, producing an
// already-due initial retransmit timer). Sends poll_write bytes to `server`,
// waits (bounded by the next retransmit deadline or `deadline`) for a
// response, feeds it to handle_read, and retransmits on timeout.  Returns the
// final StunClientEvent (Success/Error/AlternateServer/Timeout) or nullopt if
// the deadline elapsed with no result.
template <class Client>
std::optional<typename Client::rout_type> run_blocking_client(Client& client, UdpSocket& sock,
                                                              TransportAddress server,
                                                              typename Client::win_type cmd,
                                                              TimePoint deadline) {
    using Result = std::optional<typename Client::rout_type>;
    auto drain_write = [&]() {
        while (auto o = client.poll_write()) sock.sendto(server, to_span(o->bytes));
    };
    auto poll_result = [&]() -> Result { return client.poll_read(); };

    resync_instance_clock(client);
    (void)client.handle_write(std::move(cmd));
    drain_write();  // send the initial request
    if (auto r = poll_result()) return r;

    while (Clock::now() < deadline) {
        // Fire any due retransmissions with the real clock.
        resync_instance_clock(client);
        client.handle_timeout(Clock::now());
        drain_write();
        if (auto r = poll_result()) return r;

        // Wait for a response until the next retransmit deadline or the overall deadline.
        TimePoint wake = deadline;
        if (auto pt = client.poll_timeout(); pt && *pt < wake) wake = *pt;
        if (sock.wait_readable(wake - Clock::now())) {
            if (auto dg = sock.recvfrom(2048)) {
                // Resync before the read: a challenge/error response can
                // trigger a re-issue armed from the machine's clock, which
                // is otherwise the pre-wait time (arming a 401 re-issue
                // from a stale clock made the transaction time out at the
                // pre-wait deadline + rto, not now + rto).
                resync_instance_clock(client);
                client.handle_read({dg->first, std::move(dg->second)});
                drain_write();
                if (auto r = poll_result()) return r;
            }
        }
    }
    // Deadline exceeded: flush a final timeout, if any.
    resync_instance_clock(client);
    client.handle_timeout(Clock::now());
    drain_write();
    return poll_result();
}

// Run a server agent until `deadline` or `stop` is set: wait for a datagram,
// feed it to handle_read, drain poll_write responses to their destinations, and
// drive handle_timeout at the agent's poll_timeout deadlines.  The wait is
// capped so `stop` is noticed within ~100 ms.
template <class Server>
void run_blocking_server(UdpSocket& sock, Server& server, TimePoint deadline,
                         const std::atomic_bool& stop) {
    auto drain = [&]() {
        while (auto o = server.poll_write()) sock.sendto(o->to, to_span(o->bytes));
        while (server.poll_read()) { /* ServerSignal: nothing to deliver */
        }
        while (server.poll_event()) {
        }
    };
    while (!stop.load(std::memory_order_relaxed) && Clock::now() < deadline) {
        resync_instance_clock(server);
        TimePoint wake = deadline;
        if (auto pt = server.poll_timeout(); pt && *pt < wake) wake = *pt;
        auto wait = wake - Clock::now();
        if (wait > std::chrono::milliseconds(100)) wait = std::chrono::milliseconds(100);
        if (sock.wait_readable(wait)) {
            if (auto dg = sock.recvfrom(2048)) {
                // Resync before the read: an idle server's value clock sits
                // at the last drive; a delivered Allocate would otherwise
                // compute its expiry against that stale baseline and the
                // next handle_timeout would instantly expire it.
                resync_instance_clock(server);
                server.handle_read({dg->first, std::move(dg->second)});
                drain();
            }
        }
        resync_instance_clock(server);
        server.handle_timeout(Clock::now());
        drain();
    }
}

}  // namespace byoio::transport
