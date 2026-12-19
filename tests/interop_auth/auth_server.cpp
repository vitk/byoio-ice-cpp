// auth_server: this library's two servers on loopback UDP sockets, for the
// interoperability driver (tests/run_coturn_auth.py). A TurnServerAgent
// listens on one socket and a StunServerAgent on another, both behind a
// policy that keeps a key under SHA-256 and one under MD5 and has no password
// to give, as a server that stores derived keys does. Every datagram either
// listening socket sends or receives is written as the lines of wire_log.hpp
// say.
//
//   auth_server <turn-port> <stun-port> <seconds> [--nonce-expires-after-first-challenge]
//
// Either port may be 0, for a free one; the READY line says what was bound.
// The two free ports are made to differ, since each socket sets SO_REUSEADDR
// and a datagram to a port two of them hold reaches one of them alone. The
// same port asked for by name twice is refused. The program ends with
// RESULT ok when <seconds> have passed or when its stdin closes.
//
// A nonce lives an hour here, by construction (byoio/stun/nonce.hpp), and
// nothing can shorten that. With --nonce-expires-after-first-challenge the
// TURN server's clock jumps two hours ahead as soon as it has read its first
// datagram: the nonce it answered that datagram with has then expired, so a
// client that brings it back is answered 438 with a new one, as RFC 8489
// §9.2.4 asks of a nonce that is no longer valid. The jump comes after the
// first challenge was issued and not before, so that the nonce exists.
#include <poll.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/stun/server.hpp"
#include "byoio/transport/blocking_udp.hpp"
#include "byoio/turn/server.hpp"
#include "wire_log.hpp"

namespace {

using byoio::core::Bytes;
using byoio::core::Family;
using byoio::core::to_span;
using byoio::core::TransportAddress;
using byoio::crypto::OpenSSLCrypto;
using byoio::stun::CredentialPolicy;
using byoio::stun::StunServerAgent;
using byoio::stun::TimePoint;
using byoio::transport::UdpSocket;
using byoio::turn::ServerAction;
using byoio::turn::TurnServerAgent;
using byoio::turn::TurnServerEvent;

constexpr std::string_view kUser = "alice";
constexpr std::string_view kRealm = "example.org";
constexpr auto kJump = std::chrono::hours(2);
// The listening sockets come first in every poll() this loop runs; a relay
// socket is at this index or later.
constexpr std::size_t kTurnSocket = 0;
constexpr std::size_t kStunSocket = 1;
constexpr std::size_t kFirstRelaySocket = 2;
// How many times a relay socket is bound for an even port before the request
// is reported as one no socket could be bound for (examples/turn_echo.cpp has
// the same number and the same loop): the port the system picks is even half
// the time, and the longest run of odd ports seen in 20,000 binds on one host
// was 12.
constexpr unsigned kEvenPortAttempts = 64;
// How many times the STUN socket is bound for a free port other than the TURN
// socket's before the program gives up. Two free ports are the same about
// once in the size of the local port range, 28,232 on this host, so eight
// draws in a row are not to be seen outside a proof that forces them.
constexpr unsigned kFreePortDraws = 8;

// A policy that keeps the two derived keys of the one user it knows, and has
// no password to give: every key a request is authenticated with is one of
// these, under whichever algorithm the request is processed as.
class StoredKeys : public CredentialPolicy {
public:
    StoredKeys() {
        md5_ = byoio::stun::long_term_key_for(kUser, kRealm, "secret", byoio::stun::kPwdAlgMd5,
                                              OpenSSLCrypto{});
        sha256_ = byoio::stun::long_term_key_for(kUser, kRealm, "secret",
                                                 byoio::stun::kPwdAlgSha256, OpenSSLCrypto{});
    }
    [[nodiscard]] std::vector<std::uint16_t> password_algorithms() const override {
        return {byoio::stun::kPwdAlgSha256, byoio::stun::kPwdAlgMd5};
    }
    [[nodiscard]] std::optional<Bytes> stored_long_term_key(
        std::string_view username, std::string_view realm, std::uint16_t algorithm) const override {
        if (username != kUser || realm != kRealm) return std::nullopt;
        if (algorithm == byoio::stun::kPwdAlgMd5) return md5_;
        if (algorithm == byoio::stun::kPwdAlgSha256) return sha256_;
        return std::nullopt;
    }

private:
    std::optional<Bytes> md5_;
    std::optional<Bytes> sha256_;
};

// One real UDP socket per allocation, as examples/turn_echo.cpp has it:
// AllocateRelaySocket binds one and reports its address back, SendToPeer
// sends from it, FreeRelaySocket closes it. Permissions and channels the
// agent enforces itself.
class Relays {
public:
    // Does what the agent asked for, at the agent's own time `now`.
    void execute(TurnServerAgent<>& agent, const ServerAction& action, TimePoint now) {
        using Kind = ServerAction::Kind;
        switch (action.kind) {
            case Kind::AllocateRelaySocket: {
                // RFC 8656 §7.2: a request with EVEN-PORT and R = 0 is given
                // an even port, so the socket is bound again while the system
                // picks an odd one, open() closing the one held each time.
                // None even in kEvenPortAttempts is reported as a failure to
                // bind, which the agent answers 508.
                UdpSocket socket;
                TransportAddress relayed;
                for (unsigned attempt = 0; attempt < kEvenPortAttempts; ++attempt) {
                    socket.open(Family::IPv4);
                    socket.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
                    relayed = socket.local_addr();
                    if (!action.even_port || relayed.port % 2 == 0) break;
                }
                const bool even = !action.even_port || relayed.port % 2 == 0;
                TurnServerEvent event{};
                if (even) {
                    sockets_.emplace(relayed, std::move(socket));
                    event.kind = TurnServerEvent::Kind::RelaySocketBound;
                    event.relayed = relayed;
                } else {
                    event.kind = TurnServerEvent::Kind::RelaySocketError;
                }
                event.client = action.client;
                event.operation = action.operation;
                agent.set_now(now);  // the relay being bound arms the allocation's expiry
                (void)agent.handle_event(event);
                break;
            }
            case Kind::FreeRelaySocket:
                sockets_.erase(action.relayed);
                break;
            case Kind::SendToPeer: {
                const auto socket = sockets_.find(action.relayed);
                if (socket != sockets_.end())
                    socket->second.sendto(action.peer, to_span(action.data));
                break;
            }
            case Kind::InstallPermission:
            case Kind::RemovePermission:
            case Kind::BindChannel:
            case Kind::RefreshAllocation:
            case Kind::AllocationExpired:
                break;
        }
    }

    // Adds every relay socket to the poll() set, after the listening sockets.
    void watch(std::vector<pollfd>& polls) const {
        for (const auto& [relayed, socket] : sockets_) {
            polls.push_back(pollfd{socket.fd(), POLLIN, 0});
        }
    }

    // Feeds the agent what the peers sent to the relayed addresses, from the
    // sockets watch() added, at the agent's own time `now`.
    void deliver_peer_data(TurnServerAgent<>& agent, TimePoint now,
                           const std::vector<pollfd>& polls) {
        for (auto i = kFirstRelaySocket; i < polls.size(); ++i) {
            if ((polls[i].revents & POLLIN) == 0) continue;
            for (auto& [relayed, socket] : sockets_) {
                if (socket.fd() != polls[i].fd) continue;
                // A relay socket blocks: ask before every read, so that a
                // drained socket does not hold the loop.
                while (socket.wait_readable(std::chrono::milliseconds::zero())) {
                    auto from_peer = socket.recvfrom(2048);
                    if (!from_peer) break;
                    TurnServerEvent datagram{};
                    datagram.kind = TurnServerEvent::Kind::PeerDatagram;
                    datagram.relayed = relayed;
                    datagram.peer = from_peer->first;
                    datagram.data = std::move(from_peer->second);
                    agent.set_now(now);
                    (void)agent.handle_event(std::move(datagram));
                }
                break;
            }
        }
    }

private:
    std::map<TransportAddress, UdpSocket> sockets_;
};

// How long to wait, in milliseconds: until the nearest of `wakes`, and never
// more than 100 ms, so that `stop` is seen.
int wait_milliseconds(const std::vector<TimePoint>& wakes, TimePoint now) {
    auto nearest = TimePoint::max();
    for (const auto wake : wakes) {
        if (wake < nearest) nearest = wake;
    }
    const auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(nearest - now);
    return static_cast<int>(
        std::clamp(wait, std::chrono::milliseconds::zero(), std::chrono::milliseconds(100))
            .count());
}

int serve(std::uint16_t turn_port, std::uint16_t stun_port, int seconds, bool expire_first_nonce) {
    StoredKeys creds;
    TurnServerAgent<> turn{&creds, std::string{kRealm}};
    StunServerAgent<> stun{&creds, std::string{kRealm}};

    interop::LoggedSocket turn_socket;
    turn_socket.name = "turn";
    turn_socket.open(Family::IPv4);
    turn_socket.bind(TransportAddress::ipv4({127, 0, 0, 1}, turn_port));
    interop::LoggedSocket stun_socket;
    stun_socket.name = "stun";
    // Each socket is opened with SO_REUSEADDR, so a second one asked for a
    // free port can be bound to the first one's: the bind succeeds, and every
    // datagram to that port then reaches one socket, whichever was bound last.
    // Seen once (READY turn=49691 stun=49691): coturn's client's Allocates
    // to the TURN port were answered by the STUN agent. The STUN socket is
    // bound again until the two ports differ; a port asked for by name is
    // kept, and two names that are the same are refused.
    for (unsigned draw = 1;; ++draw) {
        stun_socket.open(Family::IPv4);
        stun_socket.bind(TransportAddress::ipv4({127, 0, 0, 1}, stun_port));
        if (stun_socket.local_addr().port != turn_socket.local_addr().port) break;
        if (stun_port != 0) {
            throw std::runtime_error(
                "ports: the TURN port and the STUN port are the same, and each socket would answer "
                "the other's requests");
        }
        if (draw == kFreePortDraws) {
            throw std::runtime_error(
                "ports: the STUN socket drew the same port as the TURN socket " +
                std::to_string(draw) + " times in a row");
        }
    }
    interop::say(std::string{"READY turn="} + std::to_string(turn_socket.local_addr().port) +
                 " stun=" + std::to_string(stun_socket.local_addr().port));

    Relays relays;
    // The driver ends the server by closing its stdin. The thread outlives
    // this function's frame when it is detached, so `stop` is kept alive for
    // it and not the other way round.
    const auto stop = std::make_shared<std::atomic_bool>(false);
    std::thread input([stop] {
        std::string line;
        while (std::getline(std::cin, line)) {
        }
        stop->store(true);
    });

    const auto deadline = byoio::stun::Clock::now() + std::chrono::seconds(seconds);
    TimePoint::duration jump{};
    while (!stop->load() && byoio::stun::Clock::now() < deadline) {
        const auto real = byoio::stun::Clock::now();
        turn.set_now(real + jump);
        stun.set_now(real);

        std::vector<pollfd> polls{{turn_socket.fd(), POLLIN, 0}, {stun_socket.fd(), POLLIN, 0}};
        relays.watch(polls);
        // The TURN agent's deadlines are on its own clock, which may be ahead.
        std::vector<TimePoint> wakes{deadline};
        if (const auto t = turn.poll_timeout()) wakes.push_back(*t - jump);
        if (const auto t = stun.poll_timeout()) wakes.push_back(*t);
        const int ready = ::poll(polls.data(), polls.size(), wait_milliseconds(wakes, real));
        if (ready < 0) {
            if (errno == EINTR) continue;
            throw std::system_error(errno, std::system_category(), "poll");
        }

        if (polls[kTurnSocket].revents & POLLIN) {
            if (auto received = turn_socket.receive()) {
                turn.set_now(real + jump);
                (void)turn.handle_read({received->first, std::move(received->second)});
                if (expire_first_nonce && jump == TimePoint::duration::zero()) jump = kJump;
            }
        }
        if (polls[kStunSocket].revents & POLLIN) {
            if (auto received = stun_socket.receive()) {
                stun.set_now(real);
                (void)stun.handle_read({received->first, std::move(received->second)});
            }
        }

        const auto after = byoio::stun::Clock::now();
        turn.set_now(after + jump);
        stun.set_now(after);
        relays.deliver_peer_data(turn, after + jump, polls);
        (void)turn.handle_timeout(after + jump);
        (void)stun.handle_timeout(after);
        // Executing an action can raise another, so each is executed as it
        // comes out.
        for (;;) {
            const auto action = turn.poll_read();
            if (!action) break;
            relays.execute(turn, *action, after + jump);
        }
        while (const auto out = turn.poll_write()) turn_socket.sendto(out->to, to_span(out->bytes));
        while (const auto out = stun.poll_write()) stun_socket.sendto(out->to, to_span(out->bytes));
    }
    input.detach();
    interop::say("RESULT ok served");
    return 0;
}

[[noreturn]] void usage(std::string_view why) {
    interop::say(std::string{"RESULT fail usage: "} + std::string{why} +
                 ": auth_server <turn-port> <stun-port> <seconds> "
                 "[--nonce-expires-after-first-challenge]");
    std::exit(2);
}

std::uint16_t port_of(std::string_view given) {
    const bool digits =
        !given.empty() && std::all_of(given.begin(), given.end(),
                                      [](unsigned char c) { return std::isdigit(c) != 0; });
    int port = 0;
    const auto parsed = std::from_chars(given.begin(), given.end(), port);
    if (!digits || parsed.ec != std::errc{} || parsed.ptr != given.end() || port > 65535) {
        usage("a port is a number from 0 to 65535");
    }
    return static_cast<std::uint16_t>(port);
}

}  // namespace

int main(int argc, char** argv) try {
    if (argc < 4) usage("a TURN port, a STUN port and a number of seconds are wanted");
    const int seconds = std::atoi(argv[3]);
    if (seconds <= 0) usage("the number of seconds is positive");
    bool expire = false;
    for (int i = 4; i < argc; ++i) {
        if (std::string_view{argv[i]} != "--nonce-expires-after-first-challenge") usage(argv[i]);
        expire = true;
    }
    return serve(port_of(argv[1]), port_of(argv[2]), seconds, expire);
} catch (const std::exception& error) {
    interop::say(std::string{"RESULT fail "} + error.what());
    return 1;
}
