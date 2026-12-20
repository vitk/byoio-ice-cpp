// auth_server: this library's two servers on loopback UDP sockets, for the
// interoperability driver (tests/run_coturn_auth.py). A TurnServerAgent
// listens on one socket and a StunServerAgent on another, both behind a
// policy that keeps a key under SHA-256 and one under MD5 and has no password
// to give, as a server that stores derived keys does. Every datagram either
// listening socket sends or receives is written as the lines of wire_log.hpp
// say.
//
//   auth_server <turn-port> <stun-port> <seconds> [--nonce-expires-after-first-challenge]
//       [--relay-tries=turn,stun,relay]
//
// Either port may be 0, for a free one; the READY line says what was bound.
// The two free ports are made to differ, since each socket sets SO_REUSEADDR
// and a datagram to a port two of them hold reaches one of them alone. The
// same port asked for by name twice is refused. The program ends with
// RESULT ok when <seconds> have passed or when its stdin closes.
//
// A relay socket is bound on 127.0.0.1 to a free port, and bound again while
// the system hands it an odd port when an even one was asked for, or the port
// of a listening socket or of a relay already held: with SO_REUSEADDR that
// bind succeeds, and while both are open a datagram to the port reaches one
// of them, whichever was bound last. The system hands out one of those ports
// about once in the size of the local port range for each, so
// --relay-tries=... has it happen on purpose: before the free ports, the
// relay is bound by name to the ports the list names, in its order, and each
// goes through what a free port drawn there goes through. turn and stun are
// the two listening sockets; relay is the relay held on the lowest port, and
// asks for a free port when none is held. Each refused is a line: RELAY
// <port> tried: bound, and taken. A try the system will not bind is one too
// (RELAY <port> tried: not bound), and so is a free port drawn on one of
// those ports (RELAY <port> drawn: taken), which is not to be seen outside a
// long run.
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
#include <array>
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
// How many times a relay socket is bound before the request is reported as
// one no socket could be bound for (examples/turn_echo.cpp has the same
// number and the same loop): the port the system picks is even half the time,
// and the longest run of odd ports seen in 20,000 binds on one host was 12.
// The first binds may be the tries of --relay-tries, each of which is refused.
constexpr unsigned kRelayBindAttempts = 64;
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
    // What one try of --relay-tries names: a listening socket's port, or the
    // port of a relay held.
    enum class Try { Turn, Stun, Relay };

    // `listeners`: the two listening sockets' ports. `tries`: what each relay
    // is bound to by name, in order, before a free port is kept.
    Relays(const std::array<std::uint16_t, 2>& listeners, const std::vector<Try>& tries)
        : listeners_(listeners), tries_(tries) {}

    // Does what the agent asked for, at the agent's own time `now`.
    void execute(TurnServerAgent<>& agent, const ServerAction& action, TimePoint now) {
        using Kind = ServerAction::Kind;
        switch (action.kind) {
            case Kind::AllocateRelaySocket: {
                // RFC 8656 §7.2: the server "allocates any available relayed
                // transport address", and a request it cannot satisfy is
                // answered 508. A request with EVEN-PORT and R = 0 is given an
                // even port, so the socket is bound again while the system
                // picks an odd one. A port a listening socket holds is not
                // available, and the map takes one relay to a port: a second
                // is refused by it, and so bound again. Every socket here sets
                // SO_REUSEADDR, so a bind to a port another holds succeeds, and
                // a datagram to the port then reaches one of the two,
                // whichever was bound last -- a socket refused is open for an
                // instant only, each attempt having a socket of its own,
                // closed as the attempt ends. If none of kRelayBindAttempts
                // binds keeps a socket, that is reported as a failure to bind,
                // which the agent answers 508.
                TransportAddress relayed;
                bool kept = false;
                for (unsigned attempt = 0; attempt < kRelayBindAttempts && !kept; ++attempt) {
                    // The tries come first. Each names a port that is taken,
                    // and is judged as a free port drawn there is.
                    const std::uint16_t asked =
                        attempt < tries_.size() ? asked_port(tries_[attempt]) : 0;
                    UdpSocket socket;
                    socket.open(Family::IPv4);
                    try {
                        socket.bind(TransportAddress::ipv4({127, 0, 0, 1}, asked));
                    } catch (const std::system_error& error) {
                        // A free port the system will not bind is a failure to
                        // bind. A try it will not bind is refused as well.
                        if (asked == 0) throw;
                        interop::say("RELAY " + std::to_string(asked) + " tried: not bound (" +
                                     error.code().message() + ")");
                        continue;
                    }
                    relayed = socket.local_addr();
                    const bool listener = std::find(listeners_.begin(), listeners_.end(),
                                                    relayed.port) != listeners_.end();
                    // The map takes one relay to a port and refuses a second
                    // on one it holds: that is what keeps a relay off it.
                    if (listener || !sockets_.emplace(relayed, std::move(socket)).second) {
                        interop::say("RELAY " + std::to_string(relayed.port) +
                                     (asked == 0 ? " drawn: taken" : " tried: bound, and taken"));
                        continue;
                    }
                    if (action.even_port && relayed.port % 2 != 0) {
                        sockets_.erase(relayed);  // an odd port, an even one asked for
                        continue;
                    }
                    kept = true;
                }
                TurnServerEvent event{};
                event.client = action.client;
                event.operation = action.operation;
                if (kept) {
                    event.kind = TurnServerEvent::Kind::RelaySocketBound;
                    event.relayed = relayed;
                } else {
                    event.kind = TurnServerEvent::Kind::RelaySocketError;
                }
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
    // The port a try names: a listening socket's, or the lowest a relay held
    // has. No relay held, a try of relay asks for a free port.
    [[nodiscard]] std::uint16_t asked_port(Try a_try) const {
        switch (a_try) {
            case Try::Turn:
                return listeners_[0];
            case Try::Stun:
                return listeners_[1];
            case Try::Relay:
                return sockets_.empty() ? 0 : sockets_.begin()->first.port;
        }
        return 0;
    }

    std::array<std::uint16_t, 2> listeners_;
    std::vector<Try> tries_;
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

int serve(std::uint16_t turn_port, std::uint16_t stun_port, int seconds, bool expire_first_nonce,
          const std::vector<Relays::Try>& tries) {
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

    Relays relays{{turn_socket.local_addr().port, stun_socket.local_addr().port}, tries};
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
                 "[--nonce-expires-after-first-challenge] [--relay-tries=turn,stun,relay]");
    std::exit(2);
}

constexpr std::string_view kRelayTries = "--relay-tries=";

// The tries a --relay-tries list names, in its order: turn, stun and relay,
// separated by commas. Anything else, or nothing, or a comma that ends the
// list, is no list.
std::vector<Relays::Try> relay_tries(std::string_view list) {
    std::vector<Relays::Try> tries;
    for (std::size_t at = 0; at <= list.size();) {
        const auto comma = list.find(',', at);
        const auto word = list.substr(at, comma == std::string_view::npos ? comma : comma - at);
        if (word == "turn") {
            tries.push_back(Relays::Try::Turn);
        } else if (word == "stun") {
            tries.push_back(Relays::Try::Stun);
        } else if (word == "relay") {
            tries.push_back(Relays::Try::Relay);
        } else {
            return {};
        }
        if (comma == std::string_view::npos) break;
        at = comma + 1;
    }
    return tries;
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
    std::vector<Relays::Try> tries;
    for (int i = 4; i < argc; ++i) {
        const std::string_view option{argv[i]};
        if (option == "--nonce-expires-after-first-challenge") {
            expire = true;
        } else if (option.starts_with(kRelayTries)) {
            // One list: two would name two orders.
            if (!tries.empty()) usage(option);
            tries = relay_tries(option.substr(kRelayTries.size()));
            if (tries.empty()) usage(option);
        } else {
            usage(option);
        }
    }
    return serve(port_of(argv[1]), port_of(argv[2]), seconds, expire, tries);
} catch (const std::exception& error) {
    interop::say(std::string{"RESULT fail "} + error.what());
    return 1;
}
