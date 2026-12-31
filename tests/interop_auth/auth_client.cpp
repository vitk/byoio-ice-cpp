// auth_client: this library's clients under long-term credentials, on a
// loopback UDP socket, for the interoperability driver
// (tests/run_coturn_auth.py). Every datagram the socket sends or receives is
// written as the lines of wire_log.hpp say, and every event a state machine
// reports is an EVENT line. What a server is made of is read from those
// datagrams by the driver, never from what this program thinks of them.
//
//   auth_client binding <port> [--retransmit-quickly] [--realm <realm> --nonce <nonce>]
//   auth_client turn <port> [--retransmit-quickly] [--wait-before-refresh <ms>]
//   auth_client even <port> [--reserve-pair | --token <hex>] [--retransmit-quickly]
//
// A binding with no realm and nonce starts as an anonymous request, as a
// client that knows nothing of the server does. With both it starts from the
// challenge they came from, as a client that keeps them does: after the
// server has retired that nonce, the request is answered 438. The username is
// alice and the password secret, in whatever realm the server names.
//
// A turn allocates, permits one peer, refreshes and deletes, and waits the
// given time before the refresh.
//
// An even allocates once and ends there (RFC 8656, Section 7.1): with
// EVEN-PORT and R = 0, with the R bit (--reserve-pair), or with the
// RESERVATION-TOKEN named by the sixteen hex digits after --token. Its RESULT
// line names the relayed address, and the token when the success carried one,
// as sixteen hex digits.
//
// A request is retransmitted on the schedule of RFC 8489 §6.2.1, which takes
// 39.5 seconds to give up. A response whose signature does not verify is
// discarded as if it never came, and the retransmissions go on (§9.2.5), so
// a run that is to see such a transaction end waits all of that. With
// --retransmit-quickly it lasts under a second; nothing else changes.
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>

#include "byoio/core/bytes.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/transport/blocking_udp.hpp"
#include "byoio/turn/client.hpp"
#include "wire_log.hpp"

namespace {

using byoio::core::to_span;
using byoio::core::TransportAddress;
using byoio::stun::StunClientCmd;
using byoio::stun::StunClientEvent;
using byoio::stun::StunClientTransaction;
using byoio::transport::Clock;
using byoio::transport::TimePoint;
using byoio::transport::UdpSocket;
using byoio::turn::TurnClient;
using byoio::turn::TurnClientCmd;
using byoio::turn::TurnClientEvent;

constexpr std::string_view kUser = "alice";
constexpr std::string_view kRealm = "example.org";
constexpr std::string_view kPassword = "secret";
// No step of a loopback exchange takes a second; one that has not ended by
// then is reported as what it is, and not waited for.
constexpr auto kStepTime = std::chrono::seconds(5);
// --retransmit-quickly: three retransmissions 100, 300 and 700 ms out, and
// the last wait 100 ms.
constexpr byoio::stun::RetxPolicy kQuickRetx{std::chrono::milliseconds(100), 3, 2.0, {}, 1.0};

[[noreturn]] void usage(std::string_view why) {
    interop::say(
        std::string{"RESULT fail usage: "} + std::string{why} +
        ": auth_client binding <port> [--retransmit-quickly] [--realm <realm> --nonce <nonce>] | "
        "auth_client turn <port> [--retransmit-quickly] [--wait-before-refresh <ms>] | "
        "auth_client even <port> [--reserve-pair | --token <hex>] [--retransmit-quickly]");
    std::exit(2);
}

// A decimal number in [0, max], of the digits of `given` and nothing else.
long number(std::string_view given, long max) {
    long value = 0;
    const auto parsed = std::from_chars(given.begin(), given.end(), value);
    if (given.empty() || parsed.ec != std::errc{} || parsed.ptr != given.end() || value < 0 ||
        value > max) {
        usage("not a number from 0 to " + std::to_string(max) + ": " + std::string{given});
    }
    return value;
}

// A loopback address with this port.
TransportAddress local(std::uint16_t port) {
    return TransportAddress::ipv4({127, 0, 0, 1}, port);
}

// A socket bound to a free loopback port.
template <class Socket>
Socket bound_socket() {
    Socket socket;
    socket.open(byoio::core::Family::IPv4);
    socket.bind(local(0));
    return socket;
}

const char* name(StunClientEvent::Kind kind) {
    switch (kind) {
        case StunClientEvent::Kind::Success:
            return "Success";
        case StunClientEvent::Kind::Error:
            return "Error";
        case StunClientEvent::Kind::AlternateServer:
            return "AlternateServer";
        case StunClientEvent::Kind::Timeout:
            return "Timeout";
    }
    return "?";
}

const char* name(TurnClientEvent::Kind kind) {
    switch (kind) {
        case TurnClientEvent::Kind::Allocated:
            return "Allocated";
        case TurnClientEvent::Kind::AllocationRefreshed:
            return "AllocationRefreshed";
        case TurnClientEvent::Kind::PermissionOk:
            return "PermissionOk";
        case TurnClientEvent::Kind::PermissionError:
            return "PermissionError";
        case TurnClientEvent::Kind::ChannelBound:
            return "ChannelBound";
        case TurnClientEvent::Kind::DataFromPeer:
            return "DataFromPeer";
        case TurnClientEvent::Kind::AllocationClosed:
            return "AllocationClosed";
        case TurnClientEvent::Kind::Error:
            return "Error";
        case TurnClientEvent::Kind::PermissionExpired:
            return "PermissionExpired";
        case TurnClientEvent::Kind::ChannelExpired:
            return "ChannelExpired";
        case TurnClientEvent::Kind::PeerIcmp:
            return "PeerIcmp";
    }
    return "?";
}

// How long to wait, in milliseconds, until `wake`: never negative, and never
// more than 200 ms, so that writes and timeouts are attended to.
int wait_milliseconds(TimePoint wake) {
    const auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(wake - Clock::now());
    return static_cast<int>(
        std::clamp(wait, std::chrono::milliseconds::zero(), std::chrono::milliseconds(200))
            .count());
}

// The next time the loop should wake for `machine` if that is before
// `deadline`.
template <class Machine>
TimePoint wake_of(Machine& machine, TimePoint deadline) {
    if (const auto next = machine.poll_timeout(); next && *next < deadline) return *next;
    return deadline;
}

// One Binding transaction, driven as byoio::transport::run_blocking_client()
// drives one, over a socket whose datagrams are written as they cross it.
// Nothing when the step's time passed and the transaction reported no event.
std::optional<StunClientEvent> binding(interop::LoggedSocket& socket, TransportAddress server,
                                       StunClientCmd cmd, byoio::stun::RetxPolicy policy) {
    // The retransmission policy is fixed at construction; the command goes
    // in with the write below.
    StunClientTransaction<> client{StunClientCmd{}, policy};
    const auto deadline = Clock::now() + kStepTime;
    const auto drain = [&] {
        while (const auto out = client.poll_write()) socket.sendto(server, to_span(out->bytes));
    };
    // The clock is set before the write: it arms the retransmissions.
    client.set_now(Clock::now());
    (void)client.handle_write(std::move(cmd));
    drain();
    for (;;) {
        if (auto event = client.poll_read()) return event;
        if (Clock::now() >= deadline) break;
        client.set_now(Clock::now());
        client.handle_timeout(Clock::now());
        drain();
        // A transaction that has given up reports here, as in
        // run_blocking_client(): looked for only at the top of the loop, the
        // report waited for the step's time.
        if (auto event = client.poll_read()) return event;
        if (!socket.wait_readable(wake_of(client, deadline) - Clock::now())) continue;
        if (auto received = socket.receive()) {
            // And before the read: a challenge answered arms a retransmission.
            client.set_now(Clock::now());
            (void)client.handle_read({received->first, std::move(received->second)});
            drain();
        }
    }
    return std::nullopt;
}

int run_binding(std::uint16_t port, std::string_view realm, std::string_view nonce, bool quick) {
    if (realm.empty() != nonce.empty()) usage("a realm and a nonce come together");
    auto socket = bound_socket<interop::LoggedSocket>();
    socket.name = "client";
    StunClientCmd cmd;
    cmd.server = local(port);
    cmd.username = std::string{kUser};
    cmd.password = std::string{kPassword};
    cmd.long_term = true;
    cmd.realm = std::string{realm};
    cmd.nonce = std::string{nonce};
    const auto server = cmd.server;
    const auto event = binding(socket, server, std::move(cmd),
                               quick ? kQuickRetx : byoio::stun::kDefaultRetxPolicy);
    if (!event) {
        interop::say("RESULT fail binding: no event before the step's time");
        return 1;
    }
    interop::say(std::string{"EVENT binding "} + name(event->kind) +
                 " code=" + std::to_string(event->error_code) +
                 " detail=" + event->error.message.value_or(""));
    if (event->kind != StunClientEvent::Kind::Success) {
        interop::say(std::string{"RESULT fail binding: "} + name(event->kind));
        return 1;
    }
    interop::say("RESULT ok binding " + interop::address(event->srflx));
    return 0;
}

// Drives the client until it reports `expected`, and logs every event it
// reports on the way. An error ends the wait with that error. Nothing when
// the step's time passed first.
std::optional<TurnClientEvent> wait_for(TurnClient<>& client, interop::LoggedSocket& socket,
                                        TransportAddress server, TurnClientEvent::Kind expected) {
    const auto deadline = Clock::now() + kStepTime;
    const auto drain = [&] {
        while (const auto out = client.poll_write()) socket.sendto(server, to_span(out->bytes));
    };
    for (;;) {
        client.set_now(Clock::now());
        client.handle_timeout(Clock::now());
        drain();
        while (auto event = client.poll_read()) {
            interop::say(std::string{"EVENT turn "} + name(event->kind) +
                         " code=" + std::to_string(event->error.code) +
                         " detail=" + event->error.message.value_or(""));
            const bool failed = event->kind == TurnClientEvent::Kind::Error ||
                                event->kind == TurnClientEvent::Kind::PermissionError;
            if (event->kind == expected || failed) return event;
        }
        if (Clock::now() >= deadline) return std::nullopt;
        pollfd poll{socket.fd(), POLLIN, 0};
        const int ready = ::poll(&poll, 1, wait_milliseconds(wake_of(client, deadline)));
        if (ready < 0) {
            if (errno == EINTR) continue;
            throw std::system_error(errno, std::system_category(), "poll");
        }
        if ((poll.revents & POLLIN) == 0) continue;
        if (auto received = socket.receive()) {
            client.set_now(Clock::now());
            (void)client.handle_read({received->first, std::move(received->second)});
        }
    }
}

// A command with every field set.
TurnClientCmd command(TurnClientCmd::Kind kind, TransportAddress peer = {}) {
    return {.kind = kind,
            .peer = peer,
            .channel = 0,
            .data = {},
            .lifetime = {},
            .requested_family = {},
            .reservation_token = {},
            .even_port = false,
            .reserve_pair = false};
}

// One command, then its event. Whether the event was the one expected.
bool step(const char* what, TurnClient<>& client, interop::LoggedSocket& socket,
          TransportAddress server, TurnClientCmd cmd, TurnClientEvent::Kind expected) {
    // The clock is set before the write: it arms the retransmissions.
    client.set_now(Clock::now());
    (void)client.handle_write(std::move(cmd));
    const auto event = wait_for(client, socket, server, expected);
    if (!event) {
        interop::say(std::string{"RESULT fail turn: no event for "} + what +
                     " before the step's time");
        return false;
    }
    if (event->kind != expected) {
        interop::say(std::string{"RESULT fail turn: "} + name(event->kind) + " for " + what);
        return false;
    }
    return true;
}

int run_turn(std::uint16_t port, std::optional<std::chrono::milliseconds> wait_before_refresh,
             bool quick) {
    auto socket = bound_socket<interop::LoggedSocket>();
    socket.name = "client";
    const auto peer_socket = bound_socket<UdpSocket>();
    const auto server = local(port);
    TurnClient<>::Credentials creds;
    creds.username = std::string{kUser};
    creds.realm = std::string{kRealm};
    creds.password = std::string{kPassword};
    TurnClient<> client{server, std::move(creds),
                        quick ? kQuickRetx : byoio::stun::kDefaultRetxPolicy};
    const auto peer = peer_socket.local_addr();

    if (!step("Allocate", client, socket, server, command(TurnClientCmd::Kind::Allocate),
              TurnClientEvent::Kind::Allocated)) {
        return 1;
    }
    if (!step("CreatePermission", client, socket, server,
              command(TurnClientCmd::Kind::CreatePermission, peer),
              TurnClientEvent::Kind::PermissionOk)) {
        return 1;
    }
    if (wait_before_refresh) std::this_thread::sleep_for(*wait_before_refresh);
    if (!step("Refresh", client, socket, server, command(TurnClientCmd::Kind::Refresh),
              TurnClientEvent::Kind::AllocationRefreshed)) {
        return 1;
    }
    if (!step("Delete", client, socket, server, command(TurnClientCmd::Kind::Delete),
              TurnClientEvent::Kind::AllocationClosed)) {
        return 1;
    }
    interop::say("RESULT ok turn");
    return 0;
}

// A token of sixteen hex digits; nothing for what is not one.
std::optional<std::uint64_t> token_of(std::string_view hex) {
    std::uint64_t value = 0;
    const auto parsed = std::from_chars(hex.begin(), hex.end(), value, 16);
    if (hex.size() != 16 || parsed.ec != std::errc{} || parsed.ptr != hex.end())
        return std::nullopt;
    return value;
}

// A token as sixteen hex digits, the leading zeros among them: a
// RESERVATION-TOKEN is eight bytes on the wire (RFC 8656, Section 18.10),
// and token_of() reads sixteen. std::to_chars writes a number's digits
// alone, so a token that starts with a zero nibble came out in fifteen, and
// the driver's S9, which holds this line to the wire, failed 4 times in 120
// runs when measured.
std::string hex_of(std::uint64_t token) {
    char digits[16];
    const auto [end, error] = std::to_chars(digits, digits + sizeof(digits), token, 16);
    (void)error;
    return std::string(static_cast<std::size_t>(digits + sizeof(digits) - end), '0') +
           std::string{digits, end};
}

// One Allocate, asking for an even relayed port, for a reserved pair, or for
// the port a token reserved (RFC 8656, Section 7.1). The run ends on its
// event, which the wire says more of than the RESULT line does.
int run_even(std::uint16_t port, bool reserve_pair, std::optional<std::uint64_t> token,
             bool quick) {
    if (reserve_pair && token) usage("--reserve-pair and --token name two Allocates, not one");
    auto socket = bound_socket<interop::LoggedSocket>();
    socket.name = "client";
    const auto server = local(port);
    TurnClient<>::Credentials creds;
    creds.username = std::string{kUser};
    creds.realm = std::string{kRealm};
    creds.password = std::string{kPassword};
    TurnClient<> client{server, std::move(creds),
                        quick ? kQuickRetx : byoio::stun::kDefaultRetxPolicy};
    auto cmd = command(TurnClientCmd::Kind::Allocate);
    cmd.even_port = !token.has_value();
    cmd.reserve_pair = reserve_pair;
    cmd.reservation_token = token;
    client.set_now(Clock::now());
    const auto accepted = client.handle_write(std::move(cmd));
    if (!accepted) {
        interop::say(std::string{"RESULT fail even: refused: "} +
                     accepted.error().message.value_or(""));
        return 1;
    }
    const auto event = wait_for(client, socket, server, TurnClientEvent::Kind::Allocated);
    if (!event) {
        interop::say("RESULT fail even: no event before the step's time");
        return 1;
    }
    if (event->kind != TurnClientEvent::Kind::Allocated) {
        interop::say(std::string{"RESULT fail even: "} + name(event->kind));
        return 1;
    }
    interop::say(std::string{"RESULT ok even "} + interop::address(event->relayed) +
                 (event->reservation_token ? " token " + hex_of(*event->reservation_token) : ""));
    return 0;
}

}  // namespace

int main(int argc, char** argv) try {
    if (argc < 3) usage("a kind of client and a port are wanted");
    const std::string_view kind{argv[1]};
    const auto port = static_cast<std::uint16_t>(number(argv[2], 65535));
    bool quick = false;
    if (kind == "binding") {
        std::string_view realm;
        std::string_view nonce;
        for (int i = 3; i < argc; ++i) {
            if (std::string_view{argv[i]} == "--realm" && i + 1 < argc) {
                realm = argv[++i];
            } else if (std::string_view{argv[i]} == "--nonce" && i + 1 < argc) {
                nonce = argv[++i];
            } else if (std::string_view{argv[i]} == "--retransmit-quickly") {
                quick = true;
            } else {
                usage(argv[i]);
            }
        }
        return run_binding(port, realm, nonce, quick);
    }
    if (kind == "turn") {
        std::optional<std::chrono::milliseconds> wait;
        for (int i = 3; i < argc; ++i) {
            if (std::string_view{argv[i]} == "--wait-before-refresh" && i + 1 < argc) {
                wait = std::chrono::milliseconds(number(argv[++i], 60000));
            } else if (std::string_view{argv[i]} == "--retransmit-quickly") {
                quick = true;
            } else {
                usage(argv[i]);
            }
        }
        return run_turn(port, wait, quick);
    }
    if (kind == "even") {
        bool reserve_pair = false;
        std::optional<std::uint64_t> token;
        for (int i = 3; i < argc; ++i) {
            if (std::string_view{argv[i]} == "--reserve-pair") {
                reserve_pair = true;
            } else if (std::string_view{argv[i]} == "--token" && i + 1 < argc) {
                token = token_of(argv[++i]);
                if (!token) usage("not sixteen hex digits: " + std::string{argv[i]});
            } else if (std::string_view{argv[i]} == "--retransmit-quickly") {
                quick = true;
            } else {
                usage(argv[i]);
            }
        }
        return run_even(port, reserve_pair, token, quick);
    }
    usage(argv[1]);
} catch (const std::exception& error) {
    interop::say(std::string{"RESULT fail "} + error.what());
    return 1;
}
