// ice-echo — self-contained loopback integration of CandidateGatherer + IceAgent.
//
// Two IceAgents (Alice=Controlling, Bob=Controlled) each gather a single host
// candidate via CandidateGatherer from a real loopback UDP socket, exchange
// candidates/credentials in-process (standing in for an SDP offer/answer
// exchange), and run RFC 8445 connectivity checks over real loopback UDP
// until both sides report Completed. No STUN/TURN server is needed since
// gathering here only produces host candidates.
//
// This is the M11b ice-echo example: it exercises the CandidateGatherer ->
// IceAgent wiring (gather, drain GatheredCandidate events, feed
// add_local_candidate()/local_candidates_done() into a trickle-enabled
// agent) end to end with real sockets, the ICE analog of turn_echo.cpp.
// Registered with ctest; exits 0 on success, 1 on failure.
#include <poll.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <exception>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "byoio/core/transport_address.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/gather.hpp"
#include "byoio/transport/blocking_udp.hpp"

using namespace byoio::core;
using namespace byoio::ice;
using namespace byoio::transport;

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "ice-echo FAIL: %s\n", msg);
    return 1;
}

// Gather a single host candidate from `sock`'s bound address. No STUN/TURN
// servers are configured, so this completes synchronously with no I/O.
Candidate gather_host_candidate(UdpSocket& sock, std::uint16_t component) {
    GatherConfig cfg;
    cfg.component = component;
    cfg.include_loopback = true;  // this example only ever runs on 127.0.0.1
    CandidateGatherer<> gatherer{cfg};
    gatherer.set_now(Clock::now());  // clock contract: stamp before writes
    (void)gatherer.handle_write(start_gathering());
    (void)gatherer.poll_event();  // EnumerateInterfacesRequest
    gatherer.set_now(Clock::now());
    (void)gatherer.handle_write(supply_interfaces({InterfaceAddress{sock.local_addr()}}));

    std::optional<Candidate> host;
    while (auto ev = gatherer.poll_read()) {
        if (ev->kind == GatheredCandidate::Kind::Candidate) host = ev->candidate;
    }
    if (!host) throw std::runtime_error("gathering produced no host candidate");
    return *host;
}

}  // namespace

int main() try {
    const TransportAddress any4 = TransportAddress::ipv4({127, 0, 0, 1}, 0);

    UdpSocket alice_sock;
    alice_sock.open(Family::IPv4);
    alice_sock.bind(any4);

    UdpSocket bob_sock;
    bob_sock.open(Family::IPv4);
    bob_sock.bind(any4);

    const Candidate alice_host = gather_host_candidate(alice_sock, kComponentRtp);
    const Candidate bob_host = gather_host_candidate(bob_sock, kComponentRtp);
    std::printf("ice-echo: Alice host candidate %s\n", format_address(alice_host.address).c_str());
    std::printf("ice-echo: Bob host candidate %s\n", format_address(bob_host.address).c_str());

    IceAgentConfig alice_cfg;
    alice_cfg.local = {"aufrag", "apwd"};
    alice_cfg.remote = {"bufrag", "bpwd"};
    alice_cfg.role = IceRole::Controlling;
    alice_cfg.tiebreaker = 0x1122334455667788ull;
    alice_cfg.trickle = true;

    IceAgentConfig bob_cfg;
    bob_cfg.local = {"bufrag", "bpwd"};
    bob_cfg.remote = {"aufrag", "apwd"};
    bob_cfg.role = IceRole::Controlled;
    bob_cfg.tiebreaker = 0x8877665544332211ull;
    bob_cfg.trickle = true;

    IceAgent<> alice{alice_cfg};
    IceAgent<> bob{bob_cfg};

    // Trickle usage: Start() first, then add candidates as they arrive from
    // gathering (here, all at once since it's host-only and synchronous) and
    // signal each side's candidate generation is complete.
    alice.set_now(Clock::now());
    bob.set_now(Clock::now());
    (void)alice.handle_write(start_ice_checks());
    (void)bob.handle_write(start_ice_checks());
    (void)alice.handle_write(add_local_candidate(alice_host));
    (void)alice.handle_write(add_remote_candidate(bob_host));
    (void)alice.handle_write(local_candidates_done());
    (void)alice.handle_write(remote_candidates_done());
    (void)bob.handle_write(add_local_candidate(bob_host));
    (void)bob.handle_write(add_remote_candidate(alice_host));
    (void)bob.handle_write(local_candidates_done());
    (void)bob.handle_write(remote_candidates_done());

    bool alice_done = false;
    bool bob_done = false;
    int rc = 0;

    auto drain = [&](IceAgent<>& agent, UdpSocket& sock, const char* who, bool& done) {
        while (auto out = agent.poll_write()) sock.sendto(out->to, to_span(out->bytes));
        while (auto ev = agent.poll_read()) {
            switch (ev->kind) {
                case IceAgentEvent::Kind::Nominated:
                    std::fprintf(stderr, "ice-echo: %s nominated component %u -> %s\n", who,
                                 ev->component, format_address(ev->remote).c_str());
                    break;
                case IceAgentEvent::Kind::Completed:
                    std::fprintf(stderr, "ice-echo: %s Completed\n", who);
                    done = true;
                    break;
                case IceAgentEvent::Kind::Failed:
                    rc = fail((std::string(who) + " ICE Failed").c_str());
                    done = true;
                    break;
                case IceAgentEvent::Kind::ConsentLost:
                    break;
            }
        }
    };

    const auto deadline = Clock::now() + std::chrono::seconds(10);
    drain(alice, alice_sock, "Alice", alice_done);
    drain(bob, bob_sock, "Bob", bob_done);

    while (rc == 0 && !(alice_done && bob_done) && Clock::now() < deadline) {
        const auto now = Clock::now();
        (void)alice.handle_timeout(now);
        (void)bob.handle_timeout(now);
        drain(alice, alice_sock, "Alice", alice_done);
        drain(bob, bob_sock, "Bob", bob_done);

        TimePoint wake = deadline;
        if (auto t = alice.poll_timeout(); t && *t < wake) wake = *t;
        if (auto t = bob.poll_timeout(); t && *t < wake) wake = *t;
        auto wait = std::chrono::duration_cast<std::chrono::milliseconds>(wake - Clock::now());
        if (wait < std::chrono::milliseconds(0)) wait = std::chrono::milliseconds(0);
        if (wait > std::chrono::milliseconds(50)) wait = std::chrono::milliseconds(50);

        pollfd pfds[2];
        pfds[0].fd = alice_sock.fd();
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = bob_sock.fd();
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        const int r = ::poll(pfds, 2, static_cast<int>(wait.count()));
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = fail("poll() failed");
            break;
        }
        if (pfds[0].revents & POLLIN) {
            if (auto dg = alice_sock.recvfrom(2048)) {
                alice.set_now(Clock::now());  // clock contract: stamp before reads
                (void)alice.handle_read(
                    IceInboundDatagram{alice_sock.local_addr(), dg->first, std::move(dg->second)});
            }
        }
        if (pfds[1].revents & POLLIN) {
            if (auto dg = bob_sock.recvfrom(2048)) {
                bob.set_now(Clock::now());
                (void)bob.handle_read(
                    IceInboundDatagram{bob_sock.local_addr(), dg->first, std::move(dg->second)});
            }
        }
        drain(alice, alice_sock, "Alice", alice_done);
        drain(bob, bob_sock, "Bob", bob_done);
    }

    if (rc != 0) return rc;
    if (!(alice_done && bob_done)) return fail("timed out waiting for both sides to Complete");

    std::printf("ice-echo PASS: both agents completed ICE over loopback\n");
    return 0;
} catch (const std::exception& error) {
    return fail(error.what());
}
