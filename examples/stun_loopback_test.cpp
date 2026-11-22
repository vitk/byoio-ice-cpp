// stun-loopback-test — loopback integration of the blocking STUN client+server.
//
// Runs an StunServerAgent in a thread on 127.0.0.1:0 (ephemeral port), then runs
// an StunClientTransaction Binding in the main thread against it, and asserts
// the returned server-reflexive address equals the client socket's local
// address.  Exercises the real UDP adapter + OpenSSL crypto end to end.  Registered
// with ctest; exits 0 on success, 1 on failure.
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <future>
#include <stdexcept>
#include <thread>
#include <utility>

#include "byoio/core/transport_address.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/server.hpp"
#include "byoio/transport/blocking_udp.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::transport;

namespace {
int fail(const char* msg) {
    std::fprintf(stderr, "stun-loopback-test FAIL: %s\n", msg);
    return 1;
}
}  // namespace

// v0.6+ clock contract, exercised exactly as the README loop documents
// (set_now before every input; handle_timeout on timer): a transaction
// must retransmit no sooner than its RTO after the initial request. The
// pre-read set_now is the interesting one -- the server here never
// answers, so every readable event is noise and the machine's clock only
// advances through the contract's set_now calls.
static int clock_contract_check() {
    UdpSocket nothing;  // bound but never answered from
    nothing.open(Family::IPv4);
    nothing.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
    const auto nowhere = nothing.local_addr();

    struct CountingSock : UdpSocket {
        int* count;
        std::chrono::steady_clock::time_point* at;
        CountingSock(int* c, std::chrono::steady_clock::time_point* a) : count(c), at(a) {}
        void sendto(const TransportAddress& to, ByteSpan data) override {
            ++*count;
            if (*count <= 2) *at = std::chrono::steady_clock::now();
            UdpSocket::sendto(to, data);
        }
    };
    int sent = 0;
    std::chrono::steady_clock::time_point first{}, second{};
    CountingSock sock{&sent, &second};
    sock.open(Family::IPv4);
    sock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));

    const RetxPolicy policy{.rto = std::chrono::milliseconds(120),
                            .max_retrans = 1,
                            .backoff_factor = 1.0,
                            .final_wait_multiplier = 1.0};
    StunClientTransaction<> client{StunClientCmd{}, policy};
    StunClientCmd cmd;
    cmd.server = nowhere;

    // The README loop, verbatim shape. The idle gap makes the initial
    // arming clock-sensitive: without the set_now, the transaction would
    // arm from the construction-time clock, ~150 ms stale, and its first
    // retransmission would fire immediately.
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    client.set_now(std::chrono::steady_clock::now());
    (void)client.handle_write(cmd);
    while (auto out = client.poll_write()) sock.sendto(nowhere, to_span(out->bytes));
    if (sent >= 1) first = second;  // first datagram's timestamp

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
    while (std::chrono::steady_clock::now() < deadline && sent < 2) {
        auto wake = client.poll_timeout().value_or(deadline);
        if (wake > deadline) wake = deadline;
        if (sock.wait_readable(wake - std::chrono::steady_clock::now())) {
            if (auto dg = sock.recvfrom(2048)) {
                client.set_now(std::chrono::steady_clock::now());
                (void)client.handle_read({dg->first, std::move(dg->second)});
            }
        }
        client.handle_timeout(std::chrono::steady_clock::now());
        while (auto out = client.poll_write()) sock.sendto(nowhere, to_span(out->bytes));
    }
    if (sent < 2) return fail("clock contract: no retransmission within 500ms");
    const auto gap = second - first;
    if (gap < std::chrono::milliseconds(100)) {
        return fail("clock contract: retransmission fired early (stale clock)");
    }

    // Second leg: a real (delayed) CHALLENGE response must re-arm the
    // transaction through the loop's read branch, and the reissued
    // request's retransmission must keep its full RTO budget. A terminal
    // Success completed without re-arming, so the clock never mattered
    // (the v0.8.0 review's negative control).
    {
        UdpSocket peer;
        peer.open(Family::IPv4);
        peer.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
        const auto peer_addr = peer.local_addr();
        StunClientTransaction<> c2{StunClientCmd{}, policy};
        StunClientCmd cmd2;
        cmd2.server = peer_addr;
        cmd2.username = "clocktest";
        cmd2.password = "secret";
        cmd2.long_term = true;
        c2.set_now(std::chrono::steady_clock::now());
        (void)c2.handle_write(cmd2);
        TxnId txn{};
        while (auto out = c2.poll_write()) {
            sock.sendto(peer_addr, to_span(out->bytes));
            if (auto m = byoio::stun::decode(to_span(out->bytes))) txn = m.value().txn_id;
        }
        // Wait past one arming boundary, then answer with a 401 challenge.
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        StunMessage resp;
        resp.method = byoio::stun::kMethodBinding;
        resp.cls = byoio::stun::MsgClass::Error;
        resp.txn_id = txn;
        resp.attrs.push_back(byoio::stun::Attr{
            byoio::stun::kAttrErrorCode,
            byoio::stun::AttrValue{byoio::stun::ErrorCode{401, "Unauthenticated"}}});
        resp.attrs.push_back(byoio::stun::Attr{
            byoio::stun::kAttrRealm, byoio::stun::AttrValue{byoio::stun::TextAttr{"example.org"}}});
        resp.attrs.push_back(byoio::stun::Attr{
            byoio::stun::kAttrNonce, byoio::stun::AttrValue{byoio::stun::TextAttr{"nonce-1"}}});
        const auto encoded = byoio::stun::encode(resp);
        if (!encoded) return fail("clock contract: response encode failed");
        while (auto dg = peer.recvfrom(2048)) {
            peer.sendto(dg->first, to_span(encoded.value()));
            break;
        }
        // Drive the README loop: the reissued request's first retransmission
        // must sit a full RTO after the challenge's arrival.
        const auto done_by = std::chrono::steady_clock::now() + std::chrono::milliseconds(600);
        std::chrono::steady_clock::time_point reissue_at{}, retransmit_at{};
        bool reissued = false;
        while (std::chrono::steady_clock::now() < done_by) {
            auto wake = c2.poll_timeout().value_or(done_by);
            if (wake > done_by) wake = done_by;
            if (sock.wait_readable(wake - std::chrono::steady_clock::now())) {
                if (auto dg = sock.recvfrom(2048)) {
                    c2.set_now(std::chrono::steady_clock::now());
                    (void)c2.handle_read({dg->first, std::move(dg->second)});
                    while (auto out = c2.poll_write()) {
                        sock.sendto(peer_addr, to_span(out->bytes));
                        if (!reissued) {
                            reissued = true;
                            reissue_at = std::chrono::steady_clock::now();
                        }
                    }
                }
            }
            const bool had_reissue = reissued;
            c2.handle_timeout(std::chrono::steady_clock::now());
            while (auto out = c2.poll_write()) {
                sock.sendto(peer_addr, to_span(out->bytes));
                if (had_reissue && retransmit_at == std::chrono::steady_clock::time_point{}) {
                    retransmit_at = std::chrono::steady_clock::now();
                }
            }
            if (retransmit_at != std::chrono::steady_clock::time_point{}) break;
        }
        if (!reissued) return fail("clock contract: challenge did not reissue");
        if (retransmit_at == std::chrono::steady_clock::time_point{}) {
            return fail("clock contract: reissued request never retransmitted");
        }
        if (retransmit_at - reissue_at < std::chrono::milliseconds(100)) {
            return fail("clock contract: reissued retransmission fired early (stale clock)");
        }
    }
    return 0;
}

int main() {
    if (int rc = clock_contract_check()) return rc;
    // Self-check: the sockaddr conversions preserve the IPv6 scope id --
    // without it, a link-local address learned from recvfrom() round-trips
    // to an unservable scope 0 -- and reject unknown families instead of
    // silently decoding them as garbage IPv6.
    {
        TransportAddress ll;
        ll.family = Family::IPv6;
        Ipv6 ip;
        ip.octets[0] = 0xfe;
        ip.octets[1] = 0x80;
        ip.scope_id = 3;
        ll.ip = ip;
        ll.port = 5555;
        sockaddr_storage ss{};
        (void)to_sockaddr(ll, ss);
        const auto back = from_sockaddr(ss);
        if (!(back == ll) || std::get<Ipv6>(back.ip).scope_id != 3) {
            return fail("sockaddr IPv6 scope-id round-trip");
        }
        sockaddr_storage zero{};  // AF_UNSPEC
        bool threw = false;
        try {
            (void)from_sockaddr(zero);
        } catch (const std::invalid_argument&) {
            threw = true;
        }
        if (!threw) return fail("from_sockaddr accepts unsupported families");
    }

    std::promise<TransportAddress> bound;
    auto bound_fut = bound.get_future();
    std::atomic_bool stop{false};

    // Server thread: bind 127.0.0.1:0, publish the bound address, run the loop.
    std::thread srv([&]() {
        try {
            UdpSocket sock;
            sock.open(Family::IPv4);
            sock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
            bound.set_value(sock.local_addr());
            StunServerAgent<> agent;
            run_blocking_server(sock, agent, Clock::now() + std::chrono::seconds(5), stop);
        } catch (...) {
            bound.set_value(TransportAddress{});
        }
    });

    const TransportAddress server = bound_fut.get();
    if (server.port == 0) {
        stop = true;
        srv.join();
        return fail("server failed to bind");
    }

    // Let the server enter its recv loop.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    int rc = 0;
    try {
        UdpSocket csock;
        csock.open(Family::IPv4);
        // Bind to a concrete loopback address so getsockname reports 127.0.0.1
        // (an unbound socket reports 0.0.0.0), matching the server-reflexive IP.
        csock.bind(TransportAddress::ipv4({127, 0, 0, 1}, 0));
        StunClientTransaction<> client;
        StunClientCmd cmd;
        cmd.server = server;
        cmd.fingerprint = true;

        const auto result = run_blocking_client(client, csock, server, std::move(cmd),
                                                Clock::now() + std::chrono::seconds(3));
        if (!result) {
            rc = fail("no result within deadline");
        } else if (result->kind != StunClientEvent::Kind::Success) {
            rc = fail("expected Success");
        } else {
            const TransportAddress clocal = csock.local_addr();
            if (!(result->srflx == clocal)) {
                std::fprintf(stderr, "srflx %s != client local %s\n",
                             format_address(result->srflx).c_str(), format_address(clocal).c_str());
                rc = fail("srflx != client local address");
            } else {
                std::printf("stun-loopback-test PASS: srflx = %s\n",
                            format_address(result->srflx).c_str());
            }
        }
    } catch (const std::exception& e) {
        rc = fail(e.what());
    }

    stop = true;
    srv.join();
    return rc;
}
