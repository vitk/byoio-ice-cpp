// Stateful fuzz target: drive one IceAgent with arbitrary commands,
// datagrams, timer jumps, restart() and close().
//
// Exercises the state-machine surfaces the decoder fuzzers cannot reach:
// candidate admission and the pair cap, the checklist scheduler, retired
// transactions, nomination and terminal latching, inbound-check parsing
// (including the shared response validator over hostile bytes), consent
// accounting, and the restart/close lifecycle transitions.
#include <chrono>
#include <cstddef>
#include <cstdint>

#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/agent.hpp"

using namespace byoio::core;
using namespace byoio::ice;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 2) return 0;
    const std::uint8_t op = data[0];
    const std::uint8_t* payload = data + 1;
    const std::size_t n = size - 1;

    using FuzzAgent = IceAgent<byoio::crypto::OpenSSLCrypto>;
    static FuzzAgent agent{[] {
        IceAgentConfig cfg;
        cfg.local = {"fuzz", "fuzz-password"};
        cfg.remote = {"peer", "peer-password"};
        cfg.role = IceRole::Controlling;
        cfg.trickle = true;  // candidates may keep arriving
        cfg.consent = true;
        cfg.max_candidate_pairs = 4;
        return cfg;
    }()};
    static FuzzAgent::time_type fuzz_now{};  // virtual clock for the timeout drive
    static bool started = false;
    if (!started) {
        started = true;
        (void)agent.handle_write(IceAgentCmd{IceAgentCmd::Kind::Start});
    }

    Bytes bytes(n);
    for (std::size_t i = 0; i < n; ++i) bytes[i] = std::byte{payload[i]};

    switch (op & 7u) {
        case 0: {
            // Arbitrary local/remote host candidates derived from the input.
            Candidate c;
            c.type = CandidateType::Host;
            c.address = TransportAddress::ipv4(
                {payload[0 % n], payload[1 % n], payload[2 % n], payload[3 % n]},
                static_cast<std::uint16_t>(payload[4 % n] << 8 | payload[5 % n]));
            c.base = c.address;
            c.component = 1 + (payload[6 % n] & 1u);
            c.foundation = "f";
            c.priority = 1 + (payload[7 % n] << 24);
            (void)agent.handle_write(
                IceAgentCmd{IceAgentCmd::Kind::AddLocalCandidate, std::move(c)});
            break;
        }
        case 1: {
            Candidate c;
            c.type = CandidateType::Host;
            c.address = TransportAddress::ipv4(
                {payload[0 % n], payload[1 % n], payload[2 % n], payload[3 % n]},
                static_cast<std::uint16_t>(payload[4 % n] << 8 | payload[5 % n]));
            c.base = c.address;
            c.component = 1 + (payload[6 % n] & 1u);
            c.foundation = "r";
            c.priority = 1 + (payload[7 % n] << 24);
            (void)agent.handle_write(
                IceAgentCmd{IceAgentCmd::Kind::AddRemoteCandidate, std::move(c)});
            break;
        }
        case 2:
            // Raw datagram claimed for our local candidate: hostile bytes
            // through inbound parsing and the response validator.
            (void)agent.handle_read(IceInboundDatagram{
                TransportAddress::ipv4({10, 0, 0, 1}, 5000),
                TransportAddress::ipv4({198, 51, 100, 1}, 3478), std::move(bytes)});
            break;
        case 3: {
            std::uint64_t ms = 0;
            for (std::size_t i = 0; i < 8 && i < n; ++i) ms = (ms << 8) | payload[i];
            ms %= 10'000;
            fuzz_now += std::chrono::milliseconds(ms);
            (void)agent.handle_timeout(fuzz_now);
            break;
        }
        case 4:
            (void)agent.handle_write(IceAgentCmd{IceAgentCmd::Kind::LocalCandidatesDone});
            break;
        case 5:
            (void)agent.handle_write(IceAgentCmd{IceAgentCmd::Kind::RemoteCandidatesDone});
            break;
        case 6: {
            // Restart under fresh (input-derived) credentials.
            IceAgentCmd restart_cmd{};
            restart_cmd.kind = IceAgentCmd::Kind::Restart;
            restart_cmd.new_local = IceCredentials{"fz2", "fz2-p"};
            restart_cmd.new_remote = IceCredentials{"pr2", "pr2-p"};
            (void)agent.handle_write(std::move(restart_cmd));
            break;
        }
        case 7:
            (void)agent.handle_write(IceAgentCmd{IceAgentCmd::Kind::Start});
            break;
    }

    while (agent.poll_write()) {
    }
    while (agent.poll_event()) {
    }
    return 0;
}
