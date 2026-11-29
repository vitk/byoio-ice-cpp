// Stateful fuzz target: drive one IceAgent with arbitrary commands,
// datagrams, timer jumps, restart() and close().
//
// Exercises the state-machine surfaces the decoder fuzzers cannot reach:
// candidate admission and the pair cap, the checklist scheduler, retired
// transactions, nomination and terminal latching, inbound-check parsing
// (including the shared response validator over hostile bytes), consent
// accounting, and the restart/close lifecycle transitions.
//
// Reachability: raw bytes alone never authenticate, so a feedback loop
// answers the agent's own outbound checks (success, role-conflict, or
// silence, chosen per datagram from input bits) and injects authenticated
// inbound checks from addresses the registries saw real candidates use.
// The success/nomination/487-repair/triggered-check/consent paths are
// therefore live state that the hostile ops then mutate around. Time is
// the agent's own model: epoch-origin, advanced only by handle_timeout
// (checks are created inside handle_timeout, after the clock is stamped).
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/check.hpp"

using namespace byoio::core;
using namespace byoio::ice;

namespace {
using FuzzAgent = IceAgent<byoio::crypto::OpenSSLCrypto>;
FuzzAgent agent{[] {
    IceAgentConfig cfg;
    cfg.local = {"fuzz", "fuzz-password"};
    cfg.remote = {"peer", "peer-password"};
    cfg.role = IceRole::Controlling;
    cfg.trickle = true;  // candidates may keep arriving
    cfg.consent = true;
    cfg.max_candidate_pairs = 4;
    return cfg;
}()};
byoio::crypto::OpenSSLCrypto crypto;

// Who the feedback loop plays (the peer) and what the agent currently is
// (updated on restart, so post-restart checks still authenticate).
IceCredentials me{"peer", "peer-password"};
IceCredentials them{"fuzz", "fuzz-password"};

// Observable-effect counters for fuzz/reachability regression checks: the
// crash-smoke CTest gate cannot tell a do-nothing target from a real one,
// so the reachability test replays the committed seeds and asserts these.
unsigned ev_nominated = 0, ev_completed = 0, ev_failed = 0, ev_checks_answered = 0,
         ev_role_conflict = 0, ev_consent = 0;
// RFC 7675 consent checks are the only Requests a completed full agent
// still emits; the feedback loop counts them only while the CURRENT
// generation is Completed (a restart resets it -- counting post-restart
// ordinary checks as consent was the v0.9.0 false positive).
bool generation_completed = false;
// Bumped on every Restart: correlates repair observations with the
// generation the conflict was delivered in.
std::uint64_t current_generation = 0;
// Role-repair evidence: the txn id of the check we answered with a 487.
// Repair is counted only when the agent's NEXT emitted request carries a
// DIFFERENT txn id (the replacement check) while the generation is
// unchanged and not yet Completed -- consent traffic and post-restart
// ordinary checks (same or later generation, Completed state) do not
// count (the v0.11.0 false positive).
byoio::stun::TxnId conflicted_txn{};
bool conflicted_txn_live = false;
bool conflicted_pre_completion = false;  // the 487'd request was an ordinary check
std::uint64_t conflicted_generation = 0;
// The agent's role observed at 487 delivery: repair is only counted when
// the agent's CURRENT role differs from it (the agent processed the
// conflict and switched). A different txn id alone was satisfiable by an
// unrelated check -- the v0.12.0 false positive (repair=1 with zero
// actual role changes in the withheld-delivery control).
IceRole role_at_conflict = IceRole::Controlling;

// Addresses real candidates used (local bases and remote targets), so the
// feedback loop speaks from places the checklist actually knows about.
std::vector<TransportAddress> local_addrs, remote_addrs;
void remember(std::vector<TransportAddress>& v, TransportAddress a) {
    for (const auto& x : v)
        if (x == a) return;
    if (v.size() >= 16) v.erase(v.begin());
    v.push_back(a);
}
TransportAddress pick(const std::vector<TransportAddress>& v, const std::uint8_t* p,
                      std::size_t n) {
    if (!v.empty()) return v[p[0 % n] % v.size()];
    return TransportAddress::ipv4({198, 51, 100, p[1 % n]},
                                  static_cast<std::uint16_t>(p[2 % n] << 8 | p[3 % n]));
}

// Answer one outbound check (or stay silent / role-conflict, per bits):
// the response is signed with the peer password the agent expects, comes
// from the address the check targeted, and maps either the symmetric
// local base or an input-derived address (the peer-reflexive path).
void answer(const IceOutboundDatagram& dg, const std::uint8_t* p, std::size_t n) {
    auto m = byoio::stun::decode(to_span(dg.bytes));
    if (!m || m.value().cls != byoio::stun::MsgClass::Request ||
        m.value().method != byoio::stun::kMethodBinding) {
        return;
    }
    const auto bits = p[0 % n];
    // A live conflict marker means the previous check was 487'd: answer the
    // replacement cooperatively (success) so a conflict ping-pong cannot
    // starve completion -- one conflict per session exercises the repair.
    const unsigned mode = conflicted_txn_live ? 0u : bits % 3u;
    if (mode == 2u) return;  // silence: exercise the retransmit path
    ++ev_checks_answered;
    if (generation_completed) ++ev_consent;
    // Transaction-specific role-repair processing: the request being
    // answered is a REPLACEMENT for a check we 487'd (different txn id,
    // same generation, repair still live). Consent traffic answers the
    // same txn repeatedly and post-restart checks change generation, so
    // neither counts (the v0.11.0 false positives).
    if (conflicted_txn_live && conflicted_generation == current_generation &&
        m.value().txn_id == conflicted_txn) {
        // The ORIGINAL transaction is being answered (a retransmission we
        // now answer cooperatively): it succeeded without conflict
        // processing -- the marker is stale.
        conflicted_txn_live = false;
    }
    if (conflicted_txn_live && conflicted_pre_completion &&
        conflicted_generation == current_generation && m.value().txn_id != conflicted_txn &&
        agent.role() != role_at_conflict) {
        // Causal repair: a different txn (the replacement check) observed
        // WHILE the agent's role actually changed from what it was at 487
        // delivery.
        ++ev_role_conflict;
        conflicted_txn_live = false;
    }
    if (mode == 1u) {
        auto resp = build_role_conflict_response(m.value().txn_id, me.pwd, crypto);
        if (resp) {
            conflicted_txn = m.value().txn_id;
            conflicted_txn_live = true;
            conflicted_pre_completion = !generation_completed;
            conflicted_generation = current_generation;
            role_at_conflict = agent.role();
            (void)agent.handle_read(IceInboundDatagram{dg.local, dg.to, std::move(resp.value())});
        }
        return;
    }
    const TransportAddress mapped =
        (bits & 0x10u)
            ? TransportAddress::ipv4({198, 18, p[1 % n]},
                                     static_cast<std::uint16_t>(p[2 % n] << 8 | p[3 % n]))
            : dg.local;  // symmetric: confirms the known pair
    auto resp = build_check_success_response(m.value().txn_id, mapped, me.pwd, crypto);
    if (resp) {
        (void)agent.handle_read(IceInboundDatagram{dg.local, dg.to, std::move(resp.value())});
    }
}

// One authenticated inbound check from a (possibly input-derived) remote
// address: role and USE-CANDIDATE chosen from input bits, so the agent's
// responder side, triggered checks, nomination and role-conflict repair
// all run against real credentials.
void inject_check(const std::uint8_t* p, std::size_t n) {
    auto req = build_check_request(
        byoio::stun::random_txn_id(crypto), me.ufrag, them, 1u + (p[4 % n] << 24),
        (p[5 % n] & 1u) ? IceRole::Controlling : IceRole::Controlled,
        (static_cast<std::uint64_t>(p[6 % n]) << 32) | p[7 % n], (p[8 % n] & 1u) != 0, crypto);
    if (!req) return;
    (void)agent.handle_read(IceInboundDatagram{pick(local_addrs, p, n), pick(remote_addrs, p, n),
                                               std::move(req.value())});
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 2) return 0;
    const std::uint8_t op = data[0];
    const std::uint8_t* payload = data + 1;
    const std::size_t n = size - 1;

    static FuzzAgent::time_type fuzz_now{};  // virtual clock for the timeout drive
    static bool started = false;
    bool did_bootstrap = false;  // case 7: consent drive runs post-feedback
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
            remember(local_addrs, c.base);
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
            remember(remote_addrs, c.address);
            (void)agent.handle_write(
                IceAgentCmd{IceAgentCmd::Kind::AddRemoteCandidate, std::move(c)});
            break;
        }
        case 2:
            // Raw datagram claimed for a local base the agent owns (when
            // one exists): hostile bytes through inbound parsing and the
            // response validator.
            (void)agent.handle_read(IceInboundDatagram{
                pick(local_addrs, payload, n),
                TransportAddress::ipv4({198, 51, 100, payload[0 % n]},
                                       static_cast<std::uint16_t>(payload[1 % n] << 8 | 3)),
                std::move(bytes)});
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
            // Restart under fresh credentials; the feedback loop's view of
            // who the agent is swaps with it, so post-restart checks still
            // authenticate.
            IceAgentCmd restart_cmd{};
            restart_cmd.kind = IceAgentCmd::Kind::Restart;
            restart_cmd.new_local = IceCredentials{"fz2", "fz2-p"};
            restart_cmd.new_remote = IceCredentials{"pr2", "pr2-p"};
            if (agent.handle_write(std::move(restart_cmd))) {
                me = IceCredentials{"pr2", "pr2-p"};
                them = IceCredentials{"fz2", "fz2-p"};
                generation_completed = false;  // new generation: no consent yet
                ++current_generation;
                conflicted_txn_live = false;  // stale marker does not cross generations
            }
            break;
        }
        case 7: {
            // Self-contained session bootstrap: candidates, done flags,
            // Start and one timeout drive in ONE input, so seed replay
            // reaches nomination/completion deterministically regardless
            // of libFuzzer's seed shuffling (the feedback loop below
            // answers the resulting check within the same input).
            Candidate lc;
            lc.type = CandidateType::Host;
            lc.address = lc.base = TransportAddress::ipv4(
                {10, 1, payload[0 % n], payload[1 % n]},
                static_cast<std::uint16_t>(payload[2 % n] << 8 | payload[3 % n]));
            lc.component = 1;
            lc.foundation = "f";
            lc.priority = compute_priority(CandidateType::Host, 65535, 1);
            remember(local_addrs, lc.base);
            (void)agent.handle_write(IceAgentCmd{IceAgentCmd::Kind::AddLocalCandidate, lc});
            Candidate rc = lc;
            rc.address = rc.base = TransportAddress::ipv4(
                {10, 2, payload[0 % n], payload[1 % n]},
                static_cast<std::uint16_t>(payload[2 % n] << 8 | payload[4 % n]));
            rc.foundation = "r";
            remember(remote_addrs, rc.address);
            (void)agent.handle_write(IceAgentCmd{IceAgentCmd::Kind::AddRemoteCandidate, rc});
            (void)agent.handle_write(IceAgentCmd{IceAgentCmd::Kind::LocalCandidatesDone});
            (void)agent.handle_write(IceAgentCmd{IceAgentCmd::Kind::RemoteCandidatesDone});
            (void)agent.handle_write(IceAgentCmd{IceAgentCmd::Kind::Start});
            fuzz_now += std::chrono::milliseconds(50);
            (void)agent.handle_timeout(fuzz_now);  // first check; answered below
            did_bootstrap = true;
            break;
        }
    }

    // Feedback loop: answer what this op made the agent send, then (every
    // other input) inject an authenticated check of our own.
    while (auto dg = agent.poll_write()) answer(*dg, payload, n);
    if (op & 0x80u) inject_check(payload, n);
    while (auto ev = agent.poll_event()) {
        switch (ev->kind) {
            case IceAgentEvent::Kind::Nominated:
                ++ev_nominated;
                break;
            case IceAgentEvent::Kind::Completed:
                ++ev_completed;
                generation_completed = true;
                break;
            case IceAgentEvent::Kind::Failed:
                ++ev_failed;
                break;
            default:
                break;
        }
    }
    // The bootstrap's consent drive runs only AFTER the feedback loop has
    // completed the connectivity check (driving it before left the consent
    // interval unwatched and the counter fed on post-restart ordinary
    // checks -- the v0.9.0 false positive).
    if (did_bootstrap) {
        did_bootstrap = false;
        fuzz_now += std::chrono::seconds(8);  // past the 5 s consent interval
        (void)agent.handle_timeout(fuzz_now);
        while (auto dg = agent.poll_write()) answer(*dg, payload, n);
        while (agent.poll_event()) {
        }
    }
    return 0;
}
