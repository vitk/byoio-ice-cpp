// byoio::ice — IceAgent: the sans-IO orchestration layer (RFC 8445 §7/§8).
//
// Wires together the pieces built so far into one Protocol: a Checklist
// (§6.1.4 scheduling), per-pair CheckClientTransaction instances (§7.2
// client side), inbound-check message handling (§7.3 server side, from
// check.hpp), peer-reflexive candidate learning (§7.3.1.3), role-conflict
// handling (§7.3.1.1), and regular nomination + concluding ICE (§8).
//
// See README.md (this directory) for the Checklist state diagram, the
// IceAgent orchestration sequence diagram, and a full reference for every
// IceAgentConfig knob (trickle, ICE-lite, consent freshness, restart) plus
// the scope deliberately deferred to later milestones.
#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/concepts.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/candidate.hpp"
#include "byoio/ice/candidate_pair.hpp"
#include "byoio/ice/check.hpp"
#include "byoio/ice/check_transaction.hpp"
#include "byoio/ice/checklist.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/stun/retx.hpp"

namespace byoio::ice {

using byoio::core::Bytes;
using byoio::core::Error;
using byoio::core::ErrorCategory;
using byoio::core::result;
using byoio::core::to_span;
using byoio::core::TransportAddress;
using byoio::stun::Duration;
using byoio::stun::kDefaultRetxPolicy;
using byoio::stun::RetxPolicy;
using byoio::stun::TimePoint;
using byoio::stun::TxnId;

// One session's fixed parameters: this agent's identity/role and the
// component set it's responsible for (e.g. just {kComponentRtp}, or both
// RTP+RTCP). `ta` is the RFC 8445 §14.2 check-pacing interval.
// A field has a default member initializer where leaving it out means
// something -- an empty list, no credential yet, false -- and not where every
// use of the type needs it. So `IceAgentConfig{.lite = true}` compiles with
// the rest left out, while a StunClientCmd that names no server or a
// TurnClientCmd that names no kind is warned of under -Wextra, and with
// -Werror does not compile: GCC names each field left out, Clang the first of
// them. What a `Config{}` holds is the same either way. Every field here has
// one, as in GatherConfig, TurnClient::Credentials and the rest of those two.
struct IceAgentConfig {
    IceCredentials local{};
    IceCredentials remote{};
    IceRole role = IceRole::Controlling;
    std::uint64_t tiebreaker = 0;
    std::vector<std::uint16_t> components{kComponentRtp};
    RetxPolicy retx_policy = kDefaultRetxPolicy;
    Duration ta{std::chrono::milliseconds(50)};
    // RFC 8838 Trickle ICE: when true, add_local_candidate()/
    // add_remote_candidate() keep working after Start() (incremental
    // pairing) until that side signals done, and Failed is only declared
    // once both local_candidates_done()/remote_candidates_done() have been
    // sent. When false (default), Start() behaves exactly as in M8:
    // one-shot pairing, both sides implicitly "done" immediately. After a
    // side is done -- or ICE has concluded -- a local candidate is refused
    // with an error (§13) and a remote one is ignored (§14).
    bool trickle = false;
    // RFC 8445 §2.5 and §6.2: ICE-lite mode. Forces the Controlled role (unless
    // peer_is_lite), restricts add_local_candidate() to Host candidates,
    // generates no connectivity checks (§2.5), and concludes per §7.3.2 on
    // an accepted USE-CANDIDATE. See README.md.
    bool lite = false;
    // RFC 8445 §6.2 (both-lite): the application's assertion that the peer
    // is also a lite implementation, to be set on BOTH peers. With lite +
    // peer_is_lite, each side selects from the candidate exchange at
    // Start() with no STUN exchanged, by the rule RFC 8445 §8.2 points at
    // (see lite_pair_outranks()). The pairs are counted and the one selected
    // before max_candidate_pairs is applied, and the checklist keeps the
    // selected pair. With one pair for every component both roles conclude
    // at Start(). With several pairs in a component the Controlling side
    // selects at Start() and concludes when its application reports how the
    // updated candidate exchange went (RFC 8445 §8.2; see
    // updated_candidates_completed()), while a Controlled side waits for the
    // Controlling side's updated candidate list, peer_updated_candidates(),
    // which the application relays. An explicitly configured role is
    // preserved.
    // `lite` alone always means Controlled — the standard
    // lite-server-versus-full-peer setup (the v0.6.0 reading, where lite +
    // role=Controlling implied both-lite, broke that default: the default
    // role is Controlling, so a bare cfg.lite = true self-concluded with no
    // STUN and could starve the full peer's nomination).
    bool peer_is_lite = false;
    // RFC 7675: send periodic consent-freshness checks on each component's
    // nominated pair once ICE concludes. Ignored when `lite` is set (a
    // lite agent never generates consent checks, only answers them).
    bool consent = false;
    // The basic period between two consent checks. Each interval is drawn
    // from 0.8 to 1.2 times it (§5.1), so the default, which is the one §5.1
    // asks for, spaces the checks 4 to 6 seconds apart.
    Duration consent_period{std::chrono::seconds(5)};
    // Consent runs out this long after the last valid response (§5.1: after
    // 30 seconds).
    Duration consent_timeout{std::chrono::seconds(30)};
    // The checklist holds at most this many pairs; zero is normalized to one.
    // A both-lite agent selects its pair before the cap and the checklist
    // keeps that pair (RFC 8445 §8.2).
    std::size_t max_candidate_pairs = 100;
    // Upper bound on candidates stored per side (local and remote
    // independently). Unset defaults to max(256, max_candidate_pairs); an
    // explicit zero is normalized to one. Bounds memory and per-packet
    // lookups against large signaling or peer-reflexive floods.
    std::optional<std::size_t> max_candidates{};
    // For an agent whose clock runs faster than a wall clock, as in a test
    // or a simulation that advances time by hand. RFC 7675 §5.1 has no two
    // consent checks come less than 4 seconds apart and consent expire after
    // 30 seconds, so Start refuses a period under 5 seconds, which with the
    // jitter would send them closer, or a timeout over 30 seconds. With this
    // set the two timers may be shortened. Either way they must be positive
    // and no longer than half the clock's range, and neither is looked at
    // unless `consent` is set and `lite` is not.
    bool accelerated_clock = false;
};

// Application commands. Non-trickle usage: add every local and remote
// candidate, then send Start exactly once to form pairs and begin
// checking. Trickle usage (IceAgentConfig::trickle = true): Start may be
// sent with zero or partial candidates already added; further
// AddLocalCandidate/AddRemoteCandidate commands keep pairing incrementally,
// and LocalCandidatesDone/RemoteCandidatesDone signal each side's candidate
// generation is complete (RFC 8838 §13/§14). Restart (RFC 8445 §9) resets
// the session under fresh credentials; see restart_ice(). When both agents
// are lite and a component has several pairs, the Controlled side selects on
// the Controlling side's updated candidate list (RFC 8445 §8.2); see
// peer_updated_candidates(). The Controlling side concludes on the
// application's report of that exchange; see updated_candidates_completed()
// and updated_candidates_failed(). The list and the report each name the
// session they are for -- the list by the peer's ufrag it was signalled
// under, the report by the exchange's id -- so that one of a session before
// a restart is refused.
struct IceAgentCmd {
    enum class Kind {
        AddLocalCandidate,
        AddRemoteCandidate,
        Start,
        LocalCandidatesDone,
        RemoteCandidatesDone,
        Restart,
        PeerUpdatedCandidates,
        UpdatedCandidatesCompleted,
        UpdatedCandidatesFailed,
    } kind;
    Candidate candidate{};
    IceCredentials new_local{};           // Restart only
    IceCredentials new_remote{};          // Restart only
    std::vector<Candidate> candidates{};  // PeerUpdatedCandidates only
    std::uint64_t exchange{};             // UpdatedCandidatesCompleted/Failed only
    std::string remote_ufrag{};           // PeerUpdatedCandidates only
};
[[nodiscard]] inline IceAgentCmd add_local_candidate(Candidate c) {
    return {IceAgentCmd::Kind::AddLocalCandidate, std::move(c)};
}
[[nodiscard]] inline IceAgentCmd add_remote_candidate(Candidate c) {
    return {IceAgentCmd::Kind::AddRemoteCandidate, std::move(c)};
}
[[nodiscard]] inline IceAgentCmd start_ice_checks() {
    return {IceAgentCmd::Kind::Start, {}};
}
// RFC 8838 §13: signal that this side will never gather any more local
// candidates for this generation.
[[nodiscard]] inline IceAgentCmd local_candidates_done() {
    return {IceAgentCmd::Kind::LocalCandidatesDone, {}};
}
// RFC 8838 §14: the peer's end-of-candidates indication, relayed in by the
// application from whatever signaling channel carries it (e.g. SDP).
[[nodiscard]] inline IceAgentCmd remote_candidates_done() {
    return {IceAgentCmd::Kind::RemoteCandidatesDone, {}};
}
// RFC 8445 §9: restart ICE under a fresh ufrag/pwd for each side. Role and
// tiebreaker are left unchanged; construct a new IceAgent instead if those
// also need to change. Consent freshness continues on the previous selected
// pair until a new pair is nominated for its component or its consent is
// lost. If the restart fails instead, that pair's consent is ended too,
// with a ConsentLost before the Failed event: stop sending on it then.
[[nodiscard]] inline IceAgentCmd restart_ice(IceCredentials new_local, IceCredentials new_remote) {
    IceAgentCmd cmd;
    cmd.kind = IceAgentCmd::Kind::Restart;
    cmd.new_local = std::move(new_local);
    cmd.new_remote = std::move(new_remote);
    return cmd;
}

// RFC 8445 §8.2, both agents lite and several pairs in a component: the
// Controlling peer's updated candidate list, relayed by the application from
// the signaling channel. Start() leaves the Controlled side Running until the
// list arrives. It replaces the remote candidates the peer gave before, the
// pairs are formed again, each component selects by the rule the Controlling
// side selected by, and a Nominated event names each pair before Completed. A
// component the list leaves without a pair ends the session: Nominated for
// the others, then Failed.
//
// The list holds the candidates of the pairs the Controlling side selected,
// the ones its Nominated events name. Refused, and nothing changed: before
// Start(), on a Controlling agent (it selected at Start(), and its
// application sends the list), on an agent that is not both-lite or that has
// trickle set, after ICE has concluded (a second list is that), and once an
// incoming check has nominated a pair, which no lite agent sends.
//
// The list is the peer's for the session whose ufrag it was signalled under,
// `remote_ufrag`: the one this agent holds for the peer, IceAgentConfig::remote
// or the new_remote of restart_ice(). A restart changes the peer's ufrag (RFC
// 8445 §9), and a list of the session before, arriving late, would otherwise
// be applied to the new one. A list that names another ufrag is refused, and
// nothing changes.
[[nodiscard]] inline IceAgentCmd peer_updated_candidates(std::string_view remote_ufrag,
                                                         std::vector<Candidate> candidates) {
    IceAgentCmd cmd;
    cmd.kind = IceAgentCmd::Kind::PeerUpdatedCandidates;
    cmd.remote_ufrag = remote_ufrag;
    cmd.candidates = std::move(candidates);
    return cmd;
}

// RFC 8445 §8.2, both agents lite and several pairs in a component, the
// Controlling side: its Nominated events at Start() are its updated
// candidate list, which the application sends over its signaling. The agent
// stays Running until the application reports how that exchange went, since
// "ICE processing is complete after and only after the updated candidate
// exchange is complete." updated_candidates_completed(): the peer took the
// list, and a Completed event follows. updated_candidates_failed(): the
// exchange failed, and the session ends with a Failed event. The agent
// keeps no timer on the exchange; a timeout on the signaling is the
// application's own, and its expiry is reported with the second command.
//
// A report names its exchange by the id pending_updated_exchange() gave
// while it was pending; the application holds it with the list it sent. A
// restart ends the exchange with no report, and a report that arrives after
// one is refused: it names the exchange of a session before, or one the
// agent never issued. Nothing changes, and an exchange the new session has
// pending stays pending.
//
// Refused, and nothing changed, while no exchange is pending: before
// Start(), on a Controlled agent (it concludes on the list), on an agent
// that is not both-lite or that has trickle set, and after ICE has concluded
// (a second report is that). A selection that left a component without a
// pair ends the session at Start(), and an empty checklist is none to
// select from: neither leaves an exchange pending.
[[nodiscard]] inline IceAgentCmd updated_candidates_completed(std::uint64_t exchange) {
    IceAgentCmd cmd;
    cmd.kind = IceAgentCmd::Kind::UpdatedCandidatesCompleted;
    cmd.exchange = exchange;
    return cmd;
}
[[nodiscard]] inline IceAgentCmd updated_candidates_failed(std::uint64_t exchange) {
    IceAgentCmd cmd;
    cmd.kind = IceAgentCmd::Kind::UpdatedCandidatesFailed;
    cmd.exchange = exchange;
    return cmd;
}

// An inbound datagram, tagged with which local candidate/socket received it
// -- unlike byoio::stun::RawDatagram (one fixed peer), an ICE agent listens
// on several local candidates at once and needs to know which one a check
// arrived on to pair it correctly (RFC 8445 §7.3.1.3/.4).
struct IceInboundDatagram {
    TransportAddress local;
    TransportAddress from;
    Bytes data;
};

// An outbound datagram this agent wants sent, and which local
// candidate/socket to send it from (a check is always sent from a
// candidate's *base*, not its mapped/relayed address).
struct IceOutboundDatagram {
    Bytes bytes;
    TransportAddress local;
    TransportAddress to;
};

struct IceAgentEvent {
    // Nominated: the selected pair for `component` is now known (may still
    // be superseded if this side later processes a role conflict, but in
    // practice this is the final answer for the common case). On the
    // Controlling side of a both-lite session with several pairs in a
    // component, those Start() reports are its updated candidate list (RFC
    // 8445 §8.2), for the application to send.
    // Completed: every configured component has a Nominated pair; on that
    // Controlling side, once the application has reported the exchange
    // complete (see updated_candidates_completed()).
    // Failed: the checklist ran out of pairs before completing, or the
    // application reported the updated candidate exchange failed.
    // ConsentLost: RFC 7675 §5.1 -- no valid consent response for
    // `component`'s nominated pair within `consent_timeout`, or a 403 that
    // revokes it; reported at the deadline itself, whichever callback the
    // adapter runs first at that moment, and it ends the probing on the
    // pair. Latched: a later response does not clear it. Also reported for
    // each component of the previous selected pair when an ICE restart
    // fails (see restart_ice()). `local` and `remote` name the pair in that
    // case.
    enum class Kind { Nominated, Completed, Failed, ConsentLost } kind;
    std::uint16_t component = 0;
    TransportAddress local;   // Nominated: pair's local send-from (base) address
    TransportAddress remote;  // Nominated: pair's remote address
};

// Protocol<Rin=IceInboundDatagram, Win=IceAgentCmd, Ein=std::monostate,
//   Rout=IceAgentEvent, Wout=IceOutboundDatagram, Eout=IceAgentEvent,
//   Error=Error, Time=TimePoint>.
template <class CP = byoio::crypto::OpenSSLCrypto>
class IceAgent {
public:
    using CheckTxn = CheckClientTransaction<CP>;

    using rin_type = IceInboundDatagram;
    using win_type = IceAgentCmd;
    using ein_type = std::monostate;
    using rout_type = IceAgentEvent;
    using wout_type = IceOutboundDatagram;
    using eout_type = IceAgentEvent;
    using error_type = Error;
    using time_type = TimePoint;

    explicit IceAgent(IceAgentConfig cfg) : cfg_(std::move(cfg)) {
        cfg_.max_candidate_pairs = std::max(std::size_t{1}, cfg_.max_candidate_pairs);
        max_candidates_ = cfg_.max_candidates
                              ? std::max(std::size_t{1}, *cfg_.max_candidates)
                              : std::max(std::size_t{256}, cfg_.max_candidate_pairs);
        // RFC 8445 §16.1: the tiebreaker is a 64-bit unsigned integer that
        // "contains a random number". A default of exactly 0 makes two
        // default-configured agents tie deterministically in a role glare
        // (both-Controlled -> both switch -> both 487 -> oscillation), so an
        // unset tiebreaker is seeded randomly here; an explicit value wins
        // (tests rely on deterministic tiebreakers).
        if (cfg_.tiebreaker == 0) cfg_.tiebreaker = random_tiebreaker();
        // RFC 8445 §6.2: a lite agent controls only when the peer is
        // also lite -- an explicit peer_is_lite assertion, never inferred
        // from the configured role (the default role is Controlling, so
        // inference broke the bare `lite = true` default).
        role_ = cfg_.lite && !cfg_.peer_is_lite ? IceRole::Controlled : cfg_.role;
        consent_prng_ = cfg_.tiebreaker | 1;
    }

    result<void, Error> handle_write(IceAgentCmd cmd) {
        if (closed_) return Error{ErrorCategory::Invalid, 0, "agent is closed"};
        switch (cmd.kind) {
            case IceAgentCmd::Kind::AddLocalCandidate: {
                // RFC 8445 §2.5 ("Lite agents only use host candidates"): a lite
                // agent must not be given anything but host candidates.
                if (cfg_.lite && cmd.candidate.type != CandidateType::Host) {
                    return Error{ErrorCategory::Invalid, 0,
                                 "ICE-lite agents may only use host candidates"};
                }
                // RFC 8838 §13: once an agent has conveyed end-of-candidates
                // it "MUST NOT convey any more candidates", and "MUST NOT
                // trickle any new candidates ... after nomination"; new ones
                // are possible "only through an ICE restart". Both are the
                // application's own doing, so both are errors.
                if (concluded_) {
                    return Error{ErrorCategory::Invalid, 0,
                                 "ICE has concluded; new candidates need a restart (RFC 8838 §13)"};
                }
                // That rule is about the nomination, not the conclusion: one
                // component's nomination leaves the others in progress, and
                // ICE has not concluded while a check is in flight. The
                // controlled agent is bound too; it learns the nomination from
                // the request that carried USE-CANDIDATE.
                if (!nominated_pair_.empty()) {
                    return Error{
                        ErrorCategory::Invalid, 0,
                        "a pair has been nominated; new candidates need a restart (RFC 8838 §13)"};
                }
                if (local_done_) {
                    return Error{ErrorCategory::Invalid, 0,
                                 "local candidates were signaled complete (RFC 8838 §13)"};
                }
                if (local_candidates_.size() >= max_candidates_) {
                    return Error{ErrorCategory::Invalid, 0, "local candidate limit reached"};
                }
                if (started_) {
                    insert_trickled_pairs(bounded_pairs({cmd.candidate}, remote_candidates_));
                }
                local_candidates_.push_back(std::move(cmd.candidate));
                return {};
            }
            case IceAgentCmd::Kind::AddRemoteCandidate: {
                // RFC 8838 §14: after receiving end-of-candidates the agent
                // "MUST ignore any newly received candidates". Ignored rather
                // than refused: the message is the peer's, and the application
                // must be able to hand over whatever signaling delivers.
                // §13 forbids the peer to trickle after a nomination as well;
                // a candidate that arrives all the same is paired, since nothing
                // tells the receiver to ignore it. Peer-reflexive candidates
                // learned from checks do not come through here and are
                // unaffected.
                if (concluded_ || remote_done_) return {};
                if (started_) {
                    Candidate copy = cmd.candidate;
                    if (!admit_remote_candidate(std::move(cmd.candidate))) return {};
                    insert_trickled_pairs(bounded_pairs(local_candidates_, {copy}));
                } else {
                    (void)admit_remote_candidate(std::move(cmd.candidate));
                }
                return {};
            }
            case IceAgentCmd::Kind::Start:
                return start();
            case IceAgentCmd::Kind::LocalCandidatesDone:
                local_done_ = true;
                maybe_conclude();
                return {};
            case IceAgentCmd::Kind::RemoteCandidatesDone:
                remote_done_ = true;
                maybe_conclude();
                return {};
            case IceAgentCmd::Kind::Restart:
                return restart(std::move(cmd.new_local), std::move(cmd.new_remote));
            case IceAgentCmd::Kind::PeerUpdatedCandidates:
                return peer_updated_candidates(cmd.remote_ufrag, std::move(cmd.candidates));
            case IceAgentCmd::Kind::UpdatedCandidatesCompleted:
                return updated_candidates_completed(cmd.exchange);
            case IceAgentCmd::Kind::UpdatedCandidatesFailed:
                return updated_candidates_failed(cmd.exchange);
        }
        return {};
    }

    result<void, Error> handle_read(IceInboundDatagram dg) {
        if (closed_) return {};
        if (!byoio::stun::is_stun(to_span(dg.data))) return {};
        auto decoded = byoio::stun::decode(to_span(dg.data));
        if (!decoded) return {};
        if (decoded.value().cls == byoio::stun::MsgClass::Request) {
            return handle_inbound_request(dg);
        }
        const TxnId txn_id = decoded.value().txn_id;
        for (auto& [idx, txn] : active_checks_) {
            if (txn.txn_id() != txn_id) continue;
            // RFC 8445 §7.2.5.2.1: the response must come back to the same
            // local (source) address the request was sent from. Discarded
            // rather than Failed, as for a non-symmetric remote address
            // (check_transaction.hpp).
            if (idx >= checklist_.pairs().size() || dg.local != checklist_.pair(idx).local.base) {
                return {};
            }
            RawDatagram inner{dg.from, std::move(dg.data)};
            auto r = txn.handle_read(std::move(inner));
            drain_check_transaction(idx, txn.request_role());
            maybe_conclude();
            return r;
        }
        for (auto& [component, txn] : consent_checks_) {
            if (txn.txn_id() != txn_id) continue;
            const auto target = consent_target_.find(component);
            if (target != consent_target_.end() && dg.local != target->second.local_base) {
                return {};
            }
            RawDatagram inner{dg.from, std::move(dg.data)};
            auto r = txn.handle_read(std::move(inner));
            drain_consent_transaction(component);
            return r;
        }
        if (auto rit = retired_checks_.find(txn_id); rit != retired_checks_.end()) {
            // §7.3.1.4: a response to a superseded check still counts --
            // on the same local address it was sent from, and only if the
            // checklist generation and pair identity still match.
            if (!retired_still_matches(rit->second) || dg.local != rit->second.local_base) {
                retired_checks_.erase(rit);
                return {};
            }
            RawDatagram inner{dg.from, std::move(dg.data)};
            (void)rit->second.txn.handle_read(std::move(inner));
            drain_retired(txn_id);
            return {};
        }
        return {};
    }

    result<void, Error> handle_event(std::monostate) {
        if (closed_) return {};
        return {};
    }

    result<void, Error> handle_timeout(TimePoint now_time) {
        if (closed_) return {};
        // Per-agent clock: every CheckTxn this agent creates reads
        // agent_now_ (see CheckClientTransaction's clock note) -- two
        // agents on two threads no longer share one mutable static.
        agent_now_ = now_time;
        for (auto it = active_checks_.begin(); it != active_checks_.end();) {
            const std::size_t idx = it->first;
            const IceRole req_role = it->second.request_role();
            (void)it->second.handle_timeout(now_time);
            drain_check_transaction(idx, req_role);
            it = active_checks_.find(idx);
            if (it != active_checks_.end() && it->second.done()) {
                it = active_checks_.erase(it);
            } else if (it != active_checks_.end()) {
                ++it;
            }
        }
        if (!retired_checks_.empty()) {
            std::vector<TxnId> retired_ids;
            retired_ids.reserve(retired_checks_.size());
            for (const auto& [id, entry] : retired_checks_) retired_ids.push_back(id);
            for (const auto& id : retired_ids) {
                if (auto it = retired_checks_.find(id); it != retired_checks_.end()) {
                    (void)it->second.txn.handle_timeout(now_time);
                    drain_retired(id);
                }
            }
        }
        if (started_ && !concluded_) {
            if (!paced_) {
                paced_ = true;
                next_pace_ = now_time;
            }
            if (now_time >= next_pace_) {
                next_pace_ = now_time + cfg_.ta;
                // RFC 8445 §2.5: a lite agent generates no connectivity
                // checks at all (the pre-litigation triggered dispatch was
                // the full-agent algorithm wearing a lite badge). A lite
                // Controlling agent concludes at Start (§6.2) when every
                // component has one pair, and otherwise when its
                // application reports the updated candidate exchange (§8.2);
                // a lite Controlled agent concludes per §7.3.2 on an
                // accepted USE-CANDIDATE, or per §8.2 on the Controlling
                // peer's updated candidate list. Inbound checks are still
                // answered -- a response is not a generated check.
                if (!cfg_.lite) {
                    auto idx = checklist_.next_check();
                    if (idx) begin_check(*idx, /*use_candidate=*/false);
                }
            }
        }
        // RFC 7675 consent runs *after* completion (that is its purpose);
        // only the terminal Failed state stops it.
        if (cfg_.consent && !cfg_.lite && !agent_failed_) run_consent(now_time);
        maybe_conclude();
        return {};
    }

    // The README clock contract for composite machines: adapters call this
    // before every input (reads included). Sets the agent's clock and
    // propagates it to every in-flight, consent and retired check
    // transaction; never dispatches timeouts or emits output. New checks
    // are created with agent_now_ (inside handle_timeout, always stamped),
    // so this mainly keeps existing transactions' retransmission and
    // expiry deadlines honest across delayed inputs.
    void set_now(TimePoint t) {
        agent_now_ = t;
        for (auto& [idx, txn] : active_checks_) txn.set_now(t);
        for (auto& [component, txn] : consent_checks_) txn.set_now(t);
        for (auto& [id, entry] : retired_checks_) entry.txn.set_now(t);
    }

    std::optional<IceOutboundDatagram> poll_write() {
        if (outbound_.empty()) return std::nullopt;
        auto o = std::move(outbound_.front());
        outbound_.pop_front();
        return o;
    }
    std::optional<IceAgentEvent> poll_read() {
        if (events_.empty()) return std::nullopt;
        auto e = events_.front();
        events_.pop_front();
        return e;
    }
    std::optional<IceAgentEvent> poll_event() { return poll_read(); }
    std::optional<TimePoint> poll_timeout() {
        if (closed_) return std::nullopt;
        std::optional<TimePoint> best;
        // Once concluded (Completed or terminal Failed), the pacing deadline
        // is dead: it never advances, so reporting it spins a README-style
        // loop at full CPU. Consent timers (below) stay live -- RFC 7675
        // consent runs after completion.
        // A lite agent generates no checks (§2.5) and no consent, so its
        // Ta pacing deadline is pure idle wake-up; a full agent's pacing
        // is dead once concluded. A full agent with an EMPTY checklist
        // still advertises pacing on purpose: the deadline is what wakes
        // the adapter to drive the triggered check once an inbound
        // request teaches a peer-reflexive pair (the responder flow).
        if (started_ && !concluded_ && !cfg_.lite) best = next_pace_;
        for (auto& [idx, txn] : active_checks_) {
            auto t = txn.poll_timeout();
            if (t && (!best || *t < *best)) best = t;
        }
        // Retired transactions still expire: their entries (and the late
        // responses they match) are only removed by timeout drives, so the
        // adapter needs their deadlines to schedule the wake-up. Their
        // retransmission output is drained and discarded (§7.3.1.4), so
        // waking here never restarts a superseded check.
        for (auto& [id, entry] : retired_checks_) {
            auto t = entry.txn.poll_timeout();
            if (t && (!best || *t < *best)) best = t;
        }
        if (cfg_.consent && !cfg_.lite && !agent_failed_) {
            for (auto& [component, txn] : consent_checks_) {
                auto t = txn.poll_timeout();
                if (t && (!best || *t < *best)) best = t;
            }
            for (auto& [component, t] : consent_next_send_) {
                if (!best || t < *best) best = t;
            }
            // RFC 7675 §5.1: consent expires a fixed time after its last
            // valid response, whatever the probe timer does. That deadline
            // is reported like any other, so an adapter that sleeps until
            // poll_timeout() wakes on it and ConsentLost comes out at the
            // handle_timeout() that follows.
            for (const auto& [component, target] : consent_target_) {
                if (consent_lost_reported_.count(component) != 0) continue;
                const auto ok_it = consent_last_ok_.find(component);
                if (ok_it == consent_last_ok_.end()) continue;
                const TimePoint expiry = ok_it->second + cfg_.consent_timeout;
                if (!best || expiry < *best) best = expiry;
            }
        }
        return best;
    }
    result<void, Error> close() {
        closed_ = true;
        for (auto& [idx, txn] : active_checks_) (void)txn.close();
        active_checks_.clear();
        for (auto& [id, entry] : retired_checks_) (void)entry.txn.close();
        retired_checks_.clear();
        checked_pairs_.clear();
        nominating_.clear();
        pending_nomination_.clear();
        pending_nom_txn_.clear();
        for (auto& [component, txn] : consent_checks_) (void)txn.close();
        consent_checks_.clear();
        consent_target_.clear();
        // Nothing leaves a closed session: queued datagrams and events are
        // dropped rather than delivered by a later poll.
        outbound_.clear();
        events_.clear();
        return {};
    }

    // Running while the Controlling side of a both-lite session waits for
    // its application's report on the updated candidate exchange (RFC 8445
    // §8.2), whatever its checklist holds: every pair is selected there, and
    // the session is not complete until the exchange is.
    [[nodiscard]] ChecklistState state() const {
        return updated_exchange_ ? ChecklistState::Running : checklist_.state(cfg_.components);
    }
    // RFC 8445 §8.2: the updated candidate exchange the Controlling side of a
    // both-lite session waits on, and the id its report names (see
    // updated_candidates_completed()); empty when none is pending. The id is
    // this agent's own: no two of its exchanges share one, a restart does not
    // start the count again, and a report naming another exchange is refused.
    [[nodiscard]] std::optional<std::uint64_t> pending_updated_exchange() const noexcept {
        return updated_exchange_;
    }
    [[nodiscard]] IceRole role() const noexcept { return role_; }
    [[nodiscard]] const Checklist& checklist() const noexcept { return checklist_; }
    [[nodiscard]] std::size_t local_candidate_count() const noexcept {
        return local_candidates_.size();
    }
    [[nodiscard]] std::size_t remote_candidate_count() const noexcept {
        return remote_candidates_.size();
    }
    // The agent's crypto provider (the one every check, tiebreaker and
    // random draw goes through). Exposed so an application can share it,
    // and so a test can observe what the agent asked of it.
    [[nodiscard]] const CP& crypto() const noexcept { return crypto_; }

private:
    std::vector<CandidatePair> bounded_pairs(const std::vector<Candidate>& locals,
                                             const std::vector<Candidate>& remotes) const;

    bool admit_remote_candidate(Candidate candidate);

    std::optional<std::size_t> admit_pair(CandidatePair pair);

    static std::uint32_t check_priority(const Candidate& c);

    result<void, Error> start();

    // RFC 8445 §9: reset everything about the current ICE generation under
    // fresh credentials, the role and tiebreaker excepted. What survives of
    // the previous session is what keeps it in service while the new
    // checklist runs (§12.1): consent freshness on each selected pair (RFC
    // 7675 §5.1), and the credentials to answer the peer's checks with
    // (ice/README.md, "ICE restart").
    result<void, Error> restart(IceCredentials new_local, IceCredentials new_remote);

    // RFC 8838 §10/§12: insert freshly formed pairs for a trickled
    // candidate. Each pair is pruned against any existing pair sharing the
    // same (local base, remote address): if the existing pair is
    // Succeeded or InProgress it is kept as-is and the new pair dropped
    // (never discard proven/live connectivity); otherwise the
    // higher-priority pair's fields win, keeping the existing slot's state
    // (Waiting/Frozen/Failed pairs are all still eligible to be checked).
    // A genuinely new pair starts in the state §12 gives it
    // (trickled_pair_state()).
    void insert_trickled_pairs(std::vector<CandidatePair> fresh);

    // RFC 8838 §12, the state a newly formed pair starts in: Waiting if the
    // pair is the topmost of its foundation, the lowest component ID with the
    // highest priority breaking the tie (Rule 1), Waiting if the foundation has
    // a Succeeded pair (Rule 2), and Frozen in every other case (Rule 3).
    [[nodiscard]] CandidatePairState trickled_pair_state(const CandidatePair& fresh) const;

    // ---- Client side: driving per-pair check transactions ----

    void begin_check(std::size_t idx, bool use_candidate);

    void drain_check_transaction(std::size_t idx, IceRole request_role);

    struct Retired;  // defined with the members; used in parameter lists below

    // RFC 8445 §16.1: the tiebreaker is a 64-bit unsigned integer that
    // "contains a random number" (masked below 2^63 by this library, not by
    // the RFC), and §7.3.1.1 makes it security-relevant: in a role glare the larger
    // tiebreaker decides who is Controlling, so a peer that can predict it
    // can force the role. Drawn from the provider's CSPRNG -- the previous
    // version read the standard library's non-cryptographic random device,
    // which the standard does not require to be unpredictable. Non-static
    // so it can reach the agent's `crypto_`.
    [[nodiscard]] std::uint64_t random_tiebreaker() const {
        std::array<std::byte, 8> raw{};
        crypto_.random_bytes(byoio::core::MutByteSpan{raw.data(), raw.size()});
        std::uint64_t seed = 0;
        for (auto b : raw) seed = (seed << 8) | std::to_integer<std::uint8_t>(b);
        return seed & 0x7FFF'FFFF'FFFF'FFFFull;  // this library's [0, 2^63-1] bound
    }

    static bool is_txn(const std::unordered_map<std::size_t, TxnId>& txns, std::size_t idx,
                       const TxnId& id);

    // §7.3.1.4: drive a retired (superseded) transaction. Its retransmissions
    // cease -- poll_write output is drained and discarded -- but its response
    // is still accepted until it times out. A retired success makes the pair
    // valid; retired errors/timeouts carry no state weight (the replacement
    // transaction owns the pair's failure semantics). Attribution: the
    // transaction's own request says whether it was a nomination (its
    // success completes that nomination, §7.2.5.3.4), so an ordinary retired
    // success must not consume a newer nomination's flag; the controlled-
    // side latch is identified by dispatch identity (the transaction
    // dispatched while the inbound USE-CANDIDATE was pending).
    // Does a retired entry still describe the pair at its index?
    [[nodiscard]] bool retired_still_matches(const Retired& r) const;

    void drain_retired(const TxnId& id);

    void handle_check_event(std::size_t idx, const CheckEvent& ev, IceRole request_role,
                            bool txn_is_nomination, bool txn_is_pending);

    // Kick maybe_nominate() for every component present in the checklist.
    void nominate_all_components();

    void maybe_nominate(std::uint16_t component);

    void on_nominated(std::uint16_t component, std::size_t idx, bool emit_event = true);

    void maybe_conclude();

    // ---- Both agents lite: the selection (RFC 8445 §6.2, §8.2) ----

    // RFC 6724 Section 2.2's common prefix length of two addresses, as far
    // as an agent without a routing table can count it.
    [[nodiscard]] static unsigned common_prefix_bits(const TransportAddress& a,
                                                     const TransportAddress& b) noexcept;

    // Whether `a` is the pair to select before `b`: the longest matching
    // prefix (RFC 6724), then the pair priority, then the two addresses
    // sorted -- each term the same read from either end.
    [[nodiscard]] static bool lite_pair_outranks(const CandidatePair& a,
                                                 const CandidatePair& b) noexcept;

    // Result of walking every both-lite pair before the checklist cap: the
    // selected pair's key for each configured component that has any, and
    // whether no configured component has more than one distinct pair
    // (RFC 8445 §8.2).
    struct LiteSelection {
        std::vector<PairKey> keys;
        bool single_pair = true;
    };

    // Walks every local candidate with every remote one of each configured
    // component and address family (RFC 8445 §8.2) -- before any cap on the
    // checklist, which keeps the pairs of the highest priority and not always
    // the one the rule selects. Within each address family the rule is a
    // total order, so each family's winner is found on its own and the two
    // family winners are then compared by priority and sorted addresses.
    // Start() and peer_updated_candidates() hand the selected keys to
    // form_capped_pairs() as pairs to keep, then pass them to
    // select_lite_pairs().
    [[nodiscard]] LiteSelection lite_selection() const;

    // Marks and reports each selected pair that survived into the checklist.
    void select_lite_pairs(const std::vector<PairKey>& keys);

    // The Controlled side's half of RFC 8445 §8.2's updated candidate
    // exchange; see peer_updated_candidates().
    result<void, Error> peer_updated_candidates(std::string_view remote_ufrag,
                                                std::vector<Candidate> updated);

    // The Controlling side's half, ended by its application: what the two
    // reports on the exchange share before either applies. A pending exchange
    // is asked for by the id first, whatever else is true of the session.
    [[nodiscard]] std::optional<Error> exchange_report_refused(std::uint64_t exchange) const;

    // See updated_candidates_completed() and updated_candidates_failed().
    result<void, Error> updated_candidates_completed(std::uint64_t exchange);
    result<void, Error> updated_candidates_failed(std::uint64_t exchange);

    // ---- Consent freshness (RFC 7675) ----

    // Whether the consent timers can be run with. Start asks it of an agent
    // that will send consent checks, before it touches anything; see
    // IceAgentConfig::accelerated_clock.
    [[nodiscard]] result<void, Error> check_consent_timers() const;

    // Drives every nominated component's consent schedule: judge expiry
    // first, then send a check when one is due.
    void run_consent(TimePoint now_time);

    // Consent is gone for `component`: reports ConsentLost, discards the
    // pair's outstanding check and ends its schedule. Called when consent
    // expires and when a 403 revokes it.
    void lose_consent(std::uint16_t component);

    // Whether `component`'s consent has run out at `now_time`, by the time
    // of its last valid response. The one judge of expiry: the timer and a
    // late response both ask it first.
    bool consent_expired(std::uint16_t component, TimePoint now_time);

    // RFC 7675 §5.1: each consent check is a plain connectivity check (no
    // USE-CANDIDATE) sent exactly once -- no retransmission, since a fresh
    // one is sent every interval regardless of outcome.
    void begin_consent_check(std::uint16_t component);

    // RFC 8445 §9 lets data keep flowing on the previous selected pair while
    // a restart runs, and RFC 7675 §5.1 has the peer's consent freshness
    // continue on it. A request that is not this session's is answered if it
    // belongs to a path still in service, and nothing else is done with it.
    // With consent freshness on, it arrived on a previous pair whose consent
    // has not run out on the agent's clock; without it, it authenticates as
    // the previous session's.
    void answer_previous_session(const IceInboundDatagram& dg);

    // Ends the answering of the previous session's checks when a restart
    // concludes, with Completed or with Failed.
    void retire_previous_session();

    void drain_consent_transaction(std::uint16_t component);

    // RFC 7675 §5.1: each interval randomized in [0.8, 1.2] x the basic
    // period to avoid synchronized consent checks across many sessions.
    [[nodiscard]] Duration next_consent_interval();

    // ---- Server side: inbound checks (RFC 8445 §7.3) ----

    result<void, Error> handle_inbound_request(const IceInboundDatagram& dg);

    // RFC 8489 §6.3.1, of a check that has been authenticated: true when it
    // carried unknown comprehension-required attributes, which this answers
    // with a 420 listing them, `pwd` being the password it was verified with.
    bool answer_unknown_attributes(const IceInboundDatagram& dg, const byoio::stun::TxnId& txn_id,
                                   const std::string& pwd);

    // Look up an existing pair by (local base, remote address), the
    // redundancy key both peer-reflexive learning and trickled-pair
    // insertion prune against.
    [[nodiscard]] std::optional<std::size_t> find_pair_index(
        const TransportAddress& local_base, const TransportAddress& remote_addr,
        std::optional<std::uint16_t> component = std::nullopt) const;

    // Find the existing pair for (local, remote), or learn a new
    // peer-reflexive remote candidate and pair (RFC 8445 §7.3.1.3/.4).
    std::optional<std::size_t> find_or_learn_pair(const TransportAddress& local_addr,
                                                  const TransportAddress& remote_addr,
                                                  std::uint32_t priority);

    [[nodiscard]] static Candidate synthetic_local(const TransportAddress& addr);

    void send_success_response(const IceInboundDatagram& dg, const TxnId& txn_id,
                               const std::string& pwd);
    void send_check_error_response(const IceInboundDatagram& dg, const TxnId& txn_id,
                                   std::uint16_t code, std::string_view reason);

    void send_role_conflict_response(const IceInboundDatagram& dg, const TxnId& txn_id);

    IceAgentConfig cfg_;
    std::size_t max_candidates_ = 256;
    IceRole role_;
    Checklist checklist_;
    std::vector<Candidate> local_candidates_;
    std::vector<Candidate> remote_candidates_;
    FoundationTable remote_foundations_;
    FoundationTable local_foundations_;
    std::unordered_map<std::size_t, CheckTxn> active_checks_;
    // §7.3.1.4: superseded-but-answerable checks, keyed by transaction id.
    // Each carries the checklist generation and pair identity it was
    // retired under: a restart() rebuilds and re-sorts the checklist, so a
    // late response for an old generation must be dropped (not indexed
    // against the new ordering -- that threw std::out_of_range or applied
    // old-generation success to the wrong pair).
    struct Retired {
        std::uint64_t generation;
        std::size_t idx;
        TransportAddress local_base;
        TransportAddress remote_address;
        CheckTxn txn;
    };
    std::map<TxnId, Retired> retired_checks_;
    std::uint64_t checklist_generation_ = 0;  // bumped on every checklist rebuild
    // The transaction dispatched while an inbound USE-CANDIDATE was pending
    // (controlled side): its success fulfills that pending nomination.
    std::unordered_map<std::size_t, TxnId> pending_nom_txn_;
    std::unordered_set<std::size_t> checked_pairs_;  // never recycle slots that have sent a check
    std::unordered_set<std::size_t> nominating_;     // pairs with an in-flight nomination check
    std::unordered_set<std::size_t>
        pending_nomination_;  // controlled side: nominate once succeeded
    // The pair a component's consent is checked on: its two addresses, the
    // PRIORITY a check on it carries, and the credentials of the session it
    // was nominated under. After an ICE restart that is the previous
    // session's pair and credentials until a new pair is nominated, or the
    // restart fails.
    struct ConsentTarget {
        TransportAddress local_base;
        TransportAddress remote;
        std::uint32_t priority = 0;
        IceCredentials local;
        IceCredentials peer;
    };
    std::unordered_map<std::uint16_t, std::size_t> nominated_pair_;    // component -> pair index
    std::unordered_map<std::uint16_t, ConsentTarget> consent_target_;  // component -> the pair
    std::unordered_map<std::uint16_t, CheckTxn> consent_checks_;       // in-flight consent check
    std::unordered_map<std::uint16_t, TimePoint> consent_next_send_;   // next scheduled send
    std::unordered_map<std::uint16_t, TimePoint> consent_last_ok_;  // last valid consent response
    std::unordered_set<std::uint16_t> consent_lost_reported_;       // latch: ConsentLost emitted
    std::uint64_t consent_prng_ = 1;
    // The session before the last restart(), kept only by an agent without
    // consent freshness, an ICE-lite agent included: its credentials answer
    // a request the peer signs with them while the restart runs, on any
    // path, and are dropped when it concludes (retire_previous_session()).
    // An agent with consent freshness on answers by consent target instead.
    std::optional<IceCredentials> prev_local_, prev_remote_;
    std::deque<IceOutboundDatagram> outbound_;
    std::deque<IceAgentEvent> events_;
    bool started_ = false;
    bool closed_ = false;  // close() is terminal: no entry point may revive the agent
    bool agent_failed_ =
        false;  // terminal Failed: stops consent (concluded_ also covers Completed)
    bool paced_ = false;
    bool concluded_ = false;
    // The Controlling side of a both-lite session has selected a pair for
    // every component and several were to choose from in one: RFC 8445 §8.2
    // has it update the peer, and the session is complete only once that
    // exchange is, which its application reports. Until then state() is
    // Running and nothing concludes; no timer is kept. The value is the
    // exchange's id, which its report names: one from an earlier session is
    // refused, and the exchange pending stays so. Ids are counted from one
    // and a restart does not start the count again, so no two exchanges of
    // one agent share an id.
    std::optional<std::uint64_t> updated_exchange_{};
    std::uint64_t updated_exchange_count_ = 0;
    bool local_done_ = false;   // RFC 8838 §13: no more local candidates will ever be added
    bool remote_done_ = false;  // RFC 8838 §14: peer signaled no more remote candidates
    TimePoint next_pace_{};
    CP crypto_{};
    // The agent-owned clock pushed into every CheckTxn (see handle_timeout).
    TimePoint agent_now_{};
};

static_assert(byoio::core::Protocol<IceAgent<byoio::crypto::OpenSSLCrypto>, IceInboundDatagram,
                                    IceAgentCmd, std::monostate>);

}  // namespace byoio::ice

// The definitions of the private members declared above, one header per
// concern. They need the class to be complete, so they cannot go with the
// other includes at the top; include this header, not them.
#include "byoio/ice/detail/agent_checks.hpp"
#include "byoio/ice/detail/agent_consent.hpp"
#include "byoio/ice/detail/agent_lifecycle.hpp"
#include "byoio/ice/detail/agent_server_checks.hpp"
