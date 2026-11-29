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
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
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
struct IceAgentConfig {
    IceCredentials local;
    IceCredentials remote;
    IceRole role = IceRole::Controlling;
    std::uint64_t tiebreaker = 0;
    std::vector<std::uint16_t> components{kComponentRtp};
    RetxPolicy retx_policy = kDefaultRetxPolicy;
    Duration ta{std::chrono::milliseconds(50)};
    // RFC 8838 Trickle ICE: when true, add_local_candidate()/
    // add_remote_candidate() keep working after Start() (incremental
    // pairing), and Failed is only declared once both
    // local_candidates_done()/remote_candidates_done() have been sent. When
    // false (default), Start() behaves exactly as in M8: one-shot pairing,
    // both sides implicitly "done" immediately.
    bool trickle = false;
    // RFC 8445 §4.2: ICE-lite mode. Forces the Controlled role (unless
    // peer_is_lite), restricts add_local_candidate() to Host candidates,
    // generates no connectivity checks (§2.5), and concludes per §7.3.2 on
    // an accepted USE-CANDIDATE. See README.md.
    bool lite = false;
    // RFC 8445 §6.2 (both-lite): the application's assertion that the peer
    // is also a lite implementation, to be set on BOTH peers. With lite +
    // peer_is_lite, each side selects from the candidate exchange at
    // Start() and concludes with no STUN exchanged (both roles when every
    // component has one pair; only the Controlling side for multiple
    // pairs, per the documented §8.2 limitation); an explicitly configured
    // role is preserved. `lite` alone always means Controlled — the
    // standard lite-server-versus-full-peer
    // setup (the v0.6.0 reading, where lite + role=Controlling implied
    // both-lite, broke that default: the default role is Controlling, so a
    // bare cfg.lite = true self-concluded with no STUN and could starve
    // the full peer's nomination).
    bool peer_is_lite = false;
    // RFC 7675: send periodic consent-freshness checks on each component's
    // nominated pair once ICE concludes. Ignored when `lite` is set (a
    // lite agent never generates consent checks, only answers them).
    bool consent = false;
    Duration consent_period{std::chrono::seconds(5)};    // RFC 7675 §5.1 default; jittered ±20%
    Duration consent_timeout{std::chrono::seconds(30)};  // RFC 7675 §5.1 consent expiry
    std::size_t max_candidate_pairs = 100;               // per agent; zero is normalized to one
};

// Application commands. Non-trickle usage: add every local and remote
// candidate, then send Start exactly once to form pairs and begin
// checking. Trickle usage (IceAgentConfig::trickle = true): Start may be
// sent with zero or partial candidates already added; further
// AddLocalCandidate/AddRemoteCandidate commands keep pairing incrementally,
// and LocalCandidatesDone/RemoteCandidatesDone signal each side's candidate
// generation is complete (RFC 8838 §13/§14). Restart (RFC 8445 §9) resets
// the session under fresh credentials; see restart_ice().
struct IceAgentCmd {
    enum class Kind {
        AddLocalCandidate,
        AddRemoteCandidate,
        Start,
        LocalCandidatesDone,
        RemoteCandidatesDone,
        Restart,
    } kind;
    Candidate candidate{};
    IceCredentials new_local{};   // Restart only
    IceCredentials new_remote{};  // Restart only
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
// also need to change.
[[nodiscard]] inline IceAgentCmd restart_ice(IceCredentials new_local, IceCredentials new_remote) {
    IceAgentCmd cmd;
    cmd.kind = IceAgentCmd::Kind::Restart;
    cmd.new_local = std::move(new_local);
    cmd.new_remote = std::move(new_remote);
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
    // practice this is the final answer for the common case).
    // Completed: every configured component has a Nominated pair.
    // Failed: the checklist ran out of pairs before completing.
    // ConsentLost: RFC 7675 §5.1 -- no valid consent response for
    // `component`'s nominated pair within `consent_timeout`; latched, a
    // later response does not clear it.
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
        // RFC 8445 §16.1: the tiebreaker is "a random number in [0, 2^63-1]"
        // chosen when the agent starts. A default of exactly 0 makes two
        // default-configured agents tie deterministically in a role glare
        // (both-Controlled -> both switch -> both 487 -> oscillation), so an
        // unset tiebreaker is seeded randomly here; an explicit value wins
        // (tests rely on deterministic tiebreakers).
        if (cfg_.tiebreaker == 0) cfg_.tiebreaker = random_tiebreaker();
        // RFC 8445 §4.2/§6.2: a lite agent controls only when the peer is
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
                // RFC 8445 §4.2: a lite agent MUST NOT gather (or be given)
                // anything but host candidates.
                if (cfg_.lite && cmd.candidate.type != CandidateType::Host) {
                    return Error{ErrorCategory::Invalid, 0,
                                 "ICE-lite agents may only use host candidates"};
                }
                if (started_) {
                    insert_trickled_pairs(bounded_pairs({cmd.candidate}, remote_candidates_));
                }
                local_candidates_.push_back(std::move(cmd.candidate));
                return {};
            }
            case IceAgentCmd::Kind::AddRemoteCandidate: {
                if (started_) {
                    insert_trickled_pairs(bounded_pairs(local_candidates_, {cmd.candidate}));
                }
                remote_candidates_.push_back(std::move(cmd.candidate));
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
            // local (source) address the request was sent from.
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
            const auto pair_it = nominated_pair_.find(component);
            if (pair_it != nominated_pair_.end() &&
                dg.local != checklist_.pair(pair_it->second).local.base) {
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
                // Controlling agent concluded at Start (§6.2); a lite
                // Controlled agent concludes per §7.3.2 on an accepted
                // USE-CANDIDATE. Inbound checks are still answered -- a
                // response is not a generated check.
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
        if (cfg_.consent && !cfg_.lite) {
            for (auto& [component, txn] : consent_checks_) {
                auto t = txn.poll_timeout();
                if (t && (!best || *t < *best)) best = t;
            }
            for (auto& [component, t] : consent_next_send_) {
                if (!best || t < *best) best = t;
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
        // Nothing leaves a closed session: queued datagrams and events are
        // dropped rather than delivered by a later poll.
        outbound_.clear();
        events_.clear();
        return {};
    }

    [[nodiscard]] ChecklistState state() const { return checklist_.state(cfg_.components); }
    [[nodiscard]] IceRole role() const noexcept { return role_; }
    [[nodiscard]] const Checklist& checklist() const noexcept { return checklist_; }
    // The agent's crypto provider (the one every check, tiebreaker and
    // random draw goes through). Exposed so an application can share it,
    // and so a test can observe what the agent asked of it.
    [[nodiscard]] const CP& crypto() const noexcept { return crypto_; }

private:
    std::vector<CandidatePair> bounded_pairs(const std::vector<Candidate>& locals,
                                             const std::vector<Candidate>& remotes) const {
        // The exported §6.1.2 pipeline, plus the IceAgentConfig pair cap.
        // This used to be a private reimplementation of form_pairs() +
        // prune_pairs() with its own (component-aware!) dedup key -- the
        // exported prune_pairs() was missing the component and had no cap,
        // a textbook copy-drift bug (the private copy was the correct one).
        return cap_pairs(prune_pairs(form_pairs(locals, remotes, role_)), cfg_.max_candidate_pairs);
    }

    std::optional<std::size_t> admit_pair(CandidatePair pair) {
        if (checklist_.pairs().size() < cfg_.max_candidate_pairs)
            return checklist_.add_pair(std::move(pair));
        std::optional<std::size_t> lowest;
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            const auto& p = checklist_.pair(i);
            if (p.state != CandidatePairState::Waiting && p.state != CandidatePairState::Frozen)
                continue;
            // A pair holding a pending (deferred) nomination is as
            // protected as an in-flight one: admission used to evict it
            // and erase the pending nomination before Start() could
            // snapshot the identity (the v0.9.0 review's admission-path
            // finding). With no evictable slot the newcomer is rejected --
            // bounded, never a silent nomination loss.
            if (checked_pairs_.count(i) || active_checks_.count(i) || nominating_.count(i) ||
                pending_nomination_.count(i)) {
                continue;
            }
            if (!lowest || p.priority < checklist_.pair(*lowest).priority) lowest = i;
        }
        if (!lowest || checklist_.pair(*lowest).priority >= pair.priority) return std::nullopt;
        pending_nomination_.erase(*lowest);
        pending_nom_txn_.erase(*lowest);
        checklist_.replace_pair(*lowest, std::move(pair));
        return lowest;
    }

    static std::uint32_t check_priority(const Candidate& c) {
        return (c.priority & 0x00ffffffu) | (type_preference(CandidateType::PeerReflexive) << 24);
    }

    result<void, Error> start() {
        if (started_) {
            // A second start() would re-run checklist_.initialize(), which
            // replaces and re-sorts pairs_ while nominating_/
            // nominated_pair_/pending_nomination_/checked_pairs_ still hold
            // indices into the old ordering -- later Checklist::pair() calls
            // (pairs_.at) would throw std::out_of_range or act on the wrong
            // pair. Restart under fresh credentials is restart()'s job.
            return Error{ErrorCategory::Invalid, 0, "ICE checks already started"};
        }
        // A USE-CANDIDATE accepted before Start() must survive the rebuild:
        // snapshot the affected pairs by identity (local base + remote
        // address + component -- the checklist's own redundancy key: two
        // components can share a local base and a remote address, so an
        // address-only identity aliases across components and can protect
        // or restore the wrong pair) and re-apply them to the re-sorted
        // checklist. Indices are meaningless across initialize(), and so is
        // any concluded/nominated state computed against the old ordering.
        // Deferred nominations (full agent, pair not yet Succeeded) and
        // accepted ones (lite §7.3.2, nominated directly) are handled
        // separately: the latter restore bookkeeping WITHOUT replaying
        // Nominated/Completed the consumer already saw.
        struct NomIdentity {
            TransportAddress local_base;
            TransportAddress remote;
            std::uint16_t component;
        };
        std::vector<NomIdentity> deferred_noms;
        std::vector<NomIdentity> accepted_noms;
        deferred_noms.reserve(pending_nomination_.size());
        accepted_noms.reserve(nominated_pair_.size());
        for (const auto idx : pending_nomination_) {
            deferred_noms.push_back({checklist_.pair(idx).local.base,
                                     checklist_.pair(idx).remote.address,
                                     checklist_.pair(idx).local.component});
        }
        for (const auto& [component, idx] : nominated_pair_) {
            accepted_noms.push_back({checklist_.pair(idx).local.base,
                                     checklist_.pair(idx).remote.address,
                                     checklist_.pair(idx).local.component});
        }
        const bool was_concluded = concluded_;  // pre-Start lite acceptance
        // Protection-aware pair cap: bounded_pairs() keeps only the
        // top-priority pairs, and a nomination must survive the rebuild
        // even when a higher-priority newcomer would displace it. Accepted
        // (lite §7.3.2) and deferred (full agent, §7.3.1.5 pending) nominate
        // identities are both protected; protected pairs displace the
        // LOWEST-priority unprotected pair (the list is sorted descending,
        // so the victim is found from the back -- scanning forward evicted
        // the best unprotected route, the v0.8.0 regression), and the
        // configured bound still holds. (admit_pair() already refuses to
        // evict a Succeeded/nominated pair, so accepted nominations can
        // never outnumber the cap in the first place.)
        auto pairs = prune_pairs(form_pairs(local_candidates_, remote_candidates_, role_));
        const auto is_protected = [&](const CandidatePair& p) {
            for (const auto& n : accepted_noms) {
                if (p.local.component == n.component && p.local.base == n.local_base &&
                    p.remote.address == n.remote) {
                    return true;
                }
            }
            for (const auto& n : deferred_noms) {
                if (p.local.component == n.component && p.local.base == n.local_base &&
                    p.remote.address == n.remote) {
                    return true;
                }
            }
            return false;
        };
        if (pairs.size() > cfg_.max_candidate_pairs) {
            std::stable_sort(pairs.begin(), pairs.end(),
                             [](const CandidatePair& a, const CandidatePair& b) {
                                 return a.priority > b.priority;
                             });
            std::vector<CandidatePair> kept;
            kept.reserve(cfg_.max_candidate_pairs);
            for (auto& p : pairs) {
                if (kept.size() >= cfg_.max_candidate_pairs && !is_protected(p)) continue;
                if (kept.size() >= cfg_.max_candidate_pairs) {
                    // Displace the lowest-priority unprotected entry:
                    // `kept` inherits the descending sort, so the last
                    // unprotected element is the minimum. When every kept
                    // entry is protected the bound wins outright: the
                    // newcomer is dropped rather than appending past the
                    // cap (address-aliased nominations across components
                    // can otherwise overflow it).
                    auto vit =
                        std::find_if(kept.rbegin(), kept.rend(),
                                     [&](const CandidatePair& k) { return !is_protected(k); });
                    if (vit == kept.rend()) continue;
                    kept.erase(vit.base() - 1);
                }
                kept.push_back(std::move(p));
            }
            pairs = std::move(kept);
        }
        checklist_.initialize(std::move(pairs));
        ++checklist_generation_;
        // initialize() re-sorts and re-indexes the pairs (and clears the
        // triggered queue), so any index-tracking state captured against the
        // pre-Start checklist must go too. The learned candidates
        // themselves survive in local_candidates_/remote_candidates_.
        nominating_.clear();
        pending_nomination_.clear();
        pending_nom_txn_.clear();
        checked_pairs_.clear();
        nominated_pair_.clear();
        concluded_ = false;  // recomputed below from the re-applied nominations
        for (auto& [id, entry] : retired_checks_) (void)entry.txn.close();
        retired_checks_.clear();
        for (const auto& n : deferred_noms) {
            for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
                const CandidatePair& p = checklist_.pair(i);
                if (p.local.component == n.component && p.local.base == n.local_base &&
                    p.remote.address == n.remote && pending_nomination_.count(i) == 0) {
                    pending_nomination_.insert(i);
                    break;
                }
            }
        }
        for (const auto& n : accepted_noms) {
            for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
                CandidatePair& p = checklist_.pair(i);
                if (p.local.component != n.component || p.local.base != n.local_base ||
                    p.remote.address != n.remote) {
                    continue;
                }
                p.state = CandidatePairState::Succeeded;
                if (!p.nominated) {
                    p.nominated = true;
                    on_nominated(p.local.component, i, /*emit_event=*/false);
                }
                break;
            }
        }
        started_ = true;
        paced_ = false;
        if (cfg_.lite && cfg_.peer_is_lite && cfg_.trickle) {
            // The §6.2 selection runs once, here; candidates trickled
            // afterwards would never re-select and the session would
            // silently stall. Reject the combination loudly instead of
            // accepting a configuration that cannot converge.
            return Error{ErrorCategory::Invalid, 0,
                         "both-lite (lite + peer_is_lite) does not support trickle; "
                         "supply all candidates before Start"};
        }
        if (cfg_.lite && cfg_.peer_is_lite) {
            // RFC 8445 §6.2 (both-lite): "it selects a candidate pair based
            // on the ones in the candidate exchange ... and then updates
            // the peer with the new candidate information reflecting that
            // selection, if needed (it is never needed for an IPv4-only
            // host)". No checks are exchanged between lite agents; each
            // side selects from the exchange and concludes.
            //
            // Single-pair-per-component (the ordinary both-lite IPv4
            // deployment): the selection is identical for either role --
            // there is nothing to reconcile -- so BOTH endpoints apply it
            // (§8.2's updated candidate exchange applies to the multiple-
            // pair case). For multiple pairs per component only the
            // Controlling side self-selects: the Controlled side's
            // selection arrives via the peer's update, which this library
            // does not yet transport (documented conformance limitation).
            const bool single = [this] {
                for (const auto component : cfg_.components) {
                    std::size_t count = 0;
                    for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
                        if (checklist_.pair(i).local.component == component) ++count;
                    }
                    if (count > 1) return false;
                }
                return true;
            }();
            if (single || role_ == IceRole::Controlling) {
                for (const auto component : cfg_.components) {
                    std::optional<std::size_t> idx;
                    for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
                        if (checklist_.pair(i).local.component != component) continue;
                        if (!idx || checklist_.pair(i).priority > checklist_.pair(*idx).priority) {
                            idx = i;
                        }
                    }
                    if (!idx) continue;
                    CandidatePair& p = checklist_.pair(*idx);
                    p.state = CandidatePairState::Succeeded;
                    p.nominated = true;
                    on_nominated(component, *idx);
                }
                // Conclusion deliberately does NOT run here: the flags are
                // not final yet and the unified tail conclusion (below)
                // covers this path, including its failure outcomes (a
                // partial both-lite selection used to end Start silently).
            }
        }
        if (!cfg_.trickle) {
            // Non-trickle: every candidate is already known, so both sides
            // are trivially "done" -- preserves M8's one-shot behavior.
            local_done_ = true;
            remote_done_ = true;
        }
        // Conclusion runs for EVERY finalized Start path (not only restored
        // accepted nominations): running it earlier -- or gating it on
        // accepted_noms -- left an insufficient NON-EMPTY checklist (a
        // capped two-component both-lite selection with no pre-Start
        // nominations) in state() == Failed with no terminal event and --
        // for a lite agent, which has no pacing timer -- no later drive to
        // run maybe_conclude() again (the v0.10.0/v0.11.0 silent-terminal
        // findings). An EMPTY checklist is deliberately left Running:
        // peer-reflexive remote candidates can still be learned from
        // inbound checks (the responder test's flow), so it is "not yet",
        // not "nothing worked". The pre-Start conclusion's
        // duplicate-Completed suppression stays keyed on the
        // accepted-nomination identity.
        if (was_concluded && !accepted_noms.empty() &&
            checklist_.state(cfg_.components) == ChecklistState::Completed) {
            // Already reported pre-Start: restore the latch, don't replay
            // the Completed event for an unchanged generation.
            concluded_ = true;
        } else {
            maybe_conclude();  // empty checklists stay Running (see above)
        }
        return {};
    }

    // RFC 8445 §9: reset everything about the current ICE generation under
    // fresh credentials. See the file comment for what this deliberately
    // does *not* do (keep the old and new checklists running side by side).
    result<void, Error> restart(IceCredentials new_local, IceCredentials new_remote) {
        cfg_.local = std::move(new_local);
        cfg_.remote = std::move(new_remote);
        checklist_ = Checklist{};
        ++checklist_generation_;
        local_candidates_.clear();
        remote_candidates_.clear();
        remote_foundations_ = FoundationTable{};
        local_foundations_ = FoundationTable{};
        for (auto& [idx, txn] : active_checks_) (void)txn.close();
        active_checks_.clear();
        for (auto& [component, txn] : consent_checks_) (void)txn.close();
        consent_checks_.clear();
        consent_next_send_.clear();
        consent_last_ok_.clear();
        consent_lost_reported_.clear();
        nominated_pair_.clear();
        nominating_.clear();
        pending_nomination_.clear();
        pending_nom_txn_.clear();
        // checked_pairs_ is index-based against the (replaced) checklist and
        // would otherwise block admission of new peer-reflexive pairs into
        // recycled slots; outbound_/events_ may still hold datagrams and
        // events signed with the old generation's credentials.
        checked_pairs_.clear();
        for (auto& [id, entry] : retired_checks_) (void)entry.txn.close();
        retired_checks_.clear();
        outbound_.clear();
        events_.clear();
        started_ = false;
        paced_ = false;
        concluded_ = false;
        agent_failed_ = false;
        local_done_ = false;
        remote_done_ = false;
        return {};
    }

    // RFC 8838 §10/§12: insert freshly formed pairs for a trickled
    // candidate. Each pair is pruned against any existing pair sharing the
    // same (local base, remote address): if the existing pair is
    // Succeeded or InProgress it is kept as-is and the new pair dropped
    // (never discard proven/live connectivity); otherwise the
    // higher-priority pair's fields win, keeping the existing slot's state
    // (Waiting/Frozen/Failed pairs are all still eligible to be checked).
    // A genuinely new pair is added as Waiting, per §12.
    void insert_trickled_pairs(std::vector<CandidatePair> fresh) {
        for (auto& np : fresh) {
            auto existing = find_pair_index(np.local.base, np.remote.address, np.local.component);
            if (existing) {
                CandidatePair& old = checklist_.pair(*existing);
                if (old.state == CandidatePairState::Succeeded ||
                    old.state == CandidatePairState::InProgress) {
                    continue;
                }
                if (np.priority > old.priority) {
                    old.local = np.local;
                    old.remote = np.remote;
                    old.priority = np.priority;
                }
                continue;
            }
            np.state = CandidatePairState::Waiting;
            (void)admit_pair(std::move(np));
        }
        maybe_conclude();
    }

    // ---- Client side: driving per-pair check transactions ----

    void begin_check(std::size_t idx, bool use_candidate) {
        checked_pairs_.insert(idx);
        const CandidatePair& p = checklist_.pair(idx);
        CheckCmd cmd;
        cmd.target = p.remote.address;
        cmd.local_ufrag = cfg_.local.ufrag;
        cmd.peer = cfg_.remote;
        cmd.priority = check_priority(p.local);
        cmd.role = role_;
        cmd.tiebreaker = cfg_.tiebreaker;
        cmd.use_candidate = use_candidate;
        if (use_candidate) nominating_.insert(idx);

        if (auto prev = active_checks_.find(idx); prev != active_checks_.end()) {
            // RFC 8445 §7.3.1.4: a triggered check replaces an in-flight one
            // -- the agent "ceases the retransmissions" of the previous
            // check "but retains the ability to accept its response until
            // the transaction times out". Retire the old transaction
            // (answerable, no longer retransmitted) instead of discarding
            // it: discarding made repeated triggers on a slow path drop
            // every in-flight response and livelock the pair.
            retired_checks_.emplace(prev->second.txn_id(),
                                    Retired{checklist_generation_, idx, p.local.base,
                                            p.remote.address, std::move(prev->second)});
        }
        CheckTxn txn{cfg_.retx_policy, agent_now_};
        (void)txn.handle_write(cmd);
        if (pending_nomination_.count(idx) != 0) pending_nom_txn_[idx] = txn.txn_id();
        active_checks_[idx] = std::move(txn);
        const IceRole role = cmd.role;
        drain_check_transaction(idx, role);
    }

    void drain_check_transaction(std::size_t idx, IceRole request_role) {
        auto it = active_checks_.find(idx);
        if (it == active_checks_.end()) return;
        while (auto out = it->second.poll_write()) {
            outbound_.push_back(
                IceOutboundDatagram{out->bytes, checklist_.pair(idx).local.base, out->to});
        }
        while (auto ev = it->second.poll_event()) {
            handle_check_event(idx, *ev, request_role, it->second.nominating(),
                               is_txn(pending_nom_txn_, idx, it->second.txn_id()));
            it = active_checks_.find(idx);
            if (it == active_checks_.end()) break;
        }
        // Erase the finished transaction here rather than at the next
        // timeout sweep: a done-but-lingering entry keeps
        // maybe_conclude()'s active-checks gate closed, so a session
        // nominated by an inbound USE-CANDIDATE only concluded on some
        // later timer drive (one stale pacing wake-up).
        it = active_checks_.find(idx);
        if (it != active_checks_.end() && it->second.done()) active_checks_.erase(it);
    }

    struct Retired;  // defined with the members; used in parameter lists below

    // RFC 8445 §16.1: the tiebreaker is "a random number in [0, 2^63-1]",
    // and §7.3.1.1 makes it security-relevant: in a role glare the larger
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
        return seed & 0x7FFF'FFFF'FFFF'FFFFull;  // [0, 2^63-1] per §16.1
    }

    static bool is_txn(const std::unordered_map<std::size_t, TxnId>& txns, std::size_t idx,
                       const TxnId& id) {
        auto it = txns.find(idx);
        return it != txns.end() && it->second == id;
    }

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
    [[nodiscard]] bool retired_still_matches(const Retired& r) const {
        if (r.generation != checklist_generation_) return false;
        if (r.idx >= checklist_.pairs().size()) return false;
        const CandidatePair& p = checklist_.pair(r.idx);
        return p.local.base == r.local_base && p.remote.address == r.remote_address;
    }

    void drain_retired(const TxnId& id) {
        auto it = retired_checks_.find(id);
        if (it == retired_checks_.end()) return;
        if (!retired_still_matches(it->second)) {
            // Stale generation (restart()/start() rebuilt the checklist) or
            // a replaced slot: the response belongs to a dead world.
            retired_checks_.erase(it);
            return;
        }
        const std::size_t idx = it->second.idx;
        auto& txn = it->second.txn;
        while (txn.poll_write()) {
        }
        while (auto ev = txn.poll_event()) {
            if (ev->kind != CheckEvent::Kind::Success &&
                ev->kind != CheckEvent::Kind::RoleConflict) {
                continue;
            }
            const bool is_nomination = txn.nominating();
            const bool is_pending = is_txn(pending_nom_txn_, idx, id);
            const bool stash_nomination = !is_nomination && nominating_.erase(idx) != 0;
            const bool stash_pending = !is_pending && pending_nomination_.erase(idx) != 0;
            handle_check_event(idx, *ev, txn.request_role(), is_nomination, is_pending);
            if (stash_nomination) nominating_.insert(idx);
            if (stash_pending) pending_nomination_.insert(idx);
        }
        if (txn.done()) retired_checks_.erase(it);
    }

    void handle_check_event(std::size_t idx, const CheckEvent& ev, IceRole request_role,
                            bool txn_is_nomination, bool txn_is_pending) {
        CandidatePair& p = checklist_.pair(idx);
        switch (ev.kind) {
            case CheckEvent::Kind::Success: {
                const bool was_nominating = nominating_.erase(idx) != 0;
                const bool peer_wants_nomination = pending_nomination_.erase(idx) != 0;
                p.state = CandidatePairState::Succeeded;
                checklist_.unfreeze_same_foundation(idx);
                // The succeeded slot is also this agent's valid-list entry. Preserve
                // the send base while replacing the local candidate by the mapping.
                auto known = std::find_if(
                    local_candidates_.begin(), local_candidates_.end(), [&](const auto& c) {
                        return c.component == p.local.component && c.address == ev.mapped;
                    });
                if (known != local_candidates_.end()) {
                    auto valid_local = *known;
                    valid_local.base = p.local.base;
                    p.local = std::move(valid_local);
                } else {
                    Candidate learned = p.local;
                    learned.type = CandidateType::PeerReflexive;
                    learned.address = ev.mapped;
                    learned.related_address = learned.base;
                    learned.priority = check_priority(p.local);
                    learned.mdns_name.reset();
                    learned.foundation = "prflx" + local_foundations_.assign(
                                                       learned.type, learned.base, std::nullopt);
                    while (std::any_of(local_candidates_.begin(), local_candidates_.end(),
                                       [&](const auto& c) {
                                           return c.foundation == learned.foundation &&
                                                  (c.type != learned.type ||
                                                   c.base.family != learned.base.family ||
                                                   c.base.ip != learned.base.ip);
                                       }))
                        learned.foundation.insert(0, "p");
                    local_candidates_.push_back(learned);
                    p.local = std::move(learned);
                }
                p.update_priority(role_);
                if (was_nominating || peer_wants_nomination) {
                    p.nominated = true;
                    on_nominated(p.local.component, idx);
                } else {
                    maybe_nominate(p.local.component);
                }
                break;
            }
            case CheckEvent::Kind::RoleConflict: {
                // RFC 8445 §7.2.5.1: "if the ICE agent included an
                // ICE-CONTROLLED attribute in the request, the agent MUST
                // switch to the controlling role. If the agent included an
                // ICE-CONTROLLING attribute, ... to the controlled role."
                // The *request's* attribute decides -- not a toggle of the
                // current role, which mis-switched when a delayed 487
                // arrived after a glare-driven role change. "The agent MUST
                // change the tiebreaker value" while switching.
                nominating_.erase(idx);
                const IceRole target = (request_role == IceRole::Controlling)
                                           ? IceRole::Controlled
                                           : IceRole::Controlling;
                if (role_ != target) {
                    role_ = target;
                    cfg_.tiebreaker = random_tiebreaker();
                    for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
                        checklist_.pair(i).update_priority(role_);
                    }
                    if (role_ == IceRole::Controlling) nominate_all_components();
                }
                p.state = CandidatePairState::Waiting;
                checklist_.trigger(idx);
                break;
            }
            case CheckEvent::Kind::Error:
            case CheckEvent::Kind::Timeout: {
                // Attribute by transaction identity: a nomination flag can
                // outlive its transaction (a triggered check superseded the
                // nomination), and the replacement's timeout must not be
                // mistaken for the nomination's failure -- that spuriously
                // latched the checklist Failed and stopped consent.
                const bool nomination_failed = txn_is_nomination && nominating_.erase(idx) != 0;
                const bool peer_nomination_failed =
                    txn_is_pending && pending_nomination_.erase(idx) != 0;
                pending_nom_txn_.erase(idx);
                if (nomination_failed || peer_nomination_failed) {
                    p.state = CandidatePairState::Failed;
                    // RFC 8445 §7.2.5.3.4, both paragraphs: "If the request
                    // fails, the agent MUST remove the candidate pair from
                    // the valid list, set the candidate pair state to
                    // Failed, and set the checklist state to Failed" -- for
                    // a nomination we sent (controlling) and for one the
                    // peer's USE-CANDIDATE triggered (controlled) alike.
                    // No fallback nomination, no retry: consent freshness
                    // cannot rescue a nomination that never completed.
                    checklist_.fail();
                    maybe_conclude();
                } else if (p.state != CandidatePairState::Succeeded) {
                    p.state = CandidatePairState::Failed;
                }
                // else: a retired transaction's success already proved this
                // pair (§7.2.5.3.2 -- validity never regresses); the live
                // replacement's failure doesn't undo it.
                break;
            }
        }
    }

    // Kick maybe_nominate() for every component present in the checklist.
    void nominate_all_components() {
        std::vector<std::uint16_t> components;
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            const auto c = checklist_.pair(i).local.component;
            if (std::find(components.begin(), components.end(), c) == components.end()) {
                components.push_back(c);
            }
        }
        for (const auto c : components) maybe_nominate(c);
    }

    void maybe_nominate(std::uint16_t component) {
        if (concluded_) return;  // terminal: no nominations after Failed
        if (role_ != IceRole::Controlling) return;
        if (nominated_pair_.count(component) != 0) return;
        // Pending nomination is separate from a successfully selected pair.
        // Never dispatch two nominations for the same component concurrently.
        for (const auto idx : nominating_) {
            if (checklist_.pair(idx).local.component == component) return;
        }
        auto idx = checklist_.best_valid_pair(component);
        if (!idx) return;
        begin_check(*idx, /*use_candidate=*/true);
    }

    void on_nominated(std::uint16_t component, std::size_t idx, bool emit_event = true) {
        if (nominated_pair_.count(component) != 0 && nominated_pair_[component] == idx &&
            checklist_.pair(idx).nominated) {
            return;  // already selected: no re-emission, no consent reset
        }
        const CandidatePair& p = checklist_.pair(idx);
        // RFC 8445 §8.1.2 "Updating States": pairs of the same component
        // that never got a chance to run no longer matter once one is
        // selected. In-flight (InProgress) checks are left to finish on
        // their own; their outcome is simply ignored for scheduling.
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            if (i == idx) continue;
            CandidatePair& other = checklist_.pair(i);
            if (other.local.component != component) continue;
            if (other.state == CandidatePairState::Waiting ||
                other.state == CandidatePairState::Frozen) {
                other.state = CandidatePairState::Failed;
            }
        }
        if (emit_event) {
            events_.push_back(IceAgentEvent{IceAgentEvent::Kind::Nominated, component, p.local.base,
                                            p.remote.address});
        }

        nominated_pair_[component] = idx;
        if (cfg_.consent && !cfg_.lite) {
            // RFC 7675 §5.1: consent is gained the moment a pair succeeds;
            // nomination implies a successful check, so start the clock now.
            const auto now = agent_now_;
            consent_last_ok_[component] = now;
            consent_next_send_[component] = now + next_consent_interval();
        }
    }

    void maybe_conclude() {
        if (concluded_) return;
        // A nomination check in flight doesn't change the pair's
        // CandidatePairState (it's already Succeeded), so Checklist::state()
        // can't tell "waiting on a nomination response" apart from "nothing
        // left to try". Don't judge completion/failure while anything --
        // ordinary or nominating -- is still active.
        if (!active_checks_.empty()) return;
        const auto st = checklist_.state(cfg_.components);
        if (st == ChecklistState::Completed) {
            concluded_ = true;
            events_.push_back(IceAgentEvent{IceAgentEvent::Kind::Completed, 0, {}, {}});
            return;
        }
        // RFC 8838: more candidates -- and therefore more pairs -- might
        // still trickle in from either side, so Failed can't be declared
        // until both sides have signaled their candidate generation is
        // complete. (Non-trickle Start() sets both flags immediately, so
        // this is a no-op restriction for M8-style one-shot usage.)
        if (!(local_done_ && remote_done_)) return;
        // Failure cannot be inferred before checks have started: signalling
        // end-of-candidates before Start (trickle) leaves the checklist
        // unformed, which is "not yet", not "nothing worked" -- latching
        // agent_failed_ there disabled consent for a session that Start()
        // then completes.
        if (!started_) return;
        // An empty checklist is peer-reflexive WAITING, never failure:
        // inbound checks can still teach remote candidates (the responder
        // flow -- a peer that knows our address needs no signaling on our
        // side). This is the same policy Start() applies, centralized here
        // so the outcome cannot depend on whether the peer's first check
        // or our own timer lands first (the v0.12.0 ordering finding);
        // latching Failed on empty+done made the receiver terminal before
        // the peer packet arrived. Failure requires a NON-EMPTY exhausted
        // checklist. An application wanting a hard deadline on a silent
        // peer owns that deadline itself.
        if (st == ChecklistState::Failed) {
            concluded_ = true;
            agent_failed_ = true;
            // Consent is gated on !agent_failed_, so nothing would ever
            // service these again; close them instead of leaving deadlines
            // poll_timeout() could still report (a spin).
            for (auto& [component, txn] : consent_checks_) (void)txn.close();
            consent_checks_.clear();
            consent_next_send_.clear();
            events_.push_back(IceAgentEvent{IceAgentEvent::Kind::Failed, 0, {}, {}});
        }
    }

    // ---- Consent freshness (RFC 7675) ----

    // Drives every nominated component's consent schedule: send a check
    // when due, and declare ConsentLost once consent_timeout has elapsed
    // since the last valid response.
    void run_consent(TimePoint now_time) {
        for (auto it = consent_checks_.begin(); it != consent_checks_.end();) {
            const std::uint16_t component = it->first;
            (void)it->second.handle_timeout(now_time);
            drain_consent_transaction(component);
            it = consent_checks_.find(component);
            if (it != consent_checks_.end() && it->second.done()) {
                it = consent_checks_.erase(it);
            } else if (it != consent_checks_.end()) {
                ++it;
            }
        }
        for (auto& [component, idx] : nominated_pair_) {
            auto& next_send = consent_next_send_[component];
            if (now_time >= next_send) {
                next_send = now_time + next_consent_interval();
                begin_consent_check(component, idx);
            }
            if (consent_lost_reported_.count(component) != 0) continue;
            const auto ok_it = consent_last_ok_.find(component);
            const TimePoint baseline = ok_it != consent_last_ok_.end() ? ok_it->second : now_time;
            if (now_time - baseline >= cfg_.consent_timeout) {
                consent_lost_reported_.insert(component);
                events_.push_back(
                    IceAgentEvent{IceAgentEvent::Kind::ConsentLost, component, {}, {}});
            }
        }
    }

    // RFC 7675 §5.1: each consent check is a plain connectivity check (no
    // USE-CANDIDATE) sent exactly once -- no retransmission, since a fresh
    // one is sent every interval regardless of outcome.
    void begin_consent_check(std::uint16_t component, std::size_t idx) {
        const CandidatePair& p = checklist_.pair(idx);
        CheckCmd cmd;
        cmd.target = p.remote.address;
        cmd.local_ufrag = cfg_.local.ufrag;
        cmd.peer = cfg_.remote;
        cmd.priority = check_priority(p.local);
        cmd.role = role_;
        cmd.tiebreaker = cfg_.tiebreaker;
        cmd.use_candidate = false;

        CheckTxn txn{RetxPolicy{.max_retrans = 0, .final_wait_multiplier = 1.0}, agent_now_};
        (void)txn.handle_write(cmd);
        consent_checks_[component] = std::move(txn);
        drain_consent_transaction(component);
    }

    void drain_consent_transaction(std::uint16_t component) {
        auto it = consent_checks_.find(component);
        if (it == consent_checks_.end()) return;
        const auto pair_it = nominated_pair_.find(component);
        while (auto out = it->second.poll_write()) {
            const TransportAddress local_addr = pair_it != nominated_pair_.end()
                                                    ? checklist_.pair(pair_it->second).local.base
                                                    : TransportAddress{};
            outbound_.push_back(IceOutboundDatagram{out->bytes, local_addr, out->to});
        }
        while (auto ev = it->second.poll_event()) {
            if (consent_lost_reported_.count(component) != 0) continue;
            // RFC 7675 §5.2: "Consent for sending application data is
            // immediately revoked by an authenticated STUN response with
            // error code Forbidden (403)." Only validator-passed responses
            // ever surface as Error events (unverifiable ones are discarded
            // inside the transaction), so this 403 was authenticated; a
            // spoofed one never gets here.
            if (ev->kind == CheckEvent::Kind::Error && ev->error_code == 403) {
                consent_lost_reported_.insert(component);
                events_.push_back(
                    IceAgentEvent{IceAgentEvent::Kind::ConsentLost, component, {}, {}});
                consent_checks_.erase(it);
                return;
            }
            // RFC 7675 §5.1: a valid response before expiry refreshes
            // consent; once ConsentLost has latched, a late response does
            // NOT re-establish it. Other errors and timeouts need no
            // handling here -- expiry is judged purely by elapsed time
            // since the last success, checked in run_consent().
            if (ev->kind == CheckEvent::Kind::Success) {
                consent_last_ok_[component] = agent_now_;
            }
        }
    }

    // RFC 7675 §5.1: each interval randomized in [0.8, 1.2] x the basic
    // period to avoid synchronized consent checks across many sessions --
    // see the file comment for why this uses a small deterministic PRNG
    // rather than a cryptographic one.
    [[nodiscard]] Duration next_consent_interval() {
        consent_prng_ ^= consent_prng_ << 13;
        consent_prng_ ^= consent_prng_ >> 7;
        consent_prng_ ^= consent_prng_ << 17;
        const double frac = static_cast<double>(consent_prng_ % 1000) / 1000.0;  // [0, 1)
        const double factor = 0.8 + frac * 0.4;                                  // [0.8, 1.2)
        return std::chrono::duration_cast<Duration>(cfg_.consent_period * factor);
    }

    // ---- Server side: inbound checks (RFC 8445 §7.3) ----

    result<void, Error> handle_inbound_request(const IceInboundDatagram& dg) {
        auto parsed = parse_inbound_check(to_span(dg.data), cfg_.local, cfg_.remote.ufrag, crypto_);
        if (!parsed) return {};  // malformed/unauthenticated: drop silently (see file comment)
        const InboundCheck& check = parsed.value();

        auto conflict = resolve_role_conflict(role_, cfg_.tiebreaker, check);
        // RFC 8445 §4.2: a lite agent never controls, so it must not honor
        // an instruction to switch to Controlling -- reply 487 instead (a
        // well-behaved peer won't send ICE-CONTROLLED to a lite agent in
        // the first place, since role is normally settled out of band).
        if (cfg_.lite && conflict == RoleConflictOutcome::SwitchToControlling) {
            conflict = RoleConflictOutcome::Reply487;
        }
        if (conflict == RoleConflictOutcome::Reply487) {
            send_role_conflict_response(dg, check.txn_id);
            return {};
        }
        if (conflict == RoleConflictOutcome::SwitchToControlled) {
            role_ = IceRole::Controlled;
            for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
                checklist_.pair(i).update_priority(role_);
            }
        } else if (conflict == RoleConflictOutcome::SwitchToControlling) {
            role_ = IceRole::Controlling;
            for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
                checklist_.pair(i).update_priority(role_);
            }
            // Same reasoning as flip_role(): already-valid pairs will never
            // generate a new check event, so nomination must be kicked here.
            nominate_all_components();
        }

        const auto admitted = find_or_learn_pair(dg.local, dg.from, check.priority);
        send_success_response(dg, check.txn_id);
        if (!admitted) return {};
        const auto idx = *admitted;
        checklist_.trigger(idx);

        if (check.use_candidate && cfg_.lite) {
            // RFC 8445 §7.3.2 (lite): an accepted USE-CANDIDATE request
            // constructs the valid, nominated pair directly -- local = the
            // address the request arrived on, remote = its source, "an
            // arbitrary priority" -- with no checks of our own (§2.5: lite
            // agents do not generate connectivity checks).
            CandidatePair& p = checklist_.pair(idx);
            p.state = CandidatePairState::Succeeded;
            if (!p.nominated) {
                p.nominated = true;
                on_nominated(p.local.component, idx);
                maybe_conclude();
            }
            return {};
        }
        if (check.use_candidate) {
            // RFC 8445 §7.3.1.5 "Updating the Nominated Flag": the
            // controlled side learns nomination from the peer's request,
            // not from a check it sends itself.
            CandidatePair& p = checklist_.pair(idx);
            if (p.state == CandidatePairState::Succeeded && !p.nominated) {
                // Idempotent: a repeat USE-CANDIDATE for an already-
                // nominated pair neither re-emits Nominated nor refreshes
                // consent (RFC 7675 §5.1 -- only a matched response
                // refreshes).
                p.nominated = true;
                on_nominated(p.local.component, idx);
                // Conclude now, not on some later timer drive: without
                // this, a Controlled session nominated by its peer kept
                // reporting its (dead) pacing deadline until the next
                // handle_timeout happened to run maybe_conclude -- the
                // stale-deadline spin v0.6.0/v0.7.0 shipped.
                maybe_conclude();
            } else if (p.state != CandidatePairState::Succeeded) {
                pending_nomination_.insert(idx);
            }
        }
        return {};
    }

    // Look up an existing pair by (local base, remote address), the
    // redundancy key both peer-reflexive learning and trickled-pair
    // insertion prune against.
    [[nodiscard]] std::optional<std::size_t> find_pair_index(
        const TransportAddress& local_base, const TransportAddress& remote_addr,
        std::optional<std::uint16_t> component = std::nullopt) const {
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            const CandidatePair& p = checklist_.pair(i);
            if (p.local.base == local_base && p.remote.address == remote_addr &&
                (!component || p.local.component == *component))
                return i;
        }
        return std::nullopt;
    }

    // Find the existing pair for (local, remote), or learn a new
    // peer-reflexive remote candidate and pair (RFC 8445 §7.3.1.3/.4).
    std::optional<std::size_t> find_or_learn_pair(const TransportAddress& local_addr,
                                                  const TransportAddress& remote_addr,
                                                  std::uint32_t priority) {
        if (auto idx = find_pair_index(local_addr, remote_addr)) return idx;

        const Candidate* local_cand = nullptr;
        for (const auto& c : local_candidates_) {
            if (c.base == local_addr) {
                local_cand = &c;
                break;
            }
        }

        Candidate remote_c;
        remote_c.type = CandidateType::PeerReflexive;
        remote_c.address = remote_addr;
        remote_c.base = remote_addr;
        remote_c.component = local_cand != nullptr ? local_cand->component : kComponentRtp;
        remote_c.priority = priority;

        CandidatePair p;
        p.local = local_cand != nullptr ? *local_cand : synthetic_local(local_addr);
        p.remote = remote_c;
        p.state = CandidatePairState::Waiting;
        p.update_priority(role_);
        auto idx = admit_pair(std::move(p));
        if (idx) {
            remote_c.foundation =
                remote_foundations_.assign(CandidateType::PeerReflexive, remote_addr, std::nullopt);
            checklist_.pair(*idx).remote.foundation = remote_c.foundation;
            remote_candidates_.push_back(std::move(remote_c));
        }
        return idx;
    }

    [[nodiscard]] static Candidate synthetic_local(const TransportAddress& addr) {
        // Defensive fallback if the adapter reports a `local` address that
        // doesn't match any known local candidate's base -- should not
        // happen in correct usage, but avoids fabricating an invalid pair.
        Candidate c;
        c.type = CandidateType::Host;
        c.address = addr;
        c.base = addr;
        c.component = kComponentRtp;
        c.foundation = "0";
        return c;
    }

    void send_success_response(const IceInboundDatagram& dg, const TxnId& txn_id) {
        auto resp = build_check_success_response(txn_id, dg.from, cfg_.local.pwd, crypto_);
        if (!resp) return;
        outbound_.push_back(IceOutboundDatagram{resp.value(), dg.local, dg.from});
    }
    void send_role_conflict_response(const IceInboundDatagram& dg, const TxnId& txn_id) {
        auto resp = build_role_conflict_response(txn_id, cfg_.local.pwd, crypto_);
        if (!resp) return;
        outbound_.push_back(IceOutboundDatagram{resp.value(), dg.local, dg.from});
    }

    IceAgentConfig cfg_;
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
    std::unordered_map<std::uint16_t, std::size_t> nominated_pair_;   // component -> pair index
    std::unordered_map<std::uint16_t, CheckTxn> consent_checks_;      // in-flight consent check
    std::unordered_map<std::uint16_t, TimePoint> consent_next_send_;  // next scheduled send
    std::unordered_map<std::uint16_t, TimePoint> consent_last_ok_;    // last valid consent response
    std::unordered_set<std::uint16_t> consent_lost_reported_;         // latch: ConsentLost emitted
    std::uint64_t consent_prng_ = 1;
    std::deque<IceOutboundDatagram> outbound_;
    std::deque<IceAgentEvent> events_;
    bool started_ = false;
    bool closed_ = false;  // close() is terminal: no entry point may revive the agent
    bool agent_failed_ =
        false;  // terminal Failed: stops consent (concluded_ also covers Completed)
    bool paced_ = false;
    bool concluded_ = false;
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
