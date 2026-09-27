// byoio::ice — IceAgent: the sans-IO orchestration layer (RFC 8445 §7/§8).
//
// Wires together the pieces built so far into one Protocol: a Checklist
// (§6.1.4 scheduling), per-pair CheckClientTransaction instances (§7.2
// client side), inbound-check message handling (§7.3 server side, from
// check.hpp), peer-reflexive candidate learning (§7.3.1.3), role-conflict
// handling (§7.3.1.1), and regular nomination + concluding ICE (§8).
//
// Trickle ICE (RFC 8838): when `IceAgentConfig::trickle` is set,
// add_local_candidate()/add_remote_candidate() also work *after* Start(),
// pairing the new candidate against every already-known candidate on the
// other side (§10/§12 -- reusing form_pairs() for the single-candidate
// case) and inserting the result as Waiting via Checklist::add_pair(). A
// redundant new pair (same local base + remote address as an existing one)
// is pruned against the existing pair, favoring priority except that a
// pair with a live check (InProgress) or already Succeeded is never
// replaced -- a conservative simplification of RFC 8838 §10's full pruning
// rule that avoids invalidating an in-flight/validated check.
// local_candidates_done()/remote_candidates_done() mark each side's
// candidate generation complete (RFC 8838 §13/§14); Failed is only
// declared once both sides are done *and* nothing is left to try, so a
// still-trickling session isn't misdiagnosed as failed. When `trickle` is
// unset (the default), Start() marks both sides done immediately,
// preserving the M8 one-shot behavior exactly.
//
// Scope still deliberately deferred to later milestones:
//   * Multi-stream sessions: one IceAgent runs exactly one checklist, for
//     one or more *components* of a single media stream. Running several
//     streams means running several IceAgents and propagating a succeeded
//     pair's foundation across them via each Checklist's
//     unfreeze_foundation() (see checklist.hpp's class comment).
//   * ICE-lite, consent freshness (RFC 7675), and ICE restart (§9): later
//     milestones.
//   * Triggered checks are only dispatched on the next Ta pacing tick, not
//     immediately on arrival -- simpler clock handling at the cost of a
//     small latency most real stacks avoid by firing them right away.
//   * Malformed or unauthenticated inbound checks are dropped silently
//     rather than answered with a STUN error response.
//   * Candidate order preservation while trickling (§17) and half-trickle
//     interop (§16) are not specially handled -- candidates are processed
//     in whatever order handle_write() receives them.
#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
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
};

// Application commands. Non-trickle usage: add every local and remote
// candidate, then send Start exactly once to form pairs and begin
// checking. Trickle usage (IceAgentConfig::trickle = true): Start may be
// sent with zero or partial candidates already added; further
// AddLocalCandidate/AddRemoteCandidate commands keep pairing incrementally,
// and LocalCandidatesDone/RemoteCandidatesDone signal each side's candidate
// generation is complete (RFC 8838 §13/§14).
struct IceAgentCmd {
    enum class Kind {
        AddLocalCandidate,
        AddRemoteCandidate,
        Start,
        LocalCandidatesDone,
        RemoteCandidatesDone,
    } kind;
    Candidate candidate{};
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
    enum class Kind { Nominated, Completed, Failed } kind;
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

    explicit IceAgent(IceAgentConfig cfg) : cfg_(std::move(cfg)) { role_ = cfg_.role; }

    result<void, Error> handle_write(IceAgentCmd cmd) {
        switch (cmd.kind) {
            case IceAgentCmd::Kind::AddLocalCandidate: {
                if (started_) {
                    insert_trickled_pairs(form_pairs({cmd.candidate}, remote_candidates_, role_));
                }
                local_candidates_.push_back(std::move(cmd.candidate));
                return {};
            }
            case IceAgentCmd::Kind::AddRemoteCandidate: {
                if (started_) {
                    insert_trickled_pairs(form_pairs(local_candidates_, {cmd.candidate}, role_));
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
        }
        return {};
    }

    result<void, Error> handle_read(IceInboundDatagram dg) {
        if (!byoio::stun::is_stun(to_span(dg.data))) return {};
        auto decoded = byoio::stun::decode(to_span(dg.data));
        if (!decoded) return {};
        if (decoded.value().cls == byoio::stun::MsgClass::Request) {
            return handle_inbound_request(dg);
        }
        const TxnId txn_id = decoded.value().txn_id;
        for (auto& [idx, txn] : active_checks_) {
            if (txn.txn_id() != txn_id) continue;
            RawDatagram inner{dg.from, std::move(dg.data)};
            auto r = txn.handle_read(std::move(inner));
            drain_check_transaction(idx);
            maybe_conclude();
            return r;
        }
        return {};
    }

    result<void, Error> handle_event(std::monostate) { return {}; }

    result<void, Error> handle_timeout(TimePoint now_time) {
        CheckTxn::now() = now_time;
        for (auto it = active_checks_.begin(); it != active_checks_.end();) {
            const std::size_t idx = it->first;
            (void)it->second.handle_timeout(now_time);
            drain_check_transaction(idx);
            it = active_checks_.find(idx);
            if (it != active_checks_.end() && it->second.done()) {
                it = active_checks_.erase(it);
            } else if (it != active_checks_.end()) {
                ++it;
            }
        }
        if (started_) {
            if (!paced_) {
                paced_ = true;
                next_pace_ = now_time;
            }
            if (now_time >= next_pace_) {
                next_pace_ = now_time + cfg_.ta;
                if (auto idx = checklist_.next_check()) begin_check(*idx, /*use_candidate=*/false);
            }
        }
        maybe_conclude();
        return {};
    }

    std::optional<IceOutboundDatagram> poll_write() {
        if (outbound_.empty()) return std::nullopt;
        auto o = std::move(outbound_.front());
        outbound_.pop_front();
        return o;
    }
    std::optional<IceAgentEvent> poll_read() {
        if (events_.empty()) return std::nullopt;
        auto e = std::move(events_.front());
        events_.pop_front();
        return e;
    }
    std::optional<IceAgentEvent> poll_event() { return poll_read(); }
    std::optional<TimePoint> poll_timeout() {
        std::optional<TimePoint> best;
        if (started_) best = next_pace_;
        for (auto& [idx, txn] : active_checks_) {
            auto t = txn.poll_timeout();
            if (t && (!best || *t < *best)) best = t;
        }
        return best;
    }
    result<void, Error> close() {
        for (auto& [idx, txn] : active_checks_) (void)txn.close();
        active_checks_.clear();
        return {};
    }

    [[nodiscard]] ChecklistState state() const { return checklist_.state(cfg_.components); }
    [[nodiscard]] IceRole role() const noexcept { return role_; }
    [[nodiscard]] const Checklist& checklist() const noexcept { return checklist_; }

private:
    result<void, Error> start() {
        auto pairs = prune_pairs(form_pairs(local_candidates_, remote_candidates_, role_));
        checklist_.initialize(std::move(pairs));
        started_ = true;
        paced_ = false;
        if (!cfg_.trickle) {
            // Non-trickle: every candidate is already known, so both sides
            // are trivially "done" -- preserves M8's one-shot behavior.
            local_done_ = true;
            remote_done_ = true;
        }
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
            auto existing = find_pair_index(np.local.base, np.remote.address);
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
            (void)checklist_.add_pair(std::move(np));
        }
        maybe_conclude();
    }

    // ---- Client side: driving per-pair check transactions ----

    void begin_check(std::size_t idx, bool use_candidate) {
        const CandidatePair& p = checklist_.pair(idx);
        CheckCmd cmd;
        cmd.target = p.remote.address;
        cmd.local_ufrag = cfg_.local.ufrag;
        cmd.peer = cfg_.remote;
        cmd.priority = p.local.priority;
        cmd.role = role_;
        cmd.tiebreaker = cfg_.tiebreaker;
        cmd.use_candidate = use_candidate;
        if (use_candidate) nominating_.insert(idx);

        CheckTxn txn{cfg_.retx_policy};
        (void)txn.handle_write(cmd);
        active_checks_[idx] = std::move(txn);
        drain_check_transaction(idx);
    }

    void drain_check_transaction(std::size_t idx) {
        auto it = active_checks_.find(idx);
        if (it == active_checks_.end()) return;
        while (auto out = it->second.poll_write()) {
            outbound_.push_back(
                IceOutboundDatagram{out->bytes, checklist_.pair(idx).local.base, out->to});
        }
        while (auto ev = it->second.poll_event()) {
            handle_check_event(idx, *ev);
            it = active_checks_.find(idx);
            if (it == active_checks_.end()) break;
        }
    }

    void handle_check_event(std::size_t idx, const CheckEvent& ev) {
        CandidatePair& p = checklist_.pair(idx);
        switch (ev.kind) {
            case CheckEvent::Kind::Success: {
                const bool was_nominating = nominating_.erase(idx) != 0;
                const bool peer_wants_nomination = pending_nomination_.erase(idx) != 0;
                p.state = CandidatePairState::Succeeded;
                checklist_.unfreeze_same_foundation(idx);
                if (was_nominating || peer_wants_nomination) {
                    p.nominated = true;
                    on_nominated(p.local.component, idx);
                } else {
                    maybe_nominate(p.local.component);
                }
                break;
            }
            case CheckEvent::Kind::RoleConflict: {
                // RFC 8445 §7.2.5.2.4: the peer rejected our check because
                // our claimed role conflicts with its own; switch and
                // re-enqueue this pair as a triggered check.
                nominating_.erase(idx);
                flip_role();
                p.state = CandidatePairState::Waiting;
                checklist_.trigger(idx);
                break;
            }
            case CheckEvent::Kind::Error:
            case CheckEvent::Kind::Timeout: {
                nominating_.erase(idx);
                p.state = CandidatePairState::Failed;
                break;
            }
        }
    }

    void flip_role() {
        role_ = (role_ == IceRole::Controlling) ? IceRole::Controlled : IceRole::Controlling;
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            checklist_.pair(i).update_priority(role_);
        }
    }

    void maybe_nominate(std::uint16_t component) {
        if (role_ != IceRole::Controlling) return;
        if (nominated_component_.count(component) != 0) return;
        auto idx = checklist_.best_valid_pair(component);
        if (!idx) return;
        nominated_component_.insert(component);
        begin_check(*idx, /*use_candidate=*/true);
    }

    void on_nominated(std::uint16_t component, std::size_t idx) {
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
        events_.push_back(IceAgentEvent{IceAgentEvent::Kind::Nominated, component, p.local.base,
                                        p.remote.address});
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
        // An empty checklist reports Running (see Checklist::state()), which
        // is correct while candidates may still arrive but wrong once both
        // sides are done and nothing was ever paired -- treat that as Failed
        // too.
        if (st == ChecklistState::Failed || checklist_.pairs().empty()) {
            concluded_ = true;
            events_.push_back(IceAgentEvent{IceAgentEvent::Kind::Failed, 0, {}, {}});
        }
    }

    // ---- Server side: inbound checks (RFC 8445 §7.3) ----

    result<void, Error> handle_inbound_request(const IceInboundDatagram& dg) {
        auto parsed = parse_inbound_check(to_span(dg.data), cfg_.local, cfg_.remote.ufrag, crypto_);
        if (!parsed) return {};  // malformed/unauthenticated: drop silently (see file comment)
        const InboundCheck& check = parsed.value();

        const auto conflict = resolve_role_conflict(role_, cfg_.tiebreaker, check);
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
        }

        const std::size_t idx = find_or_learn_pair(dg.local, dg.from, check.priority);
        checklist_.trigger(idx);
        send_success_response(dg, check.txn_id);

        if (check.use_candidate) {
            // RFC 8445 §7.3.1.5 "Updating the Nominated Flag": the
            // controlled side learns nomination from the peer's request,
            // not from a check it sends itself.
            CandidatePair& p = checklist_.pair(idx);
            if (p.state == CandidatePairState::Succeeded) {
                p.nominated = true;
                on_nominated(p.local.component, idx);
            } else {
                pending_nomination_.insert(idx);
            }
        }
        return {};
    }

    // Look up an existing pair by (local base, remote address), the
    // redundancy key both peer-reflexive learning and trickled-pair
    // insertion prune against.
    [[nodiscard]] std::optional<std::size_t> find_pair_index(
        const TransportAddress& local_base, const TransportAddress& remote_addr) const {
        for (std::size_t i = 0; i < checklist_.pairs().size(); ++i) {
            const CandidatePair& p = checklist_.pair(i);
            if (p.local.base == local_base && p.remote.address == remote_addr) return i;
        }
        return std::nullopt;
    }

    // Find the existing pair for (local, remote), or learn a new
    // peer-reflexive remote candidate and pair (RFC 8445 §7.3.1.3/.4).
    std::size_t find_or_learn_pair(const TransportAddress& local_addr,
                                   const TransportAddress& remote_addr, std::uint32_t priority) {
        if (auto idx = find_pair_index(local_addr, remote_addr)) return *idx;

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
        remote_c.foundation =
            remote_foundations_.assign(CandidateType::PeerReflexive, remote_addr, std::nullopt);
        remote_candidates_.push_back(remote_c);

        CandidatePair p;
        p.local = local_cand != nullptr ? *local_cand : synthetic_local(local_addr);
        p.remote = remote_c;
        p.state = CandidatePairState::Waiting;
        p.update_priority(role_);
        return checklist_.add_pair(std::move(p));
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
    std::unordered_map<std::size_t, CheckTxn> active_checks_;
    std::unordered_set<std::size_t> nominating_;  // pairs with an in-flight nomination check
    std::unordered_set<std::size_t>
        pending_nomination_;  // controlled side: nominate once succeeded
    std::unordered_set<std::uint16_t> nominated_component_;  // controlling side: don't re-nominate
    std::deque<IceOutboundDatagram> outbound_;
    std::deque<IceAgentEvent> events_;
    bool started_ = false;
    bool paced_ = false;
    bool concluded_ = false;
    bool local_done_ = false;   // RFC 8838 §13: no more local candidates will ever be added
    bool remote_done_ = false;  // RFC 8838 §14: peer signaled no more remote candidates
    TimePoint next_pace_{};
    CP crypto_{};
};

static_assert(byoio::core::Protocol<IceAgent<byoio::crypto::OpenSSLCrypto>, IceInboundDatagram,
                                    IceAgentCmd, std::monostate>);

}  // namespace byoio::ice
