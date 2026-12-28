#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN

// An interleaving test of TurnClient. With an allocation granted for 20
// seconds, every set of requests is sent -- an ordinary Refresh, a
// CreatePermission, a ChannelBind and a Delete, the Delete last when it is
// there, in every subset -- and then every sequence of a bounded length of
// the things a server and a clock can do is applied to it: each request
// answered in each way (a success, and errors 400, 401, 300, 437 and 438), a
// response for a transaction the client no longer holds, and three ticks (a
// second on, to the allocation's deadline, and on to a request's giving up).
// After each, what the client said and where it stands are held against nine
// invariants:
//
//   A  after the end -- the client closing --, nothing: one AllocationClosed
//      per run, the last thing said, and no event after it;
//   B  the end is the Delete's own, or an allocation's with no Delete in
//      flight; a tick ends no allocation the server has said is over, but by
//      the Delete giving up;
//   D  no wedge: a client neither closed nor allocated has something to
//      wait for;
//   E  a response is said for the request it answered -- by peer, by channel
//      and by the kind of event a request's outcome takes -- and said at
//      least once; a response for no transaction of the client's is nothing;
//   F  nothing is installed or renewed on an allocation the server has said
//      is over;
//   G  no Send is taken while a Delete is in flight;
//   H  a request's giving up is said for a request that gave up;
//   I  an allocation the server has said is over is never allocated again;
//   J  what says the allocation is over ends it at once when no Delete is in
//      flight.
//
// The server says an allocation is over by a 437 to a request other than the
// Delete (RFC 8656 §5), or by a Refresh granted no lifetime (§8.3).
//
// A run stops at its first violation, so that nothing is built on a state
// that should not exist. What a run of the whole tree says is counted and
// printed -- the runs by subset, what was answered and what was said -- and
// held to floors: a test that found nothing because it explored nothing, or
// because no answer of a kind was ever delivered, fails on its own. A
// violating run is reported with what was done to the client and what it
// said.
//
// The depth is four events where NDEBUG is defined and three in a Debug
// build (BYOIO_INTERLEAVE_DEPTH, below). The suite is opt-in,
// BYOIO_BUILD_INTERLEAVE_TESTS, and CI leaves it off.
// tools/turn_interleave_control.py breaks the client one way per invariant
// and requires this test to fail on each, naming the invariant.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/null_crypto.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/turn/attr.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/codec.hpp"
#include "doctest.h"
#include "turn_client_support.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;

using namespace byoio::test;

// How many events a run explores at most. The runs grow about thirteenfold
// per event, and a Debug build is the slow one: the fourth depth took 40 s
// unoptimized there and 135 s under the thread sanitizer, on one machine
// (measured on 2026-12-28; 3 s and 13 s for the third), so a Debug build
// stops at the third. A build may name another depth.
#ifndef BYOIO_INTERLEAVE_DEPTH
#ifdef NDEBUG
#define BYOIO_INTERLEAVE_DEPTH 4
#else
#define BYOIO_INTERLEAVE_DEPTH 3
#endif
#endif

namespace {

using Seconds = std::chrono::seconds;

const TransportAddress kPeer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
constexpr std::uint16_t kChannel = 0x4100;
const TransportAddress kRelayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
const TransportAddress kSrflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
const TransportAddress kAlternate = TransportAddress::ipv4({198, 51, 100, 2}, 3478);
constexpr auto kGrant = Seconds{20};   // the allocation: refreshed at 10 s, its deadline at 20 s
constexpr auto kGiveUp = Seconds{30};  // a request gives up this long after it was sent

// Nothing retransmits: a request is sent once and gives up 30 s later, so a
// request among the writes after a tick is one the client started itself.
RetxPolicy quiet() {
    RetxPolicy rp{};
    rp.rto = Seconds{1};
    rp.max_retrans = 0;
    rp.final_wait_multiplier = 30.0;
    return rp;
}

enum class Kind { Refresh, Permission, Bind, Delete };

const char* kind_name(Kind k) {
    switch (k) {
        case Kind::Refresh:
            return "Refresh";
        case Kind::Permission:
            return "CreatePermission";
        case Kind::Bind:
            return "ChannelBind";
        case Kind::Delete:
            return "Delete";
    }
    return "?";
}

std::uint16_t method_of(Kind k) {
    switch (k) {
        case Kind::Refresh:
        case Kind::Delete:
            return kMethodRefresh;
        case Kind::Permission:
            return kMethodCreatePermission;
        case Kind::Bind:
            return kMethodChannelBind;
    }
    return 0;
}

bool names_a_peer(Kind k) {
    return k == Kind::Permission || k == Kind::Bind;
}

struct Req {
    Kind kind = Kind::Refresh;
    TxnId txn{};
    TimePoint sent_at{};
    bool live = true;
    bool ours = true;  // false for a request the client started itself
    // The peer its events name: the peer the request was sent for. A
    // permission's refresh by timer is sent for the permission's key, its
    // address alone (port 0), and names that.
    TransportAddress named = kPeer;
    TransportAddress peer() const { return names_a_peer(kind) ? named : TransportAddress{}; }
    std::uint16_t channel() const { return kind == Kind::Bind ? kChannel : 0; }
    std::string name() const { return std::string{kind_name(kind)} + (ours ? "" : "(timer)"); }
};

// The answers to a request, by kind and by number.
const std::vector<std::string> kWithLifetime = {"LIFETIME 0", "LIFETIME 600", "400", "401",
                                                "300",        "437",          "438"};
const std::vector<std::string> kPlain = {"success", "400", "401", "300", "437", "438"};
const std::vector<std::string>& variants(Kind k) {
    return k == Kind::Refresh || k == Kind::Delete ? kWithLifetime : kPlain;
}

// Whether the answer says the allocation is over: a Refresh granted no
// lifetime, or a 437.
bool says_gone(Kind k, int v) {
    return (k == Kind::Refresh && v == 0) || variants(k)[v] == "437";
}

Bytes refresh_success(TxnId txn, std::optional<std::uint32_t> lifetime) {
    TurnMessage m;
    m.method = kMethodRefresh;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    if (lifetime) m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{*lifetime}}});
    return unwrap(encode(m));
}

// The answer number `v` to `req`, signed as a server signs it.
Bytes answer(const Req& req, int v) {
    const auto method = method_of(req.kind);
    int code_index = 0;
    if (req.kind == Kind::Refresh || req.kind == Kind::Delete) {
        if (v == 0) return sign(refresh_success(req.txn, 0));
        if (v == 1) return sign(refresh_success(req.txn, 600));
        code_index = v - 2;
    } else {
        if (v == 0) {
            return req.kind == Kind::Permission ? sign(make_createperm_success(req.txn))
                                                : sign(make_channelbind_success(req.txn));
        }
        code_index = v - 1;
    }
    static const std::uint16_t codes[] = {400, 401, 300, 437, 438};
    const auto code = codes[code_index];
    switch (code) {
        case 400:
            return sign(make_error(req.txn, method, 400, "Bad Request"));
        // The realm the request was signed with: refused as a repeated challenge.
        case 401:
            return sign(
                make_error(req.txn, method, 401, "Unauthenticated", "example.org", "nonce-again"));
        case 300:
            return sign(make_alternate(method, req.txn, kAlternate));
        case 437:
            return sign(make_error(req.txn, method, 437, "Allocation Mismatch"));
        default:
            return sign(
                make_error(req.txn, method, 438, "Stale Nonce", "example.org", "nonce-new"));
    }
}

// One thing the server, or the clock, does.
struct Event {
    enum class Type { Respond, Stale, TickSecond, TickDeadline, TickGiveUp } type;
    int request = -1;
    int variant = 0;
};

const char* kind_of(TurnClientEvent::Kind k) {
    switch (k) {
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
    }
    return "?";
}

// One event as a line of a report: its kind, whose it is, and what it says.
std::string describe(const TurnClientEvent& ev) {
    std::string out = kind_of(ev.kind);
    if (ev.peer.port != 0) out += " to the peer on port " + std::to_string(ev.peer.port);
    if (ev.channel) out += " on channel " + std::to_string(ev.channel);
    if (ev.error.code) out += " " + std::to_string(ev.error.code);
    if (ev.error.message) out += " '" + *ev.error.message + "'";
    return out;
}

std::string said(const std::vector<TurnClientEvent>& evs) {
    if (evs.empty()) return "nothing";
    std::string out;
    for (const auto& ev : evs) {
        if (!out.empty()) out += ", then ";
        out += describe(ev);
    }
    return out;
}

struct Violation {
    std::string invariant;
    std::string detail;
    std::string sight;  // what was seen, without the circumstances
};

// What the test did and what the client said, over all the runs: so that a
// run that found nothing says what it looked at.
struct Looked {
    std::map<std::string, std::size_t> answered;  // by request and answer: "CreatePermission 300"
    std::map<std::string, std::size_t> said;      // by kind of event, with its code
    std::size_t stale = 0;  // responses for transactions the client no longer holds
    std::map<std::string, std::size_t> ticked;  // by tick
    std::size_t on_gone_with_delete =
        0;  // events applied to an allocation said over, its Delete in flight
    std::size_t sends_refused = 0;  // a Send while the Delete was in flight
    std::size_t sends_taken = 0;    // a Send while allocated, no Delete in flight
};

Looked looked;

void note_said(const std::vector<TurnClientEvent>& evs) {
    for (const auto& ev : evs) {
        std::string what = kind_of(ev.kind);
        if (ev.error.code) what += " " + std::to_string(ev.error.code);
        ++looked.said[what];
    }
}

struct Run {
    Harness h;
    std::vector<Req> reqs;
    bool gone = false;   // the server has said the allocation is over
    bool ended = false;  // the client closed: the end of the allocation
    TimePoint now{};
    std::vector<std::size_t> gave_up_now;  // the requests that gave up in the current event
    bool delete_gave_up = false;           // and whether the Delete is one of them
    std::vector<std::string> trace;
    std::optional<Violation> violation;
    Run() : h(quiet()) {}
};

std::vector<TurnClientEvent> collect(Run& r) {
    std::vector<TurnClientEvent> out;
    while (auto ev = r.h.tc.poll_event()) out.push_back(std::move(*ev));
    note_said(out);
    return out;
}

bool delete_live(const Run& r) {
    return std::any_of(r.reqs.begin(), r.reqs.end(),
                       [](const Req& req) { return req.kind == Kind::Delete && req.live; });
}

// A request the client started itself, found in what it queued to send.
void join(Run& r, const Outbound& out) {
    const auto decoded = byoio::turn::decode(to_span(out.bytes));
    if (!decoded) return;
    Kind kind = Kind::Refresh;
    switch (decoded.value().method) {
        case kMethodRefresh:
            kind = Kind::Refresh;
            break;
        case kMethodCreatePermission:
            kind = Kind::Permission;
            break;
        case kMethodChannelBind:
            kind = Kind::Bind;
            break;
        default:
            return;  // a Send, or something that is not a request
    }
    // A permission's refresh by timer is sent for the permission's key.
    const auto named = kind == Kind::Permission ? permission_key(kPeer) : kPeer;
    r.reqs.push_back(Req{kind, turn_txn_of(to_span(out.bytes)), r.now, true, false, named});
    r.trace.push_back(std::string("the client sent a ") + r.reqs.back().name());
}

// The clock goes to `at`, at the least a second on; what the client queued
// to send is read before the events are.
void tick(Run& r, TimePoint at) {
    if (at <= r.now) at = r.now + Seconds{1};
    r.now = at;
    TurnClientTestAccess::set_now(at);
    (void)r.h.tc.handle_timeout(at);
    while (auto out = r.h.tc.poll_write()) join(r, *out);
    for (std::size_t i = 0; i < r.reqs.size(); ++i) {
        auto& req = r.reqs[i];
        if (!req.live || r.now < req.sent_at + kGiveUp) continue;
        req.live = false;
        r.gave_up_now.push_back(i);
        if (req.kind == Kind::Delete) r.delete_gave_up = true;
    }
}

const char* tick_name(Event::Type type) {
    switch (type) {
        case Event::Type::TickSecond:
            return "a second on";
        case Event::Type::TickDeadline:
            return "to the deadline";
        case Event::Type::TickGiveUp:
            return "on to a give-up";
        case Event::Type::Respond:
            return "a response";
        case Event::Type::Stale:
            return "a stale response";
    }
    return "?";
}

// What one event made the client say.
struct Outcome {
    std::vector<TurnClientEvent> evs;
    bool reissued = false;
};

Outcome apply(Run& r, const Event& e) {
    Outcome out;
    auto& tc = r.h.tc;
    r.gave_up_now.clear();
    r.delete_gave_up = false;
    if (r.gone && delete_live(r)) ++looked.on_gone_with_delete;
    switch (e.type) {
        case Event::Type::Respond:
        case Event::Type::Stale: {
            Req& req = r.reqs[e.request];
            const bool gone_now = e.type == Event::Type::Respond && says_gone(req.kind, e.variant);
            if (e.type == Event::Type::Respond)
                ++looked.answered[req.name() + " " + variants(req.kind)[e.variant]];
            if (e.type == Event::Type::Stale) ++looked.stale;
            r.h.deliver(answer(req, e.variant));
            // A challenge has the request sent again, under a new id.
            if (auto again = tc.poll_write()) {
                req.txn = turn_txn_of(to_span(again->bytes));
                req.sent_at = r.now;
                out.reissued = true;
            }
            if (e.type == Event::Type::Respond) {
                if (gone_now) r.gone = true;
                if (!out.reissued) req.live = false;
            }
            break;
        }
        case Event::Type::TickSecond:
            ++looked.ticked[tick_name(e.type)];
            tick(r, r.now + Seconds{1});
            break;
        case Event::Type::TickDeadline:
            ++looked.ticked[tick_name(e.type)];
            tick(r, TimePoint{} + kGrant);
            break;
        case Event::Type::TickGiveUp: {
            // Every wake-up the client names, until it says something or closes.
            ++looked.ticked[tick_name(e.type)];
            for (int i = 0; i < 8; ++i) {
                const auto wake = tc.poll_timeout();
                if (!wake || *wake <= r.now) break;
                tick(r, *wake);
                out.evs = collect(r);
                if (!out.evs.empty() || tc.closed()) break;
            }
            return out;
        }
    }
    out.evs = collect(r);
    return out;
}

std::string describe(const Run& r, const Event& e) {
    switch (e.type) {
        case Event::Type::Respond:
            return r.reqs[e.request].name() + " answered " +
                   variants(r.reqs[e.request].kind)[e.variant];
        case Event::Type::Stale:
            return "a stale " + variants(r.reqs[e.request].kind)[e.variant] + " for " +
                   r.reqs[e.request].name();
        case Event::Type::TickSecond:
            return "a tick, a second on";
        case Event::Type::TickDeadline:
            return "a tick to the deadline";
        case Event::Type::TickGiveUp:
            return "a tick on to a give-up";
    }
    return "?";
}

bool names_request(const TurnClientEvent& ev, const Req& req) {
    return ev.peer == req.peer() && ev.channel == req.channel();
}

// The kinds a request's own outcome is said by: a permission's is a
// PermissionOk or a PermissionError, a channel binding's a ChannelBound or an
// Error, a Refresh's or a Delete's an Error, an AllocationRefreshed or an
// AllocationClosed.
bool kind_names_request(TurnClientEvent::Kind kind, Kind request) {
    switch (request) {
        case Kind::Permission:
            return kind == TurnClientEvent::Kind::PermissionOk ||
                   kind == TurnClientEvent::Kind::PermissionError;
        case Kind::Bind:
            return kind == TurnClientEvent::Kind::ChannelBound ||
                   kind == TurnClientEvent::Kind::Error;
        case Kind::Refresh:
        case Kind::Delete:
            return kind == TurnClientEvent::Kind::Error ||
                   kind == TurnClientEvent::Kind::AllocationRefreshed ||
                   kind == TurnClientEvent::Kind::AllocationClosed;
    }
    return false;
}

// A give-up said by a tick: an Error, or a permission's PermissionError.
bool is_timeout(const TurnClientEvent& ev) {
    return (ev.kind == TurnClientEvent::Kind::Error ||
            ev.kind == TurnClientEvent::Kind::PermissionError) &&
           ev.error.message == std::optional<std::string>{"request timeout"};
}

// The invariants, on what one event made the client say and do. The state
// before it is passed in: the harness's model is changed by apply().
void check(Run& r, const Event& e, const Outcome& out, bool delete_was_live, bool gone_before) {
    if (r.violation) return;
    auto& tc = r.h.tc;
    const auto& evs = out.evs;
    // What was seen, without the circumstances: the events by kind and code,
    // and what they came on -- for counting every violation by its cause.
    const auto sight = [&] {
        std::string seen;
        for (const auto& ev : evs) {
            if (!seen.empty()) seen += ", ";
            seen += kind_of(ev.kind);
            if (ev.error.code) seen += " " + std::to_string(ev.error.code);
        }
        std::string on = "a tick";
        if (e.type == Event::Type::Respond)
            on = std::string{"a response to a "} + kind_name(r.reqs[e.request].kind);
        if (e.type == Event::Type::Stale)
            on = std::string{"a stale response for a "} + kind_name(r.reqs[e.request].kind);
        return "on " + on + ", said [" + seen + "]";
    };
    const auto fail = [&](const char* invariant, const std::string& detail) {
        r.violation = Violation{invariant, detail, sight()};
    };
    const bool closed = tc.closed();
    const bool allocated = tc.allocated();
    const bool responded = e.type == Event::Type::Respond || e.type == Event::Type::Stale;

    // A: after the end, nothing.
    if (r.ended) {
        if (!evs.empty() || !closed || allocated)
            fail("A", "after the end: " + said(evs) + " (closed " + std::to_string(closed ? 1 : 0) +
                          ", allocated " + std::to_string(allocated ? 1 : 0) + ")");
        return;
    }
    // H: what a tick says of a request is of one that gave up in it.
    if (!responded) {
        // The requests and the clock, for a report: what each is, when it was
        // sent, whether it is live, and whether it gave up in this event.
        const auto state = [&] {
            std::string out =
                " [now " +
                std::to_string(
                    std::chrono::duration_cast<Seconds>(r.now.time_since_epoch()).count()) +
                "s:";
            for (std::size_t i = 0; i < r.reqs.size(); ++i) {
                const auto& req = r.reqs[i];
                out +=
                    " " + std::to_string(i) + "=" + req.name() + "@" +
                    std::to_string(
                        std::chrono::duration_cast<Seconds>(req.sent_at.time_since_epoch())
                            .count()) +
                    (req.live ? " live" : " done") +
                    (std::find(r.gave_up_now.begin(), r.gave_up_now.end(), i) != r.gave_up_now.end()
                         ? " gave-up"
                         : "");
            }
            return out + "]";
        }();
        std::size_t timeouts = 0;
        for (const auto& ev : evs) {
            if (!is_timeout(ev)) continue;
            ++timeouts;
            const bool known =
                std::any_of(r.gave_up_now.begin(), r.gave_up_now.end(),
                            [&](std::size_t i) { return names_request(ev, r.reqs[i]); });
            if (!known)
                fail("H",
                     "a tick said " + describe(ev) + ", for no request that gave up in it" + state);
        }
        if (timeouts > r.gave_up_now.size())
            fail("H", "a tick said " + std::to_string(timeouts) + " give-ups, " +
                          std::to_string(r.gave_up_now.size()) +
                          " request(s) having given up in it: " + said(evs) + state);
    }
    // A: one end per run, and it is the last thing said.
    std::size_t ends = 0;
    for (std::size_t i = 0; i < evs.size(); ++i) {
        if (evs[i].kind != TurnClientEvent::Kind::AllocationClosed) continue;
        ++ends;
        if (i + 1 != evs.size()) fail("A", "after the end: " + describe(evs[i + 1]));
    }
    if (ends > 1) fail("A", std::to_string(ends) + " events ending the allocation at once");
    // The end, if it came: the client closed.
    if (closed) {
        r.ended = true;
        for (auto& req : r.reqs) req.live = false;  // nothing is pending on a closed client
        // B: whose it is.
        if (e.type == Event::Type::Respond) {
            const Req& req = r.reqs[e.request];
            if (req.kind != Kind::Delete && delete_was_live)
                fail("B", "the allocation ended on " + describe(r, e) +
                              ", the Delete still in flight: " + said(evs));
        } else if (e.type == Event::Type::Stale) {
            fail("B", "the allocation ended on " + describe(r, e) + ": " + said(evs));
        } else if (gone_before) {
            // A latched allocation ends by one thing alone: the Delete giving
            // up, its Error said before the end: its own among the give-ups
            // of that tick, each said, the end last.
            const bool by_the_delete = r.delete_gave_up && evs.size() >= 2 &&
                                       evs.back().kind == TurnClientEvent::Kind::AllocationClosed &&
                                       is_timeout(evs[evs.size() - 2]) &&
                                       evs[evs.size() - 2].peer == TransportAddress{} &&
                                       std::all_of(evs.begin(), evs.end() - 1, is_timeout);
            if (!by_the_delete)
                fail("B",
                     "a tick ended an allocation the server had said was over, otherwise than by "
                     "the "
                     "Delete giving up: " +
                         said(evs));
        }
        return;
    }
    // Not ended.
    if (r.gone) {
        // I: never allocated again.
        if (allocated)
            fail("I", "allocated again after the server said the allocation was over, on " +
                          describe(r, e));
        // F: nothing installed or renewed.
        for (const auto& ev : evs) {
            if (ev.kind == TurnClientEvent::Kind::PermissionOk ||
                ev.kind == TurnClientEvent::Kind::ChannelBound ||
                ev.kind == TurnClientEvent::Kind::AllocationRefreshed)
                fail("F", "on " + describe(r, e) + ": " + describe(ev) +
                              ", the server having said the allocation was over");
        }
        // J: a 437 ends the allocation at once when no Delete is in flight.
        if (e.type == Event::Type::Respond && says_gone(r.reqs[e.request].kind, e.variant) &&
            !delete_was_live)
            fail("J", "on " + describe(r, e) + " the client is still not closed: " + said(evs));
    }
    // E: said for the request it answered: by the peer and the channel, and
    // by the kind.
    if (e.type == Event::Type::Respond) {
        const Req& req = r.reqs[e.request];
        if (out.reissued) {
            if (!evs.empty())
                fail("E", "a challenge had the request sent again, and also said " + said(evs));
        } else {
            if (evs.empty()) fail("E", describe(r, e) + ", and nothing was said");
            for (const auto& ev : evs) {
                if (!names_request(ev, req))
                    fail("E",
                         "on " + describe(r, e) + ", an event of another request: " + describe(ev));
                else if (!kind_names_request(ev.kind, req.kind))
                    fail("E", "on " + describe(r, e) +
                                  ", said by the kind of another request: " + describe(ev));
            }
        }
    }
    if (e.type == Event::Type::Stale && !evs.empty())
        fail("E", "a response for no transaction of the client's said " + said(evs));
    // D: no wedge.
    if (!closed && !allocated && !tc.poll_timeout().has_value())
        fail("D", "neither closed nor allocated with nothing to wait for, after " + describe(r, e) +
                      ": " + said(evs));
    // G: no Send while a Delete is in flight; one is taken while allocated.
    if (delete_live(r)) {
        const auto taken =
            tc.handle_write(make_cmd(TurnClientCmd::Kind::SendTo, kPeer, 0, Bytes{std::byte{1}}));
        if (taken.has_value() || tc.poll_write().has_value()) {
            fail("G", "a Send taken while the Delete is in flight");
        } else {
            ++looked.sends_refused;
        }
    } else if (allocated) {
        if (tc.handle_write(make_cmd(TurnClientCmd::Kind::SendTo, kPeer, 0, Bytes{std::byte{1}}))
                .has_value()) {
            (void)tc.poll_write();
            ++looked.sends_taken;
        }
    }
}

// The allocation, and the requests of one subset, the Delete last. Both
// clocks start at the epoch before anything is armed.
void start(Run& r, const std::vector<Kind>& subset) {
    TurnClientTestAccess::set_now(TimePoint{});
    r.h.tc.set_now(TimePoint{});
    r.now = TimePoint{};
    auto& tc = r.h.tc;
    (void)tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate));
    const auto first = tc.poll_write();
    const auto asked = turn_txn_of(to_span(first->bytes));
    r.h.deliver(
        make_error(asked, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
    const auto second = tc.poll_write();
    const auto signed_id = turn_txn_of(to_span(second->bytes));
    r.h.deliver(sign(make_alloc_success(signed_id, kRelayed, kSrflx, 20)));
    (void)collect(r);
    for (const auto kind : subset) {
        TurnClientCmd cmd{};
        switch (kind) {
            case Kind::Refresh:
                cmd = make_cmd(TurnClientCmd::Kind::Refresh);
                break;
            case Kind::Permission:
                cmd = make_cmd(TurnClientCmd::Kind::CreatePermission, kPeer);
                break;
            case Kind::Bind:
                cmd = make_cmd(TurnClientCmd::Kind::ChannelBind, kPeer, kChannel);
                break;
            case Kind::Delete:
                cmd = make_cmd(TurnClientCmd::Kind::Delete);
                break;
        }
        (void)tc.handle_write(std::move(cmd));
        const auto out = tc.poll_write();
        r.reqs.push_back(Req{kind, turn_txn_of(to_span(out->bytes)), TimePoint{}, true, true});
    }
}

// What can happen next.
std::vector<Event> next_events(const Run& r) {
    std::vector<Event> out;
    for (std::size_t i = 0; i < r.reqs.size(); ++i) {
        const Req& req = r.reqs[i];
        const auto n = static_cast<int>(variants(req.kind).size());
        if (req.live) {
            for (int v = 0; v < n; ++v)
                out.push_back(Event{Event::Type::Respond, static_cast<int>(i), v});
        } else {
            // A response for a transaction the client no longer holds: a
            // success, and a 437 (which would end an allocation it were read
            // as answering).
            out.push_back(Event{Event::Type::Stale, static_cast<int>(i), 0});
            out.push_back(Event{Event::Type::Stale, static_cast<int>(i), n - 1});
        }
    }
    out.push_back(Event{Event::Type::TickSecond});
    out.push_back(Event{Event::Type::TickDeadline});
    out.push_back(Event{Event::Type::TickGiveUp});
    return out;
}

struct Shape {
    std::string trace;
    std::string detail;
};

const char* const kInvariants[] = {"A", "B", "D", "E", "F", "G", "H", "I", "J"};
constexpr std::size_t kKept = 2000;   // shapes kept per invariant
constexpr std::size_t kPrinted = 6;   // shapes printed per invariant
constexpr std::size_t kSubsets = 16;  // every subset of the four kinds, 2^4

std::map<std::string, std::vector<Shape>> shapes;
std::map<std::string, std::map<std::string, std::size_t>> sights;  // per invariant, what was seen
std::map<std::string, std::size_t> violating_runs;
std::map<std::string, std::size_t> runs_of_subset;
std::map<std::string, std::size_t> violations_of_subset;
std::size_t runs = 0;

std::string subset_name(const std::vector<Kind>& subset) {
    std::string out;
    for (const auto kind : subset) {
        out += kind == Kind::Refresh      ? "R"
               : kind == Kind::Permission ? "P"
               : kind == Kind::Bind       ? "B"
                                          : "D";
    }
    return out.empty() ? "-" : out;
}

std::string joined(const std::vector<std::string>& parts) {
    std::string out;
    for (const auto& part : parts) {
        if (!out.empty()) out += " / ";
        out += part;
    }
    return out;
}

void record(const Run& r, const std::vector<Kind>& subset) {
    const std::string name = subset_name(subset);
    ++violating_runs[r.violation->invariant];
    ++violations_of_subset[name];
    ++sights[r.violation->invariant][r.violation->sight];
    auto& kept = shapes[r.violation->invariant];
    if (kept.size() >= kKept) return;
    const Shape shape{"{" + name + "}  " + joined(r.trace), r.violation->detail};
    if (std::none_of(kept.begin(), kept.end(),
                     [&](const Shape& other) { return other.trace == shape.trace; }))
        kept.push_back(shape);
}

// One more event, then on: every run ends with a give-up driven and a
// response for each transaction the client no longer holds.
void finish(Run r, const std::vector<Kind>& subset) {
    ++runs;
    ++runs_of_subset[subset_name(subset)];
    if (r.ended) return;
    const Event flush{Event::Type::TickGiveUp};
    const bool delete_was_live = delete_live(r);
    const bool gone_before = r.gone;
    r.trace.push_back(describe(r, flush));
    check(r, flush, apply(r, flush), delete_was_live, gone_before);
    if (r.violation) return record(r, subset);
    for (std::size_t i = 0; i < r.reqs.size() && !r.violation; ++i) {
        if (r.reqs[i].live) continue;
        const auto n = static_cast<int>(variants(r.reqs[i].kind).size());
        for (const int v : {0, n - 1}) {
            const Event stale{Event::Type::Stale, static_cast<int>(i), v};
            r.trace.push_back(describe(r, stale));
            check(r, stale, apply(r, stale), delete_was_live, r.gone);
        }
    }
    if (r.violation) return record(r, subset);
    if (!r.h.tc.closed() && !r.h.tc.allocated() && !r.h.tc.poll_timeout().has_value()) {
        r.violation = Violation{
            "D", "at the end of the run: neither closed nor allocated, with nothing to wait for",
            "at the end of the run"};
        record(r, subset);
    }
}

void walk(const Run& r, const std::vector<Kind>& subset, int depth, int max_depth) {
    if (depth == max_depth) return finish(r, subset);
    for (const auto& e : next_events(r)) {
        Run next = r;
        const bool delete_was_live = delete_live(next);
        const bool gone_before = next.gone;
        next.trace.push_back(describe(next, e));
        check(next, e, apply(next, e), delete_was_live, gone_before);
        if (next.violation) {
            ++runs;
            ++runs_of_subset[subset_name(subset)];
            record(next, subset);
            continue;
        }
        walk(next, subset, depth + 1, max_depth);
    }
}

// What a run of each depth explores at the least on a client that keeps
// every invariant, to within ten per cent: depth 1 has 256 runs, depth 2
// 3,480, depth 3 44,664 and depth 4 556,126. A run is cut at its first
// violation, so a client that breaks one explores fewer: which is the
// report's to say, not this floor's.
std::size_t runs_at_least(int depth) {
    switch (depth) {
        case 1:
            return 200;
        case 2:
            return 3000;
        case 3:
            return 40000;
        default:
            return 500000;
    }
}

// How often at the least each depth does each thing the invariants are about:
// every answer to every kind of request is delivered, each tick is driven, a
// Send is refused with the Delete in flight, a response comes for a
// transaction the client no longer holds, an event is applied to an
// allocation said over with its Delete in flight, and the client says an
// event of each kind -- on a client that keeps every invariant the least of
// all these is 8, 80, 740 and 6,826 at depths 1 to 4. A depth that never
// reaches a situation cannot say the client stands it.
std::size_t times_at_least(int depth) {
    switch (depth) {
        case 1:
            return 5;
        case 2:
            return 50;
        case 3:
            return 500;
        default:
            return 5000;
    }
}

}  // namespace

// The test helpers this test uses (turn_txn_of, the builders' unwrap) hold
// doctest's REQUIRE, which needs a context: so the enumeration is one case.
TEST_SUITE("TurnClient sans-IO: interleavings") {
    TEST_CASE("every sequence of answers and ticks holds the invariants") {
        constexpr int max_depth = BYOIO_INTERLEAVE_DEPTH;
        const std::vector<Kind> all = {Kind::Refresh, Kind::Permission, Kind::Bind, Kind::Delete};
        std::size_t subsets = 0;
        for (std::uint32_t mask = 0; mask < kSubsets; ++mask) {
            std::vector<Kind> subset;
            for (std::uint32_t bit = 0; bit < 3; ++bit) {
                if (mask & (1u << bit)) subset.push_back(all[bit]);
            }
            if (mask & 8u) subset.push_back(Kind::Delete);  // the Delete last
            Run r;
            start(r, subset);
            ++subsets;
            walk(r, subset, 0, max_depth);
        }
        std::size_t violating = 0;
        for (const auto& run : violating_runs) violating += run.second;
        std::cout << "depth " << max_depth << ": " << subsets << " subsets, " << runs << " runs, "
                  << violating << " violating an invariant\n";
        std::cout << "runs per subset:";
        for (const auto& run : runs_of_subset) {
            std::cout << "  " << run.first << " " << run.second << " ("
                      << violations_of_subset[run.first] << " violating)";
        }
        std::cout << "\n";
        for (const auto* invariant : kInvariants) {
            const auto n = violating_runs[invariant];
            const auto found = shapes.find(invariant);
            const std::size_t distinct = found == shapes.end() ? 0 : found->second.size();
            std::cout << "  " << invariant << ": " << n << " run(s)";
            if (n == 0) {
                std::cout << "\n";
                continue;
            }
            std::cout << ", "
                      << (distinct == kKept ? std::string("the first ") + std::to_string(kKept)
                                            : std::to_string(distinct))
                      << " distinct shapes kept\n";
            std::cout << "    by what was seen:\n";
            for (const auto& sight : sights[invariant])
                std::cout << "      " << sight.second << "  " << sight.first << "\n";
            std::size_t shown = 0;
            for (const auto& shape : found->second) {
                if (shown++ == kPrinted) break;
                std::cout << "      " << shape.trace << "\n         saw " << shape.detail << "\n";
            }
        }
        std::cout << "answered:";
        for (const auto& count : looked.answered)
            std::cout << "  " << count.first << " " << count.second;
        std::cout << "\nsaid:";
        for (const auto& count : looked.said)
            std::cout << "  " << count.first << " " << count.second;
        std::cout << "\nticked:";
        for (const auto& count : looked.ticked)
            std::cout << "  " << count.first << " " << count.second;
        std::cout << "\n  stale responses " << looked.stale
                  << ", events on an allocation said over with its Delete in "
                  << looked.on_gone_with_delete << ", Sends refused while the Delete was in flight "
                  << looked.sends_refused << ", Sends taken " << looked.sends_taken << "\n";

        // What the run looked at, each held to a floor of its depth: every
        // answer to every kind of request, each situation the invariants are
        // about, and each kind of event the client may say for them.
        const std::size_t least = times_at_least(max_depth);
        CHECK(max_depth >= 1);
        CHECK(subsets == kSubsets);
        CHECK(runs >= runs_at_least(max_depth));
        for (const auto kind : {Kind::Refresh, Kind::Permission, Kind::Bind, Kind::Delete}) {
            for (const auto& variant : variants(kind)) {
                INFO(Req{kind}.name() << " answered " << variant);
                CHECK(looked.answered[Req{kind}.name() + " " + variant] >= least);
            }
        }
        CHECK(looked.stale >= least);
        CHECK(looked.ticked["a second on"] >= least);
        CHECK(looked.ticked["to the deadline"] >= least);
        CHECK(looked.ticked["on to a give-up"] >= least);
        CHECK(looked.on_gone_with_delete >= least);
        CHECK(looked.sends_refused >= least);
        CHECK(looked.sends_taken >= least);
        // One allocation per subset, and nothing said of the peer's data.
        CHECK(looked.said["Allocated"] == kSubsets);
        CHECK(looked.said.count("DataFromPeer") == 0);
        for (const auto* event : {"AllocationClosed", "AllocationRefreshed", "ChannelBound",
                                  "Error", "PermissionError", "PermissionOk"}) {
            INFO(std::string{"said "} << event);
            CHECK(looked.said[event] >= least);
        }
        // And the invariants.
        CHECK(violating == 0);
    }
}
