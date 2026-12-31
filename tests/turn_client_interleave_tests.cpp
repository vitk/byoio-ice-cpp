#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN

// An interleaving test of TurnClient. With an allocation granted for 600
// seconds -- the lifetime a server grants by default (RFC 8656 §6) -- on a
// datagram transport and on a reliable one, every set of requests is sent: an
// ordinary Refresh, a CreatePermission, a ChannelBind and a Delete, the Delete
// last when it is there, in every subset. Then every sequence of a bounded
// length of the things a server, the application and a clock can do is applied
// to it: each request answered in each way (a success, errors 400, 401, 300,
// 437 and 438, a success with no MESSAGE-INTEGRITY, and a 401 naming a realm
// of 65,470 bytes), a response for a transaction the client no longer holds,
// the connection failing, and four ticks (a second on, to the allocation's
// deadline, to the client's next wake-up, and on to a request's giving up).
// After each, what the client said and where it stands are held against
// fifteen invariants:
//
//   A  after the end -- the client closing --, nothing: one end per run, the
//      last thing said, and no event after it but the one Error a connection's
//      failing says on a client with nothing in flight;
//   B  the end is the Delete's own -- its success or its 437, or any outcome
//      of its once the server has said the allocation is over --, or what says
//      it is over with no Delete in flight, or a connection's whatever is in
//      flight, or the deadline's, at the tick that reaches it and no tick
//      before; and a tick ends no allocation the server has said is over, but
//      by the Delete giving up;
//   D  no wedge: a client neither closed nor allocated has something to
//      wait for;
//   E  a response is said for the request it answered -- by peer, by channel
//      and by the kind of event a request's outcome takes -- and said at
//      least once, but a success with no integrity on a datagram transport,
//      which is discarded as if never received; a response for no transaction
//      of the client's is nothing;
//   F  nothing is installed or renewed on an allocation the server has said
//      is over;
//   G  no Send is taken while a Delete is in flight;
//   H  what a tick says is of what happened in it: a request's giving up, said
//      for it, with 'response integrity violated' where an answer to it
//      failed integrity and 'request timeout' otherwise; a resource's expiry
//      once it fell due; and nothing else;
//   I  an allocation the server has said is over is never allocated again;
//   J  what says the allocation is over ends it at once when no Delete is in
//      flight;
//   K  a connection that fails ends everything in flight: each live request is
//      said failed once, by its kind, with 'connection failed', and the client
//      is closed; with nothing in flight, one Error says it and names no
//      request;
//   L  a resource's refresh by timer is sent or is said, never neither: under
//      a realm the request fits, a request goes out for the resource and
//      nothing is said; where the realm leaves no room, nothing is sent, the
//      failure is said by the resource's kind with the message of the limit,
//      and a retry is armed inside the resource's remaining lifetime;
//   M  an answer that fails its integrity check ends its transaction at once
//      on a reliable transport, said by kind with 'response integrity
//      violated'; on a datagram transport it is discarded, nothing is said,
//      and the request stays in flight;
//   N  a challenge naming a realm of 65,470 bytes has a Refresh re-issued
//      under it, and a CreatePermission, a ChannelBind or a Delete said failed
//      by its kind with the message of the limit; and every request the client
//      builds is built under the realm it holds.
//   O  peer data is delivered under a live permission and then only: a Data
//      indication and a ChannelData, wherever the run stands, are said as data
//      from the peer exactly while a permission for it stands -- installed, not
//      expired, on an allocation neither said over nor ended -- and a
//      ChannelData also while its binding stands (RFC 8656 §11.4, §12.6);
//   P  a Data indication is said as what it carries: wherever the run stands,
//      one with an ICMP attribute, and one with it and a DATA attribute, is
//      said as an ICMP from the peer -- and as no data -- exactly while a
//      permission for it stands, and one with neither attribute as nothing
//      (RFC 8656 §11.4, §11.6);
//
// The server says an allocation is over by a 437 to a request other than the
// Delete (RFC 8656 §5), or by a Refresh granted no lifetime (§8.3). An answer
// that fails its integrity check is treated as RFC 8489 §9.2.5 has it, one way
// per transport.
//
// A run stops at its first violation, so that nothing is built on a state
// that should not exist. Peer data is not a branch of the enumeration: after
// each event, where the run stands, a Data indication for the peer and a
// ChannelData on the channel go in, and O holds what is said of them to the
// model's clock and to what installed the permission and the binding; then
// three Data indications for the peer -- with an ICMP attribute, with it and
// the data, with neither -- and P holds what is said of them, the same way.
// After
// the end, one event of every kind, those two included, is applied to the
// closed client and the run ends there: every one of them is nothing to it
// but a connection's failing, so a longer sequence of them would explore
// nothing. What a run of the whole tree says is counted and printed -- the
// runs by subset, what was answered and what was said -- and held to floors: a
// test that found nothing because it explored nothing, or because no answer of
// a kind was ever delivered, fails on its own. A violating run is reported
// with what was done to the client and what it said.
//
// The depth is four events where NDEBUG is defined and three in a Debug build
// (BYOIO_INTERLEAVE_DEPTH, below). The suite is opt-in,
// BYOIO_BUILD_INTERLEAVE_TESTS, and CI leaves it off.
// tools/turn_interleave_control.py breaks the client one way per invariant
// and requires this test to fail on each, naming the invariant.

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <iterator>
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

// How many events a run explores at most. The runs grow twelve- to
// eighteenfold per event (2,237, 40,703, 582,391 and 7,172,901 at depths 1 to
// 4, on both transports together, an event after the end counted as a run),
// and a Debug build is the slow one: the fourth depth takes minutes
// unoptimized on one machine, the third 22 s and, under the address and
// undefined-behavior sanitizers, 83 s (measured on 2026-12-31, with peer data
// and three Data indications by what they carry let in after each event), so a
// Debug build stops at the third. Optimized, with NDEBUG, the fourth takes
// 17 s. A build may name another depth, from 1 to 4.
#ifndef BYOIO_INTERLEAVE_DEPTH
#ifdef NDEBUG
#define BYOIO_INTERLEAVE_DEPTH 4
#else
#define BYOIO_INTERLEAVE_DEPTH 3
#endif
#endif
// The floors of late_at_least() are a column per depth, five wide, read at the
// depth itself: a fifth reads the next group's, and 0 makes every floor 0, a
// test that found nothing because it explored nothing. Both stop here, before
// anything is built or run.
static_assert(BYOIO_INTERLEAVE_DEPTH >= 1 && BYOIO_INTERLEAVE_DEPTH <= 4,
              "BYOIO_INTERLEAVE_DEPTH is 1 to 4");

namespace {

using Seconds = std::chrono::seconds;

const TransportAddress kPeer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
constexpr std::uint16_t kChannel = 0x4100;
const TransportAddress kRelayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
const TransportAddress kSrflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
const TransportAddress kAlternate = TransportAddress::ipv4({198, 51, 100, 2}, 3478);

// Inbound peer data (RFC 8656 §11.4, §11.6, §12.6): a Data indication for the
// peer, three more of them by what they carry, and a ChannelData on the
// channel, built once, at first use: the builder holds a REQUIRE, which is no
// static initialization's to call. What any of them makes the client say
// changes nothing in it, so a run goes on from the state it had.
const Bytes kPayload{std::byte{0x52}, std::byte{0x50}};

const Bytes& indication() {
    static const Bytes bytes = [] {
        TurnMessage m;
        m.method = kMethodData;
        m.cls = MsgClass::Indication;
        m.txn_id = random_txn_id(test_id_crypto);
        m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{kPeer}}});
        m.attrs.push_back({kAttrData, TurnAttrValue{Data{kPayload}}});
        return unwrap(encode(m));
    }();
    return bytes;
}

const Bytes& channel_data() {
    static const Bytes bytes = make_channel_data(kChannel, kPayload);
    return bytes;
}

// The ICMP attribute of the indications that carry one: an error about a
// packet on its way to the peer (RFC 8656 §18.13).
const Icmp& the_icmp() {
    static const Icmp icmp{3, 4, Bytes{std::byte{0}, std::byte{0}, std::byte{5}, std::byte{0xdc}}};
    return icmp;
}

// A Data indication for the peer with a DATA attribute and an ICMP one as
// `with_data` and `with_icmp` say; XOR-PEER-ADDRESS always.
Bytes indication_carrying(bool with_data, bool with_icmp) {
    TurnMessage m;
    m.method = kMethodData;
    m.cls = MsgClass::Indication;
    m.txn_id = random_txn_id(test_id_crypto);
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{kPeer}}});
    if (with_data) m.attrs.push_back({kAttrData, TurnAttrValue{Data{kPayload}}});
    if (with_icmp) m.attrs.push_back({kAttrIcmp, TurnAttrValue{the_icmp()}});
    return unwrap(encode(m));
}

// The three shapes P lets in: an ICMP attribute and no data, both, neither.
const Bytes& icmp_indication() {
    static const Bytes bytes = indication_carrying(false, true);
    return bytes;
}

const Bytes& both_indication() {
    static const Bytes bytes = indication_carrying(true, true);
    return bytes;
}

const Bytes& neither_indication() {
    static const Bytes bytes = indication_carrying(false, false);
    return bytes;
}

// The clocks of the model, each the client's own (client.hpp). The allocation
// is granted 600 seconds: refreshed at 540 s, its deadline at 600 s. A
// permission installed at the start is refreshed at 240 s and expires at 300 s;
// a channel binding is refreshed at 540 s and expires at 600 s: each falls due
// within the allocation's life.
constexpr std::uint32_t kGrant = 600;
constexpr auto kPermissionRefresh = Seconds{240};
constexpr auto kPermissionLifetime = Seconds{300};
constexpr auto kChannelRefresh = Seconds{540};
constexpr auto kChannelLifetime = Seconds{600};

// A request gives up this long after it was sent, on a reliable transport as
// on a datagram one: the reliable one is built below with that for its
// deadline, and its wait is that alone.
constexpr auto kGiveUp = Seconds{30};

// A realm of 65,470 bytes: a Refresh fits under it, and a CreatePermission, a
// ChannelBind or a Delete does not -- measured with a probe, not derived. What
// is said of each that does not is the message of the limit.
constexpr std::size_t kLargeRealm = 65470;
constexpr char kLimit[] = "security attribute would exceed message length";
constexpr char kViolated[] = "response integrity violated";
constexpr char kTimeout[] = "request timeout";
constexpr char kRepeated[] = "invalid or repeated authentication challenge";
constexpr char kConnectionFailed[] = "connection failed";

// Whether a request the client built is signed with the large realm: its
// message is tens of kilobytes, and no other request of the model's is a
// quarter of that.
constexpr std::size_t kLargeMessage = 16000;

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
    // An answer to it failed its integrity check. On a datagram transport the
    // request stays in flight, and its giving up says the violation rather
    // than a timeout (RFC 8489 §9.2.5). It is the request's across a re-issue.
    bool violated = false;
    unsigned rounds = 0;  // the challenges it was re-issued under
    bool large = false;   // signed with the realm of 65,470 bytes: a 401 naming it is a repeat
    bool stale_checked = false;  // a response for its transaction said nothing once it was done
    TransportAddress peer() const { return names_a_peer(kind) ? named : TransportAddress{}; }
    std::uint16_t channel() const { return kind == Kind::Bind ? kChannel : 0; }
    std::string name() const { return std::string{kind_name(kind)} + (ours ? "" : "(timer)"); }
};

// The answers to a request, by kind and by number.
const std::vector<std::string> kWithLifetime = {
    "LIFETIME 0", "LIFETIME 600", "400", "401", "300", "437", "438", "unsigned", "401 big"};
const std::vector<std::string> kPlain = {"success", "400", "401",      "300",
                                         "437",     "438", "unsigned", "401 big"};
const std::vector<std::string>& variants(Kind k) {
    return k == Kind::Refresh || k == Kind::Delete ? kWithLifetime : kPlain;
}

// The name of answer number `v` to a request.
const std::string& answer_name(const Req& req, int v) {
    return variants(req.kind).at(static_cast<std::size_t>(v));
}

// Whether the answer says the allocation is over: a Refresh granted no
// lifetime, or a 437.
bool says_gone(Kind k, int v) {
    return (k == Kind::Refresh && v == 0) || variants(k).at(static_cast<std::size_t>(v)) == "437";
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
    const bool with_lifetime = req.kind == Kind::Refresh || req.kind == Kind::Delete;
    const int n = static_cast<int>(variants(req.kind).size());
    int code_index = 0;
    if (with_lifetime) {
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
    if (v == n - 2) {
        // A success with no MESSAGE-INTEGRITY: all it lacks is the attribute,
        // every signature NullCrypto makes being accepted. A Refresh's would
        // renew the allocation and a Delete's would end it, were it taken.
        if (with_lifetime) return refresh_success(req.txn, req.kind == Kind::Refresh ? 600 : 0);
        return req.kind == Kind::Permission ? make_createperm_success(req.txn)
                                            : make_channelbind_success(req.txn);
    }
    if (v == n - 1) {
        // A challenge naming a realm of 65,470 bytes, under a nonce the client
        // has not seen.
        return sign(make_error(req.txn, method, 401, "Unauthenticated",
                               std::string(kLargeRealm, 'r'), "nonce-big"));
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

// One thing the server, the application, or the clock, does.
struct Event {
    enum class Type {
        Respond,
        Stale,
        TickSecond,
        TickDeadline,
        TickGiveUp,
        TickWake,
        ConnFail,
        // Inbound peer data: applied after the end, and by O's side-check.
        // Not a branch of the enumeration.
        DataIn,
        ChannelIn
    } type;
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
        case TurnClientEvent::Kind::PeerIcmp:
            return "PeerIcmp";
    }
    return "?";
}

// One event as a line of a report: its kind, whose it is, and what it says.
std::string describe(const TurnClientEvent& ev) {
    std::string out = kind_of(ev.kind);
    if (ev.peer.port != 0) out += " to the peer on port " + std::to_string(ev.peer.port);
    if (ev.kind == TurnClientEvent::Kind::PeerIcmp)
        out += " ICMP " + std::to_string(ev.icmp.type) + "/" + std::to_string(ev.icmp.code);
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

bool names_request(const TurnClientEvent& ev, const Req& req) {
    return ev.peer == req.peer() && ev.channel == req.channel();
}

// Whether an event's error carries `message`.
bool says(const TurnClientEvent& ev, const char* message) {
    return ev.error.message == std::optional<std::string>{message};
}

// A request's giving up, said by a tick: an Error, or a permission's
// PermissionError, with the timeout's message or the violation's.
bool is_give_up(const TurnClientEvent& ev) {
    return (ev.kind == TurnClientEvent::Kind::Error ||
            ev.kind == TurnClientEvent::Kind::PermissionError) &&
           (says(ev, kTimeout) || says(ev, kViolated));
}

// A connection's failing, said for a request or for none.
bool is_connection_failed(const TurnClientEvent& ev) {
    return (ev.kind == TurnClientEvent::Kind::Error ||
            ev.kind == TurnClientEvent::Kind::PermissionError) &&
           ev.error.code == 0 && says(ev, kConnectionFailed);
}

// A refresh by timer that could not be signed, said for its resource.
bool is_limit_for_a_permission(const TurnClientEvent& ev) {
    return ev.kind == TurnClientEvent::Kind::PermissionError && ev.channel == 0 &&
           ev.peer == permission_key(kPeer) && says(ev, kLimit);
}

bool is_limit_for_a_channel(const TurnClientEvent& ev) {
    return ev.kind == TurnClientEvent::Kind::Error && ev.channel == kChannel && ev.peer == kPeer &&
           says(ev, kLimit);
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
    std::size_t sends_refused = 0;                 // a Send while the Delete was in flight
    std::size_t sends_taken = 0;                   // a Send while allocated, no Delete in flight
    std::size_t unsigned_discarded = 0;            // an unsigned success on a datagram transport
    std::size_t unsigned_failed = 0;               // ... on a reliable transport
    std::size_t violations_reported = 0;           // give-ups that said the violation
    std::size_t large_reissued = 0;                // a Refresh re-issued under the large realm
    std::size_t large_refused = 0;                 // another request said failed by the limit
    std::size_t connections_failed = 0;            // the connection failed
    std::size_t connections_failed_in_flight = 0;  // ... with a request in flight
    std::size_t refreshes_sent = 0;                // a resource's refresh by timer, sent
    std::size_t refreshes_refused = 0;             // ... not sent, said with the limit's message
    // O: the peer data let in after each event, by what stood. A run's state
    // repeats from event to event, so these count events, not situations.
    std::size_t inbound_delivered = 0;        // a permission stood, the data delivered
    std::size_t inbound_refused_none = 0;     // none was installed, nothing delivered
    std::size_t inbound_refused_expired = 0;  // one was installed, and no longer stands
    std::size_t inbound_refused_gone = 0;     // the allocation had been said over
    std::size_t channel_delivered = 0;        // the binding and a permission stood
    std::size_t channel_refused = 0;          // the binding stood and no permission did
    // P: the three shapes let in after O's, in the same states.
    std::size_t icmp_delivered = 0;  // a permission stood, the ICMP attribute said as an ICMP
    std::size_t both_delivered = 0;  // ... and so was an indication carrying it and the data
    std::size_t icmp_refused = 0;    // no permission stood, none of the three said anything
};

Looked looked;

void note_said(const std::vector<TurnClientEvent>& evs) {
    for (const auto& ev : evs) {
        std::string what = kind_of(ev.kind);
        if (ev.error.code) what += " " + std::to_string(ev.error.code);
        ++looked.said[what];
    }
}

Harness make_harness(bool reliable) {
    // A reliable client waits the same 30 s for an answer as a datagram one.
    return reliable ? Harness(ReliableTransport{Seconds{30}}) : Harness(quiet());
}

struct Run {
    Harness h;
    std::vector<Req> reqs;
    bool gone = false;                       // the server has said the allocation is over
    bool ended = false;                      // the client closed: the end of the allocation
    bool reliable = false;                   // on a reliable transport
    bool big_realm = false;                  // the client signs with the realm of 65,470 bytes
    bool has_delete = false;                 // a Delete was sent: no refresh timer is armed again
    std::optional<TimePoint> permission_at;  // when the permission was installed last
    std::optional<TimePoint> channel_at;     // when the channel was bound last
    // What fell due by the model's clock, over the run and in the current event.
    bool permission_refreshed = false;  // the permission's first refresh fell due
    bool permission_expired = false;    // the permission's expiry fell due
    bool channel_refreshed = false;     // the channel's first refresh fell due
    bool channel_expired = false;       // the channel's expiry fell due
    bool permission_refresh_due_now = false;
    bool permission_expired_now = false;
    bool channel_refresh_due_now = false;
    bool channel_expired_now = false;
    bool permission_refresh_sent_now = false;  // a CreatePermission by timer was queued
    bool channel_refresh_sent_now = false;     // a ChannelBind by timer was queued
    bool realm_off = false;  // a request was built under another realm than the model's
    // The allocation's deadline: the grant, then each lifetime a Refresh was
    // granted, from when it was granted (arm_allocation_timers()).
    TimePoint alloc_expiry_at = TimePoint{} + Seconds{kGrant};
    TimePoint now{};
    std::vector<std::size_t> gave_up_now;  // the requests that gave up in the current event
    bool delete_gave_up = false;           // and whether the Delete is one of them
    std::vector<std::string> trace;
    std::optional<Violation> violation;
    explicit Run(bool on_reliable) : h(make_harness(on_reliable)), reliable(on_reliable) {}
};

// What the client said since; the model's resources are dated by what
// installed them.
std::vector<TurnClientEvent> collect(Run& r) {
    std::vector<TurnClientEvent> out;
    while (auto ev = r.h.tc.poll_event()) {
        // A ChannelBind installs the peer's permission too (RFC 8656 §12.2).
        if (ev->kind == TurnClientEvent::Kind::PermissionOk) {
            r.permission_at = r.now;
            r.permission_refreshed = false;
            r.permission_expired = false;
        }
        if (ev->kind == TurnClientEvent::Kind::ChannelBound) {
            r.channel_at = r.now;
            r.channel_refreshed = false;
            r.channel_expired = false;
            r.permission_at = r.now;
            r.permission_refreshed = false;
            r.permission_expired = false;
        }
        if (ev->kind == TurnClientEvent::Kind::AllocationRefreshed)
            r.alloc_expiry_at = r.now + Seconds{ev->lifetime};
        out.push_back(std::move(*ev));
    }
    note_said(out);
    return out;
}

bool delete_live(const Run& r) {
    return std::any_of(r.reqs.begin(), r.reqs.end(),
                       [](const Req& req) { return req.kind == Kind::Delete && req.live; });
}

// Whether, by the model's clock and by what installed it, a permission for the
// peer stands: installed by a success, not expired by a tick, its lifetime not
// past, on an allocation the server has not said is over. What the client
// believes of it is what O holds it to (RFC 8656 §11.4).
bool permission_stands(const Run& r) {
    return r.permission_at && !r.permission_expired && !r.gone &&
           r.now < *r.permission_at + kPermissionLifetime;
}

// The same of the channel's binding.
bool channel_stands(const Run& r) {
    return r.channel_at && !r.channel_expired && r.now < *r.channel_at + kChannelLifetime;
}

// Why no permission stands, for a report.
const char* why_none(const Run& r) {
    if (r.gone) return "the allocation said over";
    if (!r.permission_at) return "no permission installed";
    if (r.permission_expired) return "the permission expired";
    return "the permission's lifetime past";
}

// What the client says for inbound peer data: the payload, from the peer, on
// no channel or on `channel`.
TurnClientEvent data_from_peer(TransportAddress peer, std::uint16_t channel) {
    TurnClientEvent ev{};
    ev.kind = TurnClientEvent::Kind::DataFromPeer;
    ev.peer = peer;
    ev.channel = channel;
    ev.data = kPayload;
    return ev;
}

// What the client says for a Data indication carrying an ICMP attribute, with
// the data or without it: the ICMP, from the peer, and nothing of the data.
TurnClientEvent peer_icmp() {
    TurnClientEvent ev{};
    ev.kind = TurnClientEvent::Kind::PeerIcmp;
    ev.peer = kPeer;
    ev.icmp = the_icmp();
    return ev;
}

// Whether two lists of events are the same as P reads them: kind, peer,
// channel, data and ICMP, in order.
bool same_events(const std::vector<TurnClientEvent>& a, const std::vector<TurnClientEvent>& b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (a[i].kind != b[i].kind || a[i].peer != b[i].peer || a[i].channel != b[i].channel ||
            a[i].data != b[i].data || a[i].icmp != b[i].icmp)
            return false;
    }
    return true;
}

// The request an event names. Its number is the event's, an int that is none
// by default; the vectors are indexed by size.
const Req& request(const Run& r, const Event& e) {
    return r.reqs.at(static_cast<std::size_t>(e.request));
}

Req& request(Run& r, const Event& e) {
    return r.reqs.at(static_cast<std::size_t>(e.request));
}

// A request the client started itself, found in what it queued to send: false
// for a Send, or something that is not a request.
bool join(Run& r, const Outbound& out) {
    const auto decoded = byoio::turn::decode(to_span(out.bytes));
    if (!decoded) return false;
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
            return false;
    }
    // Built under the realm the model says the client holds.
    if ((out.bytes.size() > kLargeMessage) != r.big_realm) r.realm_off = true;
    // A permission's refresh by timer is sent for the permission's key.
    const auto named = kind == Kind::Permission ? permission_key(kPeer) : kPeer;
    r.reqs.push_back(Req{kind, turn_txn_of(to_span(out.bytes)), r.now, true, false, named});
    r.reqs.back().large = r.big_realm;
    r.trace.push_back(std::string("the client sent a ") + r.reqs.back().name());
    return true;
}

// The clock goes to `at`, at the least a second on; what the client queued
// to send is read before the events are.
void tick(Run& r, TimePoint at) {
    if (at <= r.now) at = r.now + Seconds{1};
    r.now = at;
    TurnClientTestAccess::set_now(at);
    // What falls due at this tick. A Delete in flight consumes the refresh
    // timers, and none is armed again (start_delete()); the expiry timers
    // stay armed. A resource whose expiry the tick has reached is expired
    // before any refresh is tried (fire_timers()), so its refresh is not due.
    if (r.permission_at && at >= *r.permission_at + kPermissionLifetime && !r.permission_expired) {
        r.permission_expired = true;
        r.permission_expired_now = true;
    }
    if (r.channel_at && at >= *r.channel_at + kChannelLifetime && !r.channel_expired) {
        r.channel_expired = true;
        r.channel_expired_now = true;
    }
    if (!r.has_delete) {
        if (r.permission_at && !r.permission_refreshed && !r.permission_expired &&
            at >= *r.permission_at + kPermissionRefresh) {
            r.permission_refreshed = true;
            r.permission_refresh_due_now = true;
        }
        if (r.channel_at && !r.channel_refreshed && !r.channel_expired &&
            at >= *r.channel_at + kChannelRefresh) {
            r.channel_refreshed = true;
            r.channel_refresh_due_now = true;
        }
    }
    (void)r.h.tc.handle_timeout(at);
    while (auto out = r.h.tc.poll_write()) {
        if (!join(r, *out)) continue;
        const Req& sent = r.reqs.back();
        if (sent.kind == Kind::Permission) r.permission_refresh_sent_now = true;
        if (sent.kind == Kind::Bind) r.channel_refresh_sent_now = true;
        ++looked.refreshes_sent;
    }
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
        case Event::Type::TickWake:
            return "to its next wake-up";
        case Event::Type::Respond:
            return "a response";
        case Event::Type::Stale:
            return "a stale response";
        case Event::Type::ConnFail:
            return "the connection failing";
        case Event::Type::DataIn:
            return "a Data indication";
        case Event::Type::ChannelIn:
            return "a ChannelData";
    }
    return "?";
}

// What one event made the client say and do.
struct Outcome {
    std::vector<TurnClientEvent> evs;
    bool reissued = false;               // a challenge had the request sent again
    bool reissued_large = false;         // ... under the realm of 65,470 bytes
    bool wrote = false;                  // the client queued something to send
    std::vector<std::size_t> in_flight;  // a connection's failing: what was in flight
};

Outcome apply(Run& r, const Event& e) {
    Outcome out;
    auto& tc = r.h.tc;
    r.gave_up_now.clear();
    r.delete_gave_up = false;
    r.permission_refresh_due_now = false;
    r.permission_expired_now = false;
    r.channel_refresh_due_now = false;
    r.channel_expired_now = false;
    r.permission_refresh_sent_now = false;
    r.channel_refresh_sent_now = false;
    r.realm_off = false;
    if (r.gone && delete_live(r)) ++looked.on_gone_with_delete;
    switch (e.type) {
        case Event::Type::Respond:
        case Event::Type::Stale: {
            Req& req = request(r, e);
            const auto& what = answer_name(req, e.variant);
            const bool gone_now = e.type == Event::Type::Respond && says_gone(req.kind, e.variant);
            if (e.type == Event::Type::Respond) ++looked.answered[req.name() + " " + what];
            if (e.type == Event::Type::Stale) ++looked.stale;
            r.h.deliver(answer(req, e.variant));
            // A challenge has the request sent again, under a new id and the
            // challenge's realm.
            if (auto again = tc.poll_write()) {
                out.wrote = true;
                if (e.type == Event::Type::Respond) {
                    req.txn = turn_txn_of(to_span(again->bytes));
                    req.sent_at = r.now;
                    ++req.rounds;
                    out.reissued = true;
                    out.reissued_large = again->bytes.size() > kLargeMessage;
                    req.large = out.reissued_large;
                    if (out.reissued_large) ++looked.large_reissued;
                }
            }
            if (e.type == Event::Type::Respond) {
                if (gone_now) r.gone = true;
                if (out.reissued) r.big_realm = out.reissued_large;
                if (what == "unsigned") req.violated = true;
                // An unsigned success on a datagram transport is discarded, as
                // if never received: the request stays in flight.
                const bool discarded = what == "unsigned" && !r.reliable;
                if (!out.reissued && !discarded) req.live = false;
            }
            break;
        }
        case Event::Type::ConnFail:
            ++looked.connections_failed;
            for (std::size_t i = 0; i < r.reqs.size(); ++i)
                if (r.reqs[i].live) out.in_flight.push_back(i);
            (void)tc.handle_event({TurnClientSignal::Kind::ConnectionFailed});
            break;
        case Event::Type::DataIn:
            r.h.deliver(indication());
            break;
        case Event::Type::ChannelIn:
            r.h.deliver(channel_data());
            break;
        case Event::Type::TickSecond:
            ++looked.ticked[tick_name(e.type)];
            tick(r, r.now + Seconds{1});
            break;
        case Event::Type::TickDeadline:
            // To the deadline; a second on, once past it.
            ++looked.ticked[tick_name(e.type)];
            tick(r, TimePoint{} + Seconds{kGrant});
            break;
        case Event::Type::TickWake: {
            // The client's next wake-up, one step: a request a timer fired
            // stays in flight, to be answered.
            ++looked.ticked[tick_name(e.type)];
            if (const auto wake = tc.poll_timeout(); wake && *wake > r.now) tick(r, *wake);
            break;
        }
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
            return request(r, e).name() + " answered " + answer_name(request(r, e), e.variant);
        case Event::Type::Stale:
            return "a stale " + answer_name(request(r, e), e.variant) + " for " +
                   request(r, e).name();
        case Event::Type::TickSecond:
            return "a tick, a second on";
        case Event::Type::TickDeadline:
            return "a tick to the deadline";
        case Event::Type::TickGiveUp:
            return "a tick on to a give-up";
        case Event::Type::TickWake:
            return "a tick to the client's next wake-up";
        case Event::Type::ConnFail:
            return "the connection failed";
        case Event::Type::DataIn:
            return "a Data indication for the peer";
        case Event::Type::ChannelIn:
            return "a ChannelData on the channel";
    }
    return "?";
}

// The kinds a request's own outcome is said by: a permission's a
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

// The state before an event, for what is checked against it.
struct Before {
    bool delete_was_live = false;
    bool gone = false;
    bool big_realm = false;      // the client's credentials hold the realm of 65,470 bytes
    bool request_large = false;  // the request answered was signed with it

    Before(const Run& r, const Event& e)
        : delete_was_live(delete_live(r)),
          gone(r.gone),
          big_realm(r.big_realm),
          request_large(e.request >= 0 && e.request < static_cast<int>(r.reqs.size()) &&
                        request(r, e).large) {}
    Before() = default;
};

// The invariants, on what one event made the client say and do. The state
// before it is passed in: the harness's model is changed by apply().
void check(Run& r, const Event& e, const Outcome& out, const Before& before) {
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
        std::string on = tick_name(e.type);
        if (e.type == Event::Type::Respond)
            on = std::string{"a response to a "} + kind_name(request(r, e).kind);
        if (e.type == Event::Type::Stale)
            on = std::string{"a stale response for a "} + kind_name(request(r, e).kind);
        return "on " + on + ", said [" + seen + "]";
    };
    const auto fail = [&](const char* invariant, const std::string& detail) {
        r.violation = Violation{invariant, detail, sight()};
    };
    const bool closed = tc.closed();
    const bool allocated = tc.allocated();
    const bool responded = e.type == Event::Type::Respond || e.type == Event::Type::Stale;
    const auto secs = [](TimePoint t) {
        return std::to_string(std::chrono::duration_cast<Seconds>(t.time_since_epoch()).count());
    };

    // A: after the end, nothing -- but the one Error a connection's failing
    // says on a client with nothing in flight.
    if (r.ended) {
        const bool its_own = e.type == Event::Type::ConnFail && evs.size() == 1 &&
                             is_connection_failed(evs[0]) && evs[0].channel == 0 &&
                             evs[0].peer == TransportAddress{};
        if (!closed || allocated || (!evs.empty() && !its_own))
            fail("A", "after the end: " + said(evs) + " (closed " + std::to_string(closed ? 1 : 0) +
                          ", allocated " + std::to_string(allocated ? 1 : 0) + ")");
        return;
    }
    // K: a connection that fails.
    if (e.type == Event::Type::ConnFail) {
        if (out.in_flight.empty()) {
            const bool bare = evs.size() == 1 && evs[0].kind == TurnClientEvent::Kind::Error &&
                              is_connection_failed(evs[0]) && evs[0].channel == 0 &&
                              evs[0].peer == TransportAddress{};
            if (!bare)
                fail("K", "the connection failed with nothing in flight, and said " + said(evs));
        } else {
            // What the requests in flight are named by -- a Refresh's and a
            // Delete's events name the same, no peer and no channel -- and how
            // many events were said for each.
            std::vector<std::pair<std::pair<TransportAddress, std::uint16_t>,
                                  std::pair<std::size_t, std::size_t>>>
                named;
            for (const auto i : out.in_flight) {
                const Req& req = r.reqs[i];
                const auto key = std::pair{req.peer(), req.channel()};
                const auto found = std::find_if(named.begin(), named.end(),
                                                [&](const auto& n) { return n.first == key; });
                if (found == named.end())
                    named.emplace_back(key, std::pair<std::size_t, std::size_t>{1, 0});
                else
                    ++found->second.first;
            }
            for (const auto& ev : evs) {
                if (!is_connection_failed(ev)) {
                    fail("K", "the connection failing said " + describe(ev) +
                                  ", which is not a request's failing by it");
                    continue;
                }
                const auto key = std::pair{ev.peer, ev.channel};
                const auto found = std::find_if(named.begin(), named.end(),
                                                [&](const auto& n) { return n.first == key; });
                if (found == named.end()) {
                    fail("K", "the connection failing said " + describe(ev) +
                                  ", for no request that was in flight");
                    continue;
                }
                ++found->second.second;
                for (const auto i : out.in_flight) {
                    const Req& req = r.reqs[i];
                    if (names_request(ev, req) && !kind_names_request(ev.kind, req.kind))
                        fail("K", "the connection failing said " + describe(ev) +
                                      ", by the kind of another request");
                }
            }
            for (const auto& n : named) {
                if (n.second.first == n.second.second) continue;
                std::string what =
                    n.first.first == TransportAddress{} ? "with no peer" : "to the peer";
                if (n.first.second) what += " on the channel";
                fail("K", std::to_string(n.second.first) + " request(s) in flight " + what +
                              ", and the connection failing said " +
                              std::to_string(n.second.second) + " event(s) for them: " + said(evs));
            }
            looked.connections_failed_in_flight += out.in_flight.size();
        }
    }
    // H and L: what a tick says is of what happened in it.
    std::size_t permission_refused = 0;
    std::size_t channel_refused = 0;
    if (!responded && e.type != Event::Type::ConnFail) {
        // The requests and the clock, for a report: what each is, when it was
        // sent, whether it is live, and whether it gave up in this event.
        const auto state = [&] {
            std::string text = " [now " + secs(r.now) + "s:";
            for (std::size_t i = 0; i < r.reqs.size(); ++i) {
                const auto& req = r.reqs[i];
                text +=
                    " " + std::to_string(i) + "=" + req.name() + "@" + secs(req.sent_at) +
                    (req.live ? " live" : " done") +
                    (std::find(r.gave_up_now.begin(), r.gave_up_now.end(), i) != r.gave_up_now.end()
                         ? " gave-up"
                         : "");
            }
            return text + "]";
        }();
        // The requests that gave up in this event, each to be named by one
        // give-up. A Refresh's and a Delete's name the same, no peer and no
        // channel: they are told apart by count.
        auto left = r.gave_up_now;
        for (const auto& ev : evs) {
            if (ev.kind == TurnClientEvent::Kind::AllocationClosed) continue;
            if (is_give_up(ev)) {
                const auto found = std::find_if(left.begin(), left.end(), [&](std::size_t i) {
                    const Req& req = r.reqs[i];
                    return names_request(ev, req) && says(ev, kViolated) == req.violated;
                });
                if (found == left.end())
                    fail("H", "a tick said " + describe(ev) +
                                  ", for no request that gave up in it" + state);
                else {
                    if (r.reqs[*found].violated) ++looked.violations_reported;
                    left.erase(found);
                }
                continue;
            }
            if (ev.kind == TurnClientEvent::Kind::PermissionExpired ||
                ev.kind == TurnClientEvent::Kind::ChannelExpired) {
                const bool due = ev.kind == TurnClientEvent::Kind::PermissionExpired
                                     ? r.permission_expired_now
                                     : r.channel_expired_now;
                if (!due) fail("H", "a tick said " + describe(ev) + ", none being due" + state);
                continue;
            }
            if (is_limit_for_a_permission(ev) || is_limit_for_a_channel(ev)) {
                // L: a resource's refresh by timer that could not be signed.
                if (!before.big_realm)
                    fail("L", "a tick said " + describe(ev) +
                                  ", no refresh being due that could not be signed" + state);
                if (is_limit_for_a_permission(ev)) ++permission_refused;
                if (is_limit_for_a_channel(ev)) ++channel_refused;
                continue;
            }
            fail("H", "a tick said " + describe(ev) + ", for nothing that happened in it" + state);
        }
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
        // B: whose it is. On a response, three things may end the allocation:
        // the Delete's own success, whatever lifetime it carries, or its 437;
        // any outcome of the Delete once the server has said the allocation is
        // over, its failure said before the end; and what says it is over,
        // with no Delete in flight.
        if (e.type == Event::Type::Respond) {
            const Req& req = request(r, e);
            const auto& what = answer_name(req, e.variant);
            const bool its_own =
                req.kind == Kind::Delete &&
                (before.gone || what == "LIFETIME 0" || what == "LIFETIME 600" || what == "437");
            const bool said_over = says_gone(req.kind, e.variant) && !before.delete_was_live;
            if (!its_own && !said_over)
                fail("B", "the allocation ended on " + describe(r, e) + ", which does not end it" +
                              (before.delete_was_live ? ", the Delete still in flight" : "") +
                              ": " + said(evs));
        } else if (e.type == Event::Type::Stale) {
            fail("B", "the allocation ended on " + describe(r, e) + ": " + said(evs));
        } else if (e.type == Event::Type::ConnFail) {
            // A connection's failing ends it whatever is in flight (K above).
        } else if (before.gone) {
            // A latched allocation ends by one thing alone: the Delete giving
            // up, its Error said before the end: its own among the give-ups
            // of that tick, each said, the end last. A resource's expiry may
            // be said in the same tick, before them.
            const bool by_the_delete =
                r.delete_gave_up && evs.size() >= 2 &&
                evs.back().kind == TurnClientEvent::Kind::AllocationClosed &&
                is_give_up(evs[evs.size() - 2]) && evs[evs.size() - 2].peer == TransportAddress{} &&
                std::all_of(evs.begin(), evs.end() - 1, [](const TurnClientEvent& ev) {
                    return is_give_up(ev) || ev.kind == TurnClientEvent::Kind::PermissionExpired ||
                           ev.kind == TurnClientEvent::Kind::ChannelExpired;
                });
            if (!by_the_delete)
                fail("B",
                     "a tick ended an allocation the server had said was over, otherwise than by "
                     "the "
                     "Delete giving up: " +
                         said(evs));
        } else if (r.now < r.alloc_expiry_at) {
            // A live allocation ends by its deadline: at the tick that reaches it.
            fail("B", "a tick ended the allocation at " + secs(r.now) +
                          " s, before its deadline at " + secs(r.alloc_expiry_at) +
                          " s: " + said(evs));
        }
        return;
    }
    // Not ended.
    if (e.type == Event::Type::ConnFail)
        fail("K", "the connection failed, and the client is not closed");
    // B: the deadline ends a live allocation at the tick that reaches it.
    if (!responded && e.type != Event::Type::ConnFail && !r.gone && r.now >= r.alloc_expiry_at)
        fail("B", "the allocation's deadline passed at " + secs(r.alloc_expiry_at) +
                      " s, and the tick at " + secs(r.now) + " s did not end it: " + said(evs));
    // H: an expiry that fell due is said, once.
    const auto expiry = [&](bool due, TurnClientEvent::Kind kind, const char* what) {
        if (!due) return;
        const auto n = static_cast<std::size_t>(std::count_if(
            evs.begin(), evs.end(), [&](const TurnClientEvent& ev) { return ev.kind == kind; }));
        if (n != 1)
            fail("H", "the " + std::string{what} + "'s expiry fell due, and the tick said it " +
                          std::to_string(n) + " times: " + said(evs));
    };
    expiry(r.permission_expired_now, TurnClientEvent::Kind::PermissionExpired, "permission");
    expiry(r.channel_expired_now, TurnClientEvent::Kind::ChannelExpired, "channel binding");
    // L: a resource's first refresh by timer.
    const auto first_refresh = [&](bool due, bool sent, std::size_t refused, bool expired,
                                   const std::optional<TimePoint>& installed, Seconds lifetime,
                                   const char* what) {
        if (!due || expired) return;
        if (before.big_realm) {
            if (refused == 0 || sent)
                fail("L", std::string{"the "} + what +
                              "'s refresh fell due under a realm it does not fit, and it was " +
                              (sent ? "sent" : "not said"));
            // A retry is armed inside the resource's remaining lifetime: while
            // a request sent at the next wake-up could still be answered in
            // time (the 30 s a request waits, and a second, before the expiry),
            // that wake-up comes before the expiry; within that margin the
            // retry is a second on, which may be the expiry itself.
            const auto wake = tc.poll_timeout();
            if (!wake || *wake <= r.now || !installed)
                fail("L", std::string{"the "} + what +
                              "'s refresh fell due under a realm it does not fit, and nothing is "
                              "waited for");
            else if (*installed + lifetime - r.now > kGiveUp + Seconds{1} &&
                     *wake >= *installed + lifetime)
                fail("L", std::string{"the "} + what +
                              "'s refresh fell due under a realm it does not fit, and no retry is "
                              "armed before its expiry");
            ++looked.refreshes_refused;
        } else if (!sent) {
            fail("L",
                 std::string{"the "} + what + "'s refresh fell due, and nothing was sent for it");
        }
    };
    first_refresh(r.permission_refresh_due_now, r.permission_refresh_sent_now, permission_refused,
                  r.permission_expired_now, r.permission_at, kPermissionLifetime, "permission");
    first_refresh(r.channel_refresh_due_now, r.channel_refresh_sent_now, channel_refused,
                  r.channel_expired_now, r.channel_at, kChannelLifetime, "channel binding");
    if (r.gone) {
        // J: a 437 ends the allocation at once when no Delete is in flight.
        // Said before I, which the same event would fail: the specific failure
        // is the one to name.
        if (e.type == Event::Type::Respond && says_gone(request(r, e).kind, e.variant) &&
            !before.delete_was_live) {
            fail("J", "on " + describe(r, e) + " the client is still not closed: " + said(evs));
            return;
        }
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
    }
    // E: said for the request it answered: by the peer and the channel, and
    // by the kind.
    if (e.type == Event::Type::Respond) {
        const Req& req = request(r, e);
        const auto& what = answer_name(req, e.variant);
        // The challenges the request was re-issued under before this one.
        const unsigned rounds = req.rounds - (out.reissued ? 1u : 0u);
        const bool large = what == "401 big";
        const bool challenge = what == "401" || large;
        // N: a 401 is repeated for the request it answers by that request's
        // own realm, and any challenge is past the request's third: not
        // re-issued, said as refused. Otherwise a Refresh is re-issued under
        // the realm the challenge names, the 65,470 bytes of the large one
        // included, and so is any request under the small one; while a
        // CreatePermission, a ChannelBind or a Delete does not fit under the
        // large one, and fails by the limit.
        const bool repeated = rounds >= 3 || (large ? before.request_large : !before.request_large);
        const bool fits = large ? (req.kind == Kind::Refresh && !repeated) : !repeated;
        if (out.reissued) {
            if (!evs.empty())
                fail("E", "a challenge had the request sent again, and also said " + said(evs));
            if (large && !out.reissued_large)
                fail("N",
                     describe(r, e) + ", and re-issued under another realm than the one named");
            if (!large && out.reissued_large)
                fail("N", describe(r, e) + ", and re-issued under a realm it names not");
            if (challenge && !fits)
                fail("N", describe(r, e) +
                              ", and was re-issued: a challenge on a realm the request was signed "
                              "with, or past its third, is a repeated one");
        } else if (what == "unsigned" && !r.reliable) {
            // M: on a datagram transport, discarded as if never received.
            if (!evs.empty()) fail("M", describe(r, e) + ", and said " + said(evs));
            if (!req.live) fail("M", describe(r, e) + ", and the request is no longer in flight");
            ++looked.unsigned_discarded;
        } else {
            // M: on a reliable transport, the transaction ends at once. Said
            // before E, which nothing said would fail too: the specific
            // failure is the one to name.
            if (what == "unsigned") {
                ++looked.unsigned_failed;
                const bool at_once = evs.size() == 1 && says(evs[0], kViolated) && !req.live;
                if (!at_once) {
                    fail("M", describe(r, e) + ", and said " + said(evs));
                    return;
                }
            }
            if (evs.empty()) fail("E", describe(r, e) + ", and nothing was said");
            for (const auto& ev : evs) {
                if (!names_request(ev, req))
                    fail("E",
                         "on " + describe(r, e) + ", an event of another request: " + describe(ev));
                else if (!kind_names_request(ev.kind, req.kind))
                    fail("E", "on " + describe(r, e) +
                                  ", said by the kind of another request: " + describe(ev));
            }
            if (challenge) {
                // N: re-issued where it fits (above); refused as repeated, once;
                // or failed by the limit, once.
                if (fits) {
                    fail("N", describe(r, e) + ", and was not re-issued: " + said(evs));
                } else if (repeated) {
                    const bool as_repeated = evs.size() == 1 && says(evs[0], kRepeated);
                    if (!as_repeated) fail("N", describe(r, e) + ": " + said(evs));
                } else {
                    const bool by_the_limit = evs.size() == 1 && says(evs[0], kLimit);
                    if (!by_the_limit) fail("N", describe(r, e) + ": " + said(evs));
                    ++looked.large_refused;
                }
                // The credentials the client holds are the last realm adopted.
            }
        }
    }
    if (e.type == Event::Type::Stale && (!evs.empty() || out.wrote))
        fail("E", "a response for no transaction of the client's " +
                      std::string{out.wrote ? "had a request sent again" : "said something"} +
                      (evs.empty() ? "" : ": " + said(evs)));
    // N: every request the client built this event was built under the realm
    // the model says it holds.
    if (r.realm_off)
        fail("N", "a request the client built after " + describe(r, e) +
                      " is signed under another realm than the one it holds");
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
    // O: peer data is delivered under a live permission and then only. Once for
    // each state: not for a stale response, which is let into the state after
    // its event was checked.
    if (e.type == Event::Type::Stale) return;
    const bool permission = permission_stands(r);
    const bool binding = channel_stands(r);
    r.h.deliver(indication());
    r.h.deliver(channel_data());
    const auto inbound = collect(r);
    std::vector<TurnClientEvent> expected;
    if (permission) expected.push_back(data_from_peer(kPeer, 0));
    if (permission && binding) expected.push_back(data_from_peer(kPeer, kChannel));
    bool same = inbound.size() == expected.size();
    for (std::size_t i = 0; same && i < inbound.size(); ++i) {
        same = inbound[i].kind == expected[i].kind && inbound[i].peer == expected[i].peer &&
               inbound[i].channel == expected[i].channel && inbound[i].data == expected[i].data;
    }
    if (!same) {
        fail("O", std::string{"with "} + (permission ? "a permission standing" : why_none(r)) +
                      " and " + (binding ? "the channel bound" : "no channel binding standing") +
                      ", a Data indication and a ChannelData let in said " + said(inbound) +
                      ", where " + said(expected) + " was looked for");
        return;
    }
    if (permission) {
        ++looked.inbound_delivered;
    } else if (r.gone) {
        ++looked.inbound_refused_gone;
    } else if (!r.permission_at) {
        ++looked.inbound_refused_none;
    } else {
        ++looked.inbound_refused_expired;
    }
    if (binding) {
        if (permission) {
            ++looked.channel_delivered;
        } else {
            ++looked.channel_refused;
        }
    }
    // P: a Data indication is said as what it carries. In the state O just
    // read, where `permission` was taken: with one standing, an indication
    // with an ICMP attribute is said as an ICMP from the peer, with the type,
    // code and Error Data it carried, and one with the data beside it just the
    // same, the data not delivered; with neither attribute nothing is, and
    // with no permission standing none of the three is anything.
    r.h.deliver(icmp_indication());
    r.h.deliver(both_indication());
    r.h.deliver(neither_indication());
    const auto carried = collect(r);
    std::vector<TurnClientEvent> wanted;
    if (permission) {
        wanted.push_back(peer_icmp());
        wanted.push_back(peer_icmp());
    }
    if (!same_events(carried, wanted)) {
        fail("P", std::string{"with "} + (permission ? "a permission standing" : why_none(r)) +
                      ", a Data indication with an ICMP attribute, one with it and the data and "
                      "one with neither, let in, said " +
                      said(carried) + ", where " + said(wanted) + " was looked for");
        return;
    }
    if (permission) {
        ++looked.icmp_delivered;
        ++looked.both_delivered;
    } else {
        ++looked.icmp_refused;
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
    r.h.deliver(sign(make_alloc_success(signed_id, kRelayed, kSrflx, kGrant)));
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
                r.has_delete = true;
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
        if (req.live)
            for (int v = 0; v < n; ++v)
                out.push_back(Event{Event::Type::Respond, static_cast<int>(i), v});
    }
    out.push_back(Event{Event::Type::TickSecond});
    out.push_back(Event{Event::Type::TickDeadline});
    out.push_back(Event{Event::Type::TickGiveUp});
    out.push_back(Event{Event::Type::TickWake});
    out.push_back(Event{Event::Type::ConnFail});
    return out;
}

struct Shape {
    std::string trace;
    std::string detail;
};

const char* const kInvariants[] = {"A", "B", "D", "E", "F", "G", "H", "I",
                                   "J", "K", "L", "M", "N", "O", "P"};
constexpr std::size_t kKept = 2000;     // shapes kept per invariant
constexpr std::size_t kPrinted = 6;     // shapes printed per invariant
constexpr std::size_t kSubsets = 16;    // every subset of the four kinds, 2^4
constexpr std::size_t kTransports = 2;  // a datagram transport, and a reliable one

std::map<std::string, std::vector<Shape>> shapes;
std::map<std::string, std::map<std::string, std::size_t>> sights;  // per invariant, what was seen
std::map<std::string, std::size_t> violating_runs;
std::map<std::string, std::size_t> runs_of_subset;
std::map<std::string, std::size_t> violations_of_subset;
std::size_t runs = 0;

std::string subset_name(const std::vector<Kind>& subset, bool reliable) {
    std::string out = reliable ? "reliable " : "datagram ";
    for (const auto kind : subset) {
        out += kind == Kind::Refresh      ? "R"
               : kind == Kind::Permission ? "P"
               : kind == Kind::Bind       ? "B"
                                          : "D";
    }
    return out;
}

std::string joined(const std::vector<std::string>& parts) {
    std::string out;
    for (const auto& part : parts) {
        if (!out.empty()) out += " / ";
        out += part;
    }
    return out;
}

void count_run(const Run& r, const std::vector<Kind>& subset) {
    ++runs;
    ++runs_of_subset[subset_name(subset, r.reliable)];
}

void record(const Run& r, const std::vector<Kind>& subset) {
    const std::string name = subset_name(subset, r.reliable);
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

// A response for a transaction the client no longer holds says nothing. For
// each request, one is delivered in the event it was done in, wherever on the
// run that is -- a success, and a 438, which would have the request sent again
// were it read as answering. What the client does with such a response does
// not depend on its state, and it changes nothing: so it is not a branch of
// the enumeration, where every run below a node was repeated once more per
// request done there and explored nothing new, nor delivered again after
// every later event, which cost more than the runs did. A false return has
// recorded the violation; the caller says whether the run was counted.
bool stale_responses_say_nothing(Run& r, const std::vector<Kind>& subset) {
    for (std::size_t i = 0; i < r.reqs.size(); ++i) {
        Req& req = r.reqs[i];
        if (req.live || req.stale_checked) continue;
        req.stale_checked = true;
        const auto n = static_cast<int>(variants(req.kind).size());
        for (const int v : {0, n - 3}) {
            const Event stale{Event::Type::Stale, static_cast<int>(i), v};
            r.trace.push_back(describe(r, stale));
            const Before before{r, stale};  // taken before the response is applied
            check(r, stale, apply(r, stale), before);
            if (r.violation) {
                record(r, subset);
                return false;
            }
        }
    }
    return true;
}

// After the end, one event of every kind is applied to the closed client, the
// two of inbound peer data among them: each must say nothing, but a
// connection's failing, which says one Error.
void after_the_end(Run r, const std::vector<Kind>& subset) {
    if (!stale_responses_say_nothing(r, subset)) return;
    auto events = next_events(r);
    events.push_back(Event{Event::Type::DataIn});
    events.push_back(Event{Event::Type::ChannelIn});
    for (const auto& e : events) {
        r.trace.push_back(describe(r, e));
        check(r, e, apply(r, e), Before{});
        count_run(r, subset);
        if (r.violation) record(r, subset);
    }
}

// One more event, then on: every run ends with a give-up driven, and the end,
// when it comes, with one of every event after it.
void finish(Run r, const std::vector<Kind>& subset) {
    count_run(r, subset);
    if (r.ended) return after_the_end(std::move(r), subset);
    const Event flush{Event::Type::TickGiveUp};
    const Before before{r, flush};
    r.trace.push_back(describe(r, flush));
    check(r, flush, apply(r, flush), before);
    if (r.violation) return record(r, subset);
    if (r.ended) return after_the_end(std::move(r), subset);
    if (!stale_responses_say_nothing(r, subset)) return;
    if (!r.h.tc.closed() && !r.h.tc.allocated() && !r.h.tc.poll_timeout().has_value()) {
        r.violation = Violation{
            "D", "at the end of the run: neither closed nor allocated, with nothing to wait for",
            "at the end of the run"};
        record(r, subset);
    }
}

void walk(const Run& r, const std::vector<Kind>& subset, int depth, int max_depth) {
    if (depth == max_depth) return finish(r, subset);
    if (r.ended) return after_the_end(r, subset);
    for (const auto& e : next_events(r)) {
        Run next = r;
        const Before before{next, e};
        next.trace.push_back(describe(next, e));
        check(next, e, apply(next, e), before);
        if (next.violation) {
            count_run(next, subset);
            record(next, subset);
            continue;
        }
        if (!stale_responses_say_nothing(next, subset)) {
            count_run(next, subset);
            continue;
        }
        walk(next, subset, depth + 1, max_depth);
    }
}

// What a run of each depth explores at the least on a client that keeps
// every invariant: depth 1 has 2,237 runs, depth 2 40,703, depth 3 582,391
// and depth 4 7,172,901 (measured on 2026-12-31); each floor is a tenth under
// the least measured. A run is cut at its first violation, so a client that
// breaks one explores fewer: which is the report's to say, not this floor's.
std::size_t runs_at_least(int depth) {
    switch (depth) {
        case 1:
            return 2000;
        case 2:
            return 36000;
        case 3:
            return 520000;
        default:
            return 6400000;
    }
}

// How often at the least each depth does each thing the invariants are about:
// every answer to every kind of request is delivered, each tick is driven, a
// Send is refused with the Delete in flight, a response comes for a
// transaction the client no longer holds, an event is applied to an
// allocation said over with its Delete in flight, the connection fails, an
// answer fails its integrity check, a challenge names the large realm, and the
// client says an event of each kind -- on a client that keeps every invariant
// the least of all these is 16, 216, 2,480 and 26,260 at depths 1 to 4, and
// each floor is a tenth under it. A depth that never reaches a situation
// cannot say the client stands it.
std::size_t times_at_least(int depth) {
    switch (depth) {
        case 1:
            return 14;
        case 2:
            return 190;
        case 3:
            return 2200;
        default:
            return 23000;
    }
}

// What takes more than one event to come to, in four groups by the depth that
// first reaches each, every floor a tenth under the least measured. The first: a request a timer
// fired, sent, and a give-up that says a violated integrity (a datagram transport's, which gives up
// after the answer) -- the least of them is 32, 953, 10,620 and 97,140 at depths 1 to 4. The
// second: an answer to a Refresh a timer fired, and a permission expiring -- 2, 70 and 1,095 from
// the second depth on. The third: an answer to a CreatePermission a timer fired, a refresh by timer
// refused by the limit, and a channel binding expiring -- 4 and 128 from the third depth on. The
// fourth: a challenge past a request's third, refused as a repeated one (said as an Error or a
// PermissionError with the challenge's code) -- 16 from the fourth depth on, three re-issues being
// what brings a request to its third. A ChannelBind a timer fired is not reached within four
// events: its refresh falls due at 540 s, with the allocation's own, and a tick to the deadline
// ends the allocation first.
std::size_t late_at_least(int depth, int group) {
    static const std::size_t least[5][5] = {
        {0, 0, 0, 0, 0},   {0, 28, 850, 9500, 87000}, {0, 0, 1, 63, 985},
        {0, 0, 0, 3, 115}, {0, 0, 0, 0, 14},
    };
    return least[group][depth];
}

// How often at the least each depth does O let peer data in, by what stood.
// Once for every state after every event, so the counts are of events. On a
// client that keeps every invariant (measured on 2026-12-31, g++ 13.3.0 at
// -O2), at depths 1 to 4: delivered under a permission 64, 1,560, 24,434 and
// 308,300; none installed 949, 12,169, 136,240 and 1,416,555; installed once
// and no longer standing 0, 72, 2,462 and 47,404; the allocation said over
// 32, 744, 11,292 and 140,548; a binding, delivered, 32, 796, 12,654 and
// 161,244; a binding with no permission 0, 48, 1,572 and 29,620. Each floor
// is a tenth under it. A depth that never reaches a situation cannot say the
// client stands it. P counts in these states, and its counts are these: said
// as an ICMP 64, 1,560, 24,434 and 308,300 with a permission standing, the
// same with the data beside the ICMP, and 981, 12,985, 149,994 and 1,604,507
// with none.
std::size_t inbound_at_least(int depth, int what) {
    static const std::size_t least[6][5] = {
        {0, 57, 1404, 21990, 277470},      // delivered
        {0, 854, 10952, 122616, 1274899},  // none installed
        {0, 0, 64, 2215, 42663},           // installed once, and no longer standing
        {0, 28, 669, 10162, 126493},       // the allocation said over
        {0, 28, 716, 11388, 145119},       // a binding, delivered
        {0, 0, 43, 1414, 26658},           // a binding, no permission
    };
    return least[what][depth];
}

}  // namespace

// The test helpers this test uses (turn_txn_of, the builders' unwrap) hold
// doctest's REQUIRE, which needs a context: so the enumeration is one case.
TEST_SUITE("TurnClient sans-IO: interleavings") {
    TEST_CASE("every sequence of answers, ticks and a failed connection holds the invariants") {
        constexpr int max_depth = BYOIO_INTERLEAVE_DEPTH;
        const std::vector<Kind> all = {Kind::Refresh, Kind::Permission, Kind::Bind, Kind::Delete};
        std::size_t subsets = 0;
        for (const bool reliable : {false, true}) {
            for (std::uint32_t mask = 0; mask < kSubsets; ++mask) {
                std::vector<Kind> subset;
                for (std::uint32_t bit = 0; bit < 3; ++bit) {
                    if (mask & (1u << bit)) subset.push_back(all[bit]);
                }
                if (mask & 8u) subset.push_back(Kind::Delete);  // the Delete last
                Run r{reliable};
                start(r, subset);
                ++subsets;
                walk(r, subset, 0, max_depth);
            }
        }
        std::size_t violating = 0;
        for (const auto& run : violating_runs) violating += run.second;
        std::cout << "depth " << max_depth << ": " << subsets << " subsets, " << runs << " runs, "
                  << violating << " violating an invariant\n";
        std::cout << "runs per subset:";
        for (const auto& run : runs_of_subset) {
            std::cout << "\n  " << run.first << " " << run.second << " ("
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
                  << looked.sends_refused << ", Sends taken " << looked.sends_taken
                  << ", the connection failed " << looked.connections_failed << " ("
                  << looked.connections_failed_in_flight << " requests in flight)"
                  << ", an unsigned success discarded " << looked.unsigned_discarded << " and "
                  << "failed at once " << looked.unsigned_failed << ", give-ups saying a violated "
                  << "integrity " << looked.violations_reported << ", a Refresh re-issued under "
                  << "the large realm " << looked.large_reissued << ", another request failed by "
                  << "the limit " << looked.large_refused << ", refreshes by timer sent "
                  << looked.refreshes_sent << " and refused " << looked.refreshes_refused
                  << "\n  peer data let in: delivered " << looked.inbound_delivered
                  << ", none installed " << looked.inbound_refused_none << ", installed once "
                  << looked.inbound_refused_expired << ", the allocation said over "
                  << looked.inbound_refused_gone << "; a binding: delivered "
                  << looked.channel_delivered << ", no permission " << looked.channel_refused
                  << "; an ICMP let in: said " << looked.icmp_delivered << ", both attributes "
                  << "said as the ICMP " << looked.both_delivered << ", no permission "
                  << looked.icmp_refused << "\n";

        // What the run looked at, each held to a floor of its depth: every
        // answer to every kind of request, each situation the invariants are
        // about, and each kind of event the client may say for them.
        const std::size_t least = times_at_least(max_depth);
        CHECK(max_depth >= 1);
        CHECK(subsets == kTransports * kSubsets);
        CHECK(runs >= runs_at_least(max_depth));
        for (const auto kind : {Kind::Refresh, Kind::Permission, Kind::Bind, Kind::Delete}) {
            for (const auto& variant : variants(kind)) {
                INFO(Req{kind}.name() << " answered " << variant);
                CHECK(looked.answered[Req{kind}.name() + " " + variant] >= least);
            }
        }
        CHECK(looked.stale >= least);
        for (const auto* tick :
             {"a second on", "to the deadline", "on to a give-up", "to its next wake-up"}) {
            INFO(std::string{"ticked "} << tick);
            CHECK(looked.ticked[tick] >= least);
        }
        CHECK(looked.on_gone_with_delete >= least);
        CHECK(looked.sends_refused >= least);
        CHECK(looked.sends_taken >= least);
        CHECK(looked.connections_failed >= least);
        CHECK(looked.connections_failed_in_flight >= least);
        CHECK(looked.unsigned_discarded >= least);
        CHECK(looked.unsigned_failed >= least);
        CHECK(looked.large_reissued >= least);
        CHECK(looked.large_refused >= least);
        // What takes more than one event to come to, each group held to the
        // floor of its depth.
        CHECK(looked.refreshes_sent >= late_at_least(max_depth, 1));
        CHECK(looked.violations_reported >= late_at_least(max_depth, 1));
        for (const auto kind : {Kind::Refresh, Kind::Permission}) {
            const int group = kind == Kind::Refresh ? 2 : 3;
            const Req timer{kind, {}, {}, true, false};
            for (const auto& variant : variants(kind)) {
                INFO(timer.name() << " answered " << variant);
                CHECK(looked.answered[timer.name() + " " + variant] >=
                      late_at_least(max_depth, group));
            }
        }
        CHECK(looked.said["PermissionExpired"] >= late_at_least(max_depth, 2));
        CHECK(looked.refreshes_refused >= late_at_least(max_depth, 3));
        CHECK(looked.said["ChannelExpired"] >= late_at_least(max_depth, 3));
        for (const auto* refused : {"Error 438", "PermissionError 438"}) {
            INFO(std::string{"said "} << refused);
            CHECK(looked.said[refused] >= late_at_least(max_depth, 4));
        }
        // O: each way of letting peer data in was taken.
        const std::pair<const char*, std::size_t> inbound[] = {
            {"delivered", looked.inbound_delivered},
            {"none installed", looked.inbound_refused_none},
            {"installed once", looked.inbound_refused_expired},
            {"the allocation said over", looked.inbound_refused_gone},
            {"a binding, delivered", looked.channel_delivered},
            {"a binding, no permission", looked.channel_refused},
        };
        for (std::size_t what = 0; what < std::size(inbound); ++what) {
            INFO(std::string{"peer data let in, "} << inbound[what].first);
            CHECK(inbound[what].second >= inbound_at_least(max_depth, static_cast<int>(what)));
        }
        // P counts in the states O does, so each of its counts is held to the
        // floors of the states it is counted in.
        CHECK(looked.icmp_delivered >= inbound_at_least(max_depth, 0));
        CHECK(looked.both_delivered >= inbound_at_least(max_depth, 0));
        CHECK(looked.icmp_refused >= inbound_at_least(max_depth, 1) +
                                         inbound_at_least(max_depth, 2) +
                                         inbound_at_least(max_depth, 3));
        // One allocation per subset, and no data from the peer but what O let in.
        CHECK(looked.said["Allocated"] == kTransports * kSubsets);
        CHECK(looked.said["DataFromPeer"] == looked.inbound_delivered + looked.channel_delivered);
        // And no ICMP from the peer but what P said.
        CHECK(looked.said["PeerIcmp"] == looked.icmp_delivered + looked.both_delivered);
        for (const auto* event : {"AllocationClosed", "AllocationRefreshed", "ChannelBound",
                                  "Error", "PermissionError", "PermissionOk"}) {
            INFO(std::string{"said "} << event);
            CHECK(looked.said[event] >= least);
        }
        // And the invariants.
        CHECK(violating == 0);
    }
}
