#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/null_crypto.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/turn/attr.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/codec.hpp"
#include "doctest.h"
#include "turn_client_support.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;

using namespace byoio::test;

namespace {

// The LIFETIME a request or a success carries, when it carries one.
std::optional<std::uint32_t> lifetime_in(const TurnMessage& message) {
    for (const auto& attr : message.attrs) {
        if (attr.type == kAttrLifetime) {
            if (const auto* lifetime = std::get_if<Lifetime>(&attr.value)) return lifetime->seconds;
        }
    }
    return std::nullopt;
}

// A Refresh success carrying `lifetime`, or no LIFETIME at all, and nothing
// else.
Bytes refresh_success(TxnId txn, std::optional<std::uint32_t> lifetime) {
    TurnMessage m;
    m.method = kMethodRefresh;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    if (lifetime) m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{*lifetime}}});
    return unwrap(byoio::turn::encode(m));
}

using Seconds = std::chrono::seconds;

// The one event queued; the case fails if there is none, or if there is more
// than one.
TurnClientEvent one_event(Harness& h) {
    const auto ev = h.poll_event();
    REQUIRE(ev.has_value());
    CHECK(!h.poll_event().has_value());
    return *ev;
}

// The next event queued; the case fails if there is none.
TurnClientEvent next_event(Harness& h) {
    const auto ev = h.poll_event();
    REQUIRE(ev.has_value());
    return *ev;
}

// A request of the client as it went out: its transaction id.
TxnId sent(Harness& h, TurnClientCmd::Kind kind) {
    h.send(make_cmd(kind));
    return turn_txn_of(to_span(h.drain_one().bytes));
}

// A Send indication is refused, and nothing is left to send.
bool send_refused(Harness& h) {
    const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
    const bool refused =
        !h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendTo, peer, 0, Bytes{std::byte{1}}))
             .has_value();
    return refused && !h.tc.poll_write().has_value();
}

// The allocation is waiting on its Delete: neither closed nor allocated, no
// address to send to, and a Send refused.
void check_still_deleting(Harness& h) {
    CHECK(!h.tc.closed());
    CHECK(!h.tc.allocated());
    CHECK(!h.tc.relayed_address().has_value());
    CHECK(send_refused(h));
}

// An ordinary Refresh granted no lifetime while a Delete is in flight: the
// server's word that the allocation is over, said as one Error, with no
// renewal. The allocation is still waiting on its Delete.
void zero_said(Harness& h, TxnId refresh) {
    h.deliver(sign(refresh_success(refresh, 0)));
    const auto said = one_event(h);
    CHECK(said.kind == TurnClientEvent::Kind::Error);
    CHECK(said.error.category == ErrorCategory::Transaction);
    CHECK(said.error.code == 0);
    CHECK(said.error.message == std::optional<std::string>{"Refresh success with LIFETIME zero"});
    check_still_deleting(h);
}

// A client granted `lifetime` seconds, an ordinary Refresh and a Delete sent
// in flight, and the Refresh answered with LIFETIME zero. The Delete's
// transaction id.
TxnId gone_with_delete_in_flight(Harness& h, std::uint32_t lifetime) {
    allocate_ok(h, lifetime);
    const auto refresh = sent(h, TurnClientCmd::Kind::Refresh);
    const auto deleting = sent(h, TurnClientCmd::Kind::Delete);
    zero_said(h, refresh);
    return deleting;
}

// The event that ends an allocation the server said was over.
void check_gone_closed_event(const TurnClientEvent& ev) {
    CHECK(ev.kind == TurnClientEvent::Kind::AllocationClosed);
    CHECK(ev.error.category == ErrorCategory::Transaction);
    CHECK(ev.error.code == 0);
    CHECK(ev.error.message ==
          std::optional<std::string>{"allocation gone: a Refresh was granted no lifetime"});
}

// The Delete failed with the allocation gone: one AllocationClosed says why,
// the client is closed with nothing armed or left to send, nothing more is
// taken, and a tick says nothing.
void check_closed_gone(Harness& h) {
    check_gone_closed_event(one_event(h));
    CHECK(h.tc.closed());
    CHECK(!h.tc.poll_timeout().has_value());
    CHECK(send_refused(h));
    h.advance(Seconds{1});
    CHECK(!h.tc.poll_event().has_value());
    CHECK(!h.tc.poll_write().has_value());
    CHECK(!h.tc.poll_timeout().has_value());
    CHECK(h.tc.closed());
}

// Every event queued, in order.
std::vector<TurnClientEvent> all_events(Harness& h) {
    std::vector<TurnClientEvent> out;
    while (const auto ev = h.poll_event()) out.push_back(*ev);
    return out;
}

// How many of the events end an allocation.
int closures(const std::vector<TurnClientEvent>& events) {
    return static_cast<int>(
        std::count_if(events.begin(), events.end(), [](const TurnClientEvent& ev) {
            return ev.kind == TurnClientEvent::Kind::AllocationClosed;
        }));
}

// A policy under which a request gives up 30 seconds after it was sent and
// nothing retransmits: the wake-ups are the give-ups alone.
RetxPolicy give_up_at_30s() {
    RetxPolicy rp{};
    rp.rto = Seconds{1};
    rp.max_retrans = 0;
    rp.final_wait_multiplier = 30.0;
    return rp;
}

// An allocation, a CreatePermission for `peer` and then a Delete, both left
// in flight. Both clocks start at the epoch -- the client's too, whichever
// instant the harness was built at -- and the Allocated event is read.
struct PermissionAndDelete {
    TxnId permission;
    TxnId deleting;
};

PermissionAndDelete permission_and_delete(Harness& h, TransportAddress peer) {
    TurnClientTestAccess::set_now(TimePoint{});
    h.tc.set_now(TimePoint{});
    allocate_ok(h, 600);
    h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
    const auto permission = turn_txn_of(to_span(h.drain_one().bytes));
    return {permission, sent(h, TurnClientCmd::Kind::Delete)};
}

// The 437 the server answers a request of an allocation it does not hold.
Bytes mismatch(TxnId txn, std::uint16_t method) {
    return sign(make_error(txn, method, 437, "Allocation Mismatch"));
}

// An input at `at`: the clock is set first, as the README's contract asks of
// every input, and the datagram is delivered.
void deliver_at(Harness& h, TimePoint at, Bytes bytes) {
    TurnClientTestAccess::set_now(at);
    h.tc.set_now(at);
    h.deliver(std::move(bytes));
}

// What one run of the loop the README documents made of the client.
struct LoopRun {
    std::vector<TurnClientEvent> events;
    int drives = 0;     // timer fires driven
    bool spun = false;  // asked to be driven again at an instant just driven
};

// The loop the README documents, until the client's clock reaches `until`:
// each wake-up poll_timeout() names is waited for and driven at its own
// instant, what the client queued is sent, and its events are collected.
// Nothing is driven that the client did not ask for. A client that goes on
// naming an instant it was just driven at is a loop that would never end:
// reported as spun, and stopped.
LoopRun run_documented_loop(Harness& h, TimePoint until) {
    LoopRun run;
    std::optional<TimePoint> driven_at;
    for (;;) {
        const auto wake = h.tc.poll_timeout();
        if (!wake || *wake > until) return run;
        if (wake == driven_at) {
            run.spun = true;
            return run;
        }
        TurnClientTestAccess::set_now(*wake);
        (void)h.tc.handle_timeout(*wake);  // on timer fire: advances the clock itself
        ++run.drives;
        driven_at = wake;
        while (h.tc.poll_write()) {  // drain poll_write() -> sendto()
        }
        while (const auto ev = h.tc.poll_event()) {  // drain poll_read() and poll_event()
            run.events.push_back(*ev);
        }
    }
}

}  // namespace

// The rest of the "TurnClient sans-IO: Refresh and Delete" suite; it begins in
// turn_client_tests.cpp.
TEST_SUITE("TurnClient sans-IO: Refresh and Delete") {
    // P2-3 (v0.9.0 review): the Delete suspension is a LATCH, not a one-time
    // clear. A sibling request straddling the Delete (success or timeout)
    // used to re-arm maintenance, so after the Delete failed the allocation
    // silently resumed being extended. All three resource types.
    TEST_CASE("sibling outcomes during a Delete cannot re-arm maintenance") {
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        const auto drain_quietly = [](Harness& h) {
            while (h.tc.poll_event()) {
            }
        };

        // (a) ordinary Refresh already pending when the Delete starts; its
        // success must not re-arm allocation maintenance.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::Refresh));
            const auto rf = h.drain_one();
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h.drain_one();
            h.deliver(sign([&] {
                TurnMessage m;
                m.method = kMethodRefresh;
                m.cls = MsgClass::Success;
                m.txn_id = turn_txn_of(to_span(rf.bytes));
                m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
                return unwrap(byoio::turn::encode(m));
            }()));
            (void)h.poll_event();                 // AllocationRefreshed (truthful, no re-arm)
            h.advance(std::chrono::seconds(11));  // Delete times out
            drain_quietly(h);
            bool any_out = false;
            for (int i = 0; i < 610; ++i) {  // through the original deadline
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) any_out = true;
                drain_quietly(h);
            }
            CHECK(!any_out);
        }

        // (b) CreatePermission success during the Delete.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp = h.drain_one();
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h.drain_one();
            h.deliver(sign(make_createperm_success(turn_txn_of(to_span(cp.bytes)))));
            (void)h.poll_event();  // PermissionOk (truthful, no refresh_at)
            h.advance(std::chrono::seconds(11));
            drain_quietly(h);
            bool any_out = false;
            for (int i = 0; i < 610; ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) any_out = true;
                drain_quietly(h);
            }
            CHECK(!any_out);
        }

        // (c) ChannelBind success during the Delete.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
            const auto cb = h.drain_one();
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h.drain_one();
            h.deliver(sign(make_channelbind_success(turn_txn_of(to_span(cb.bytes)))));
            (void)h.poll_event();
            h.advance(std::chrono::seconds(11));
            drain_quietly(h);
            bool any_out = false;
            for (int i = 0; i < 610; ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) any_out = true;
                drain_quietly(h);
            }
            CHECK(!any_out);
        }

        // (d) timed-out sibling (permission give-up) during the Delete: the
        // retry re-arm is refused too.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            (void)h.drain_one();
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h.drain_one();
            h.advance(std::chrono::seconds(11));  // both give up
            drain_quietly(h);
            bool any_out = false;
            for (int i = 0; i < 610; ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) any_out = true;
                drain_quietly(h);
            }
            CHECK(!any_out);
        }
    }

    // P2-1 (v0.10.0 review): expiry bookkeeping is truthful even while
    // maintenance is suspended. A sibling Refresh's grant used to leave the
    // allocation's expiry at its pre-Delete value -- the client then closed
    // a live allocation early (short grant) or stayed Allocated past its
    // real deadline (long grant) after the Delete failed.
    TEST_CASE("a suspended Refresh success still updates allocation expiry") {
        const auto run = [](std::uint32_t grant, std::chrono::seconds drive_past,
                            bool expect_closed) {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);  // original expiry at t=600

            // Ordinary Refresh and Delete at t=10; the grant lands at t=10
            // (expiry should become 10 + grant).
            h.advance(std::chrono::seconds(10));
            h.send(make_cmd(TurnClientCmd::Kind::Refresh));
            const auto rf = h.drain_one();
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h.drain_one();
            h.deliver(sign([&] {
                TurnMessage m;
                m.method = kMethodRefresh;
                m.cls = MsgClass::Success;
                m.txn_id = turn_txn_of(to_span(rf.bytes));
                m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{grant}}});
                return unwrap(byoio::turn::encode(m));
            }()));
            (void)h.poll_event();  // AllocationRefreshed
            // Give the 10 s-total-time Delete room to fail (armed at t=10,
            // it gives up by t=20; a few drives land past that).
            for (int i = 0; i < 11; ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) {
                }
                while (h.tc.poll_event()) {
                }
            }

            // Absolute-time boundary checks: t is now ~21. Drive to the
            // requested horizon; closure must follow the TRUTHFUL expiry
            // (10 + grant), never the stale 600.
            for (int i = 0; i < drive_past.count(); ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) {
                }
                while (h.tc.poll_event()) {
                }
            }
            CHECK(h.tc.closed() == expect_closed);
        };

        // Short grant (truthful expiry t=70): closed there, not held to 600.
        run(60, std::chrono::seconds(60), true);
        // Long grant (truthful expiry t=1010): still live at t=601 -- past
        // the STALE 600 deadline where the old code closed -- and closed
        // by t=1010. Both directions independently sensitive.
        run(1000, std::chrono::seconds(580), false);
        run(1000, std::chrono::seconds(989), true);
    }

    // P3-2 (v0.10.0 review): a REJECTED application command must not resume
    // maintenance -- only an accepted operation changes policy.
    TEST_CASE("a rejected command does not resume suspended maintenance") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);
        const auto peer = TransportAddress::ipv4({203, 0, 113, 11}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto cp = h.drain_one();
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();

        // Allocate while Deleting: rejected (invalid state), no request sent.
        const auto rej = h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate));
        CHECK(!rej);
        CHECK(!h.tc.poll_write().has_value());

        // The pending permission succeeds; the Delete then fails. The
        // rejected Allocate must not have cleared the latch: no automatic
        // permission maintenance may follow.
        h.deliver(sign(make_createperm_success(turn_txn_of(to_span(cp.bytes)))));
        (void)h.poll_event();  // PermissionOk
        h.advance(std::chrono::seconds(11));
        (void)h.poll_event();  // Delete Error
        bool any_out = false;
        for (int i = 0; i < 610; ++i) {
            h.advance(std::chrono::seconds(1));
            while (h.tc.poll_write()) any_out = true;
            while (h.tc.poll_event()) {
            }
        }
        CHECK(!any_out);
    }

    // P3-2 (v0.12.0 review): resume authorization is per ENTRY. Permission
    // A's explicit resume must not re-enable permission B's old pending
    // work at a different peer address.
    TEST_CASE("one permission's resume does not re-arm another permission's outcome") {
        const auto peer_a = TransportAddress::ipv4({203, 0, 113, 20}, 4000);
        const auto peer_b = TransportAddress::ipv4({203, 0, 113, 21}, 4000);
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);
        // Install both permissions.
        for (auto peer : {peer_a, peer_b}) {
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp = h.drain_one();
            h.deliver(sign(make_createperm_success(turn_txn_of(to_span(cp.bytes)))));
            (void)h.poll_event();
        }
        // Old B request armed at t=0 (kept alive by a 438 at t=9).
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_b));
        const auto cb = h.drain_one();
        h.advance(std::chrono::seconds(2));
        h.send(make_cmd(TurnClientCmd::Kind::Delete));  // armed at 2, dies ~12
        (void)h.drain_one();
        h.advance(std::chrono::seconds(7));  // t=9
        while (h.tc.poll_write()) {
        }
        h.deliver(sign(make_error(turn_txn_of(to_span(cb.bytes)), kMethodCreatePermission, 438,
                                  "Stale Nonce", "example.org", "nonce-6")));
        const auto cb2 = h.drain_one();      // the re-armed B request (dies ~19)
        h.advance(std::chrono::seconds(4));  // t=13: Delete failed at 12
        (void)h.poll_event();                // Delete Error
        // Explicit resume of permission A ONLY (drain the reissue's queued
        // retransmissions first, or the capture picks one of them).
        while (h.tc.poll_write()) {
        }
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_a));
        const auto ca = h.drain_one();
        h.deliver(sign(make_createperm_success(turn_txn_of(to_span(ca.bytes)))));
        (void)h.poll_event();  // PermissionOk (A's maintenance live)
        // The old B success arrives at t=13 -- against the REISSUED
        // transaction (the 438 retired the original id, so answering the
        // pre-438 id was ignored): truthful PermissionOk, no B re-arm.
        h.deliver(sign(make_createperm_success(turn_txn_of(to_span(cb2.bytes)))));
        const auto b_event = h.poll_event();
        REQUIRE(b_event.has_value());  // the claimed B success is real
        CHECK(b_event->kind == TurnClientEvent::Kind::PermissionOk);
        CHECK(b_event->peer == peer_b);
        bool b_request = false;
        for (int i = 0; i < 610; ++i) {
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                if (m.value().method == kMethodCreatePermission) {
                    // Distinguish B from A: the request's XOR-PEER-ADDRESS.
                    for (const auto& a : m.value().attrs) {
                        if (a.type == kAttrXorPeerAddress) {
                            if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) {
                                b_request |= v->addr.ip == peer_b.ip;
                            }
                        }
                    }
                }
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(!b_request);  // A's resume armed no B maintenance

        // ... and the TIMEOUT variant, against an INSTALLED permission (the
        // give-up retry re-arm path only fires for an existing map entry):
        // B is installed successfully first, then its pending refresh
        // crosses the Delete and A's resume and is left unanswered.
        {
            const auto peer_a2 = TransportAddress::ipv4({203, 0, 113, 22}, 4000);
            const auto peer_b2 = TransportAddress::ipv4({203, 0, 113, 23}, 4000);
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp2{};
            rp2.max_total_time = std::chrono::seconds(10);
            Harness h2{rp2};
            allocate_ok(h2, 600);
            // Install B (the entry the give-up path needs).
            h2.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_b2));
            const auto cinst = h2.drain_one();
            h2.deliver(sign(make_createperm_success(turn_txn_of(to_span(cinst.bytes)))));
            const auto inst_ev = h2.poll_event();
            REQUIRE(inst_ev.has_value());
            CHECK(inst_ev->kind == TurnClientEvent::Kind::PermissionOk);
            // The pending B refresh (armed pre-Delete).
            h2.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_b2));
            const auto cbt = h2.drain_one();
            h2.advance(std::chrono::seconds(2));
            h2.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h2.drain_one();
            h2.advance(std::chrono::seconds(7));
            while (h2.tc.poll_write()) {
            }
            h2.deliver(sign(make_error(turn_txn_of(to_span(cbt.bytes)), kMethodCreatePermission,
                                       438, "Stale Nonce", "example.org", "nonce-8")));
            (void)h2.drain_one();                 // the reissued B request -- unanswered
            h2.advance(std::chrono::seconds(4));  // t=13: Delete failed
            (void)h2.poll_event();
            while (h2.tc.poll_write()) {
            }
            // (queued drain before A's resume -- the recurring discipline)
            h2.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_a2));
            const auto ca2 = h2.drain_one();
            h2.deliver(sign(make_createperm_success(turn_txn_of(to_span(ca2.bytes)))));
            (void)h2.poll_event();  // PermissionOk (A only)
            // t=21: past the B reissue's give-up (~19). REQUIRE B's
            // PermissionError before the silence check, and drain the
            // retransmissions.
            bool saw_b_error = false;
            for (int i = 0; i < 8; ++i) {
                h2.advance(std::chrono::seconds(1));
                while (h2.tc.poll_write()) {
                }
                while (auto ev = h2.tc.poll_event()) {
                    saw_b_error |= ev->kind == TurnClientEvent::Kind::PermissionError;
                }
            }
            REQUIRE(saw_b_error);
            bool b_retry = false;
            for (int i = 0; i < 610; ++i) {
                h2.advance(std::chrono::seconds(1));
                while (auto o = h2.tc.poll_write()) {
                    auto m = byoio::turn::decode(to_span(o->bytes));
                    REQUIRE(m);
                    if (m.value().method != kMethodCreatePermission) continue;
                    for (const auto& a : m.value().attrs) {
                        if (a.type == kAttrXorPeerAddress) {
                            if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) {
                                b_retry |= v->addr.ip == peer_b2.ip;
                            }
                        }
                    }
                }
                while (h2.tc.poll_event()) {
                }
            }
            CHECK(!b_retry);
        }
    }

    // P3-1 (v0.12.0 review): a SECOND Delete revokes resume
    // Delete revokes resume authorizations issued after the first. A request resumed after Delete 1
    // but still pending when Delete 2 begins must not re-enable maintenance after Delete 2 fails.
    // One representative kind here (allocation); the per-kind cycles below cover the others.
    TEST_CASE("a second Delete revokes earlier resume authorizations") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);

        // Delete 1 fails.
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();
        h.advance(std::chrono::seconds(11));
        (void)h.poll_event();  // Delete Error

        // Accepted resume after Delete 1: the Refresh is issued at t=11
        // and kept pending past Delete 2's give-up by a 438 reissue.
        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto rf = h.drain_one();  // armed under generation 1
        h.advance(std::chrono::seconds(2));
        h.send(make_cmd(TurnClientCmd::Kind::Delete));  // Delete 2, dies ~23
        (void)h.drain_one();
        h.advance(std::chrono::seconds(5));  // t=18
        while (h.tc.poll_write()) {
        }  // discard queued retransmissions
        h.deliver(sign(make_error(turn_txn_of(to_span(rf.bytes)), kMethodRefresh, 438,
                                  "Stale Nonce", "example.org", "nonce-7")));
        const auto rf2 = h.drain_one();      // re-armed (dies ~28)
        h.advance(std::chrono::seconds(6));  // t=24: Delete 2 failed at 23
        (void)h.poll_event();                // Delete Error

        // The old Refresh's success NOW arrives (still pending): its
        // outcome is reported but its authorization was revoked by
        // Delete 2 -- no re-arm.
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = turn_txn_of(to_span(rf2.bytes));
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        (void)h.poll_event();  // AllocationRefreshed (truthful, no re-arm)
        while (h.tc.poll_write()) {
        }  // drain the reissue phase's queued retransmissions
        bool any_out = false;
        for (int i = 0; i < 610; ++i) {
            h.advance(std::chrono::seconds(1));
            while (h.tc.poll_write()) any_out = true;
            while (h.tc.poll_event()) {
            }
        }
        CHECK(!any_out);
    }

    // P3-1 (v0.11.0 review): a resource's accepted resume must not
    // globally re-enable UNRELATED pending outcomes. The old request is
    // kept alive past the Delete's give-up by a 438 stale-nonce reissue
    // (which re-arms its retransmission window), so its success/give-up
    // lands after the OTHER resource's explicit resume.
    TEST_CASE("one resource's resume does not re-arm another's pending outcome") {
        const auto peer = TransportAddress::ipv4({203, 0, 113, 13}, 4000);
        const auto refresh_success = [](TxnId txn) {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = txn;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
            return unwrap(byoio::turn::encode(m));
        };

        // (a) old permission SUCCESS after an accepted allocation resume.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp = h.drain_one();
            h.advance(std::chrono::seconds(2));
            h.send(make_cmd(TurnClientCmd::Kind::Delete));  // armed at 2, dies ~12
            (void)h.drain_one();
            // A 438 at t=9 re-arms the permission's window past the
            // Delete's give-up (dies ~19, Delete ~12).
            h.advance(std::chrono::seconds(7));
            while (h.tc.poll_write()) {
            }  // discard queued Delete retransmissions
            h.deliver(sign(make_error(turn_txn_of(to_span(cp.bytes)), kMethodCreatePermission, 438,
                                      "Stale Nonce", "example.org", "nonce-2")));
            const auto reissued = h.drain_one();  // the re-armed request
            h.advance(std::chrono::seconds(4));   // t=13: Delete failed at 12
            (void)h.poll_event();                 // Delete Error
            // Explicit ALLOCATION resume at t=13.
            h.send(make_cmd(TurnClientCmd::Kind::Refresh));
            const auto rf = h.drain_one();
            h.deliver(sign(refresh_success(turn_txn_of(to_span(rf.bytes)))));
            (void)h.poll_event();  // AllocationRefreshed
            // The old permission's success arrives at t=13 (still pending:
            // re-armed at 9, window to 19).
            h.deliver(sign(make_createperm_success(turn_txn_of(to_span(reissued.bytes)))));
            const auto pok = h.poll_event();
            CHECK(pok.has_value());  // PermissionOk reported truthfully
            bool perm_request = false;
            for (int i = 0; i < 610; ++i) {
                h.advance(std::chrono::seconds(1));
                while (auto o = h.tc.poll_write()) {
                    auto m = byoio::turn::decode(to_span(o->bytes));
                    REQUIRE(m);
                    perm_request |= m.value().method == kMethodCreatePermission;
                }
                while (h.tc.poll_event()) {
                }
            }
            CHECK(!perm_request);  // permission maintenance never resumed
        }

        // (b) reverse direction: an accepted PERMISSION resume must not
        // re-arm an old allocation Refresh success (kept alive by a 438).
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::Refresh));
            const auto rf = h.drain_one();
            h.advance(std::chrono::seconds(2));
            h.send(make_cmd(TurnClientCmd::Kind::Delete));  // armed at 2, dies ~12
            (void)h.drain_one();
            h.advance(std::chrono::seconds(7));  // t=9
            while (h.tc.poll_write()) {
            }  // discard queued retransmissions
            h.deliver(sign(make_error(turn_txn_of(to_span(rf.bytes)), kMethodRefresh, 438,
                                      "Stale Nonce", "example.org", "nonce-3")));
            const auto rf2 = h.drain_one();      // re-armed Refresh (dies ~19)
            h.advance(std::chrono::seconds(4));  // t=13: Delete failed at 12
            (void)h.poll_event();                // Delete Error
            // Explicit PERMISSION resume.
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp2 = h.drain_one();
            h.deliver(sign(make_createperm_success(turn_txn_of(to_span(cp2.bytes)))));
            (void)h.poll_event();  // PermissionOk
            // The old Refresh's success: truthful outcome, no re-arm.
            h.deliver(sign(refresh_success(turn_txn_of(to_span(rf2.bytes)))));
            (void)h.poll_event();  // AllocationRefreshed
            bool alloc_request = false;
            for (int i = 0; i < 610; ++i) {
                h.advance(std::chrono::seconds(1));
                while (auto o = h.tc.poll_write()) {
                    auto m = byoio::turn::decode(to_span(o->bytes));
                    REQUIRE(m);
                    alloc_request |= m.value().method == kMethodRefresh;
                }
                while (h.tc.poll_event()) {
                }
            }
            CHECK(!alloc_request);
        }

        // ... and the TIMEOUT outcome, against an INSTALLED permission (the
        // give-up re-arm path can only fire for a permission that exists in
        // the map): the old reissued refresh gives up AFTER the allocation
        // resume; its retry re-arm must stay refused.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            // Install the permission at t=0 (refresh_at 240, expiry 300).
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp0 = h.drain_one();
            h.deliver(sign(make_createperm_success(turn_txn_of(to_span(cp0.bytes)))));
            (void)h.poll_event();  // PermissionOk

            // Manual re-refresh at t=100 (armed pre-Delete).
            h.advance(std::chrono::seconds(100));
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp = h.drain_one();
            h.advance(std::chrono::seconds(2));
            h.send(make_cmd(TurnClientCmd::Kind::Delete));  // armed at 102, dies ~112
            (void)h.drain_one();
            // 438 at t=105 re-arms the permission window past the Delete's
            // give-up (dies ~115).
            h.advance(std::chrono::seconds(3));
            while (h.tc.poll_write()) {
            }  // discard queued retransmissions
            h.deliver(sign(make_error(turn_txn_of(to_span(cp.bytes)), kMethodCreatePermission, 438,
                                      "Stale Nonce", "example.org", "nonce-5")));
            (void)h.drain_one();                 // the re-armed request
            h.advance(std::chrono::seconds(7));  // t=112: Delete failed
            (void)h.poll_event();                // Delete Error
            // Explicit ALLOCATION resume at t=112 (accepted + success).
            while (h.tc.poll_write()) {
            }
            h.send(make_cmd(TurnClientCmd::Kind::Refresh));
            const auto rf = h.drain_one();
            h.deliver(sign(refresh_success(turn_txn_of(to_span(rf.bytes)))));
            (void)h.poll_event();  // AllocationRefreshed
            // t=116: past the permission's give-up (~115); drain its
            // retransmissions and the PermissionError quietly.
            for (int i = 0; i < 4; ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) {
                }
                while (h.tc.poll_event()) {
                }
            }
            // The give-up retry re-arm was refused: no NEW CreatePermission
            // may appear (the installed entry's own refresh_at was cleared
            // by the Delete).
            bool perm_request = false;
            for (int i = 0; i < 600; ++i) {
                h.advance(std::chrono::seconds(1));
                while (auto o = h.tc.poll_write()) {
                    auto m = byoio::turn::decode(to_span(o->bytes));
                    REQUIRE(m);
                    perm_request |= m.value().method == kMethodCreatePermission;
                }
                while (h.tc.poll_event()) {
                }
            }
            CHECK(!perm_request);
        }
    }

    // P3-3 (v0.10.0 review): resume is resource-local. After a failed
    // Delete, an accepted explicit Refresh restores ALLOCATION maintenance
    // only -- the still-live permission's cleared refresh timer is NOT
    // resurrected and needs its own explicit command.
    TEST_CASE("explicit resume is resource-local after a failed Delete") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);
        const auto peer = TransportAddress::ipv4({203, 0, 113, 12}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto cp = h.drain_one();
        h.deliver(sign(make_createperm_success(turn_txn_of(to_span(cp.bytes)))));
        (void)h.poll_event();  // PermissionOk (refresh at +240, expiry +300)

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();
        h.advance(std::chrono::seconds(11));  // Delete fails
        (void)h.poll_event();

        // Explicit allocation resume: Refresh accepted + success.
        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto rf = h.drain_one();
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = turn_txn_of(to_span(rf.bytes));
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        (void)h.poll_event();  // AllocationRefreshed

        // Drive through the permission's original refresh deadline and its
        // expiry: the permission gets NO automatic maintenance (it expires),
        // while the allocation's resumed refresh REQUEST fires at its new
        // deadline (unanswered -- the request itself is the evidence).
        bool alloc_refresh_request = false, perm_request = false;
        for (int i = 0; i < 560; ++i) {
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                perm_request |= m.value().method == kMethodCreatePermission;
                alloc_refresh_request |= m.value().method == kMethodRefresh;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(alloc_refresh_request);  // allocation maintenance resumed
        CHECK(!perm_request);          // permission maintenance stayed suspended

        // ... and its own explicit command resumes the permission.
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto cp2 = h.drain_one();
        h.deliver(sign(make_createperm_success(turn_txn_of(to_span(cp2.bytes)))));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::PermissionOk);
    }

    // P2-3 (v0.9.0 review): the documented resume path -- an
    // application-issued request clears the suspension latch.
    TEST_CASE("an application-issued Refresh resumes suspended maintenance") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();
        h.advance(std::chrono::seconds(11));  // Delete times out
        (void)h.poll_event();                 // Error: delete failed

        bool any_out = false;
        for (int i = 0; i < 30 && !any_out; ++i) {
            h.advance(std::chrono::seconds(1));
            while (h.tc.poll_write()) any_out = true;
            while (h.tc.poll_event()) {
            }
        }
        CHECK(!any_out);  // suspension holds

        // The application explicitly resumes maintenance: the Refresh
        // succeeds and automatic refresh is armed again.
        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto rf = h.drain_one();
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = turn_txn_of(to_span(rf.bytes));
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationRefreshed);
        bool resumed = false;
        for (int i = 0; i < 560 && !resumed; ++i) {  // the new 540 s deadline
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                resumed |= m.value().method == kMethodRefresh;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(resumed);
    }

    // P3-12 (v0.7.0 review): a timed-out Delete must not arm an allocation
    // refresh -- that silently started extending an allocation the caller
    // asked to close.
    TEST_CASE("a timed-out Delete arms no allocation refresh") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();
        h.advance(std::chrono::seconds(11));  // Delete times out
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);

        // No maintenance wake-up, through and past the refresh deadline the
        // original Allocate armed (540 s for a 600 s lifetime): a failed
        // delete must not silently start extending the allocation.
        bool any_out = false;
        for (int i = 0; i < 560; ++i) {
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                any_out = true;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(!any_out);
    }

    TEST_CASE("Delete (Refresh LIFETIME=0) emits AllocationClosed") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = txn2;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{0}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
    }

    // RFC 8656 §8.1: "If the client wishes to immediately delete an existing
    // allocation, it includes a LIFETIME attribute with a value of zero. All
    // other forms of the request refresh the allocation." A Refresh command
    // with that lifetime sends the request the Delete command sends, and the
    // client takes it as one.
    TEST_CASE("A Refresh command with a lifetime of zero is taken as the Delete command") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Refresh, {}, 0, {}, 0));
        const auto request = h.drain_one();
        const auto decoded = byoio::turn::decode(to_span(request.bytes));
        REQUIRE(decoded);
        CHECK(decoded.value().method == kMethodRefresh);
        CHECK(lifetime_in(decoded.value()) == std::optional<std::uint32_t>{0});
        CHECK(!h.tc.poll_write().has_value());
        // Deleting, as for the Delete command: not allocated and not closed,
        // and no address to send to.
        CHECK(!h.tc.allocated());
        CHECK(!h.tc.closed());
        CHECK(!h.tc.relayed_address().has_value());

        // No second command is taken while the deletion is pending: not a
        // Delete, not a Refresh, not a Send.
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Delete)).has_value());
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Refresh)).has_value());
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Refresh, {}, 0, {}, 0)).has_value());
        CHECK(
            !h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendTo, peer, 0, Bytes{std::byte{1}}))
                 .has_value());
        CHECK(!h.tc.poll_write().has_value());
    }

    // The success of a deletion closes the allocation whatever LIFETIME it
    // carries, as the Delete command's does: the application asked for the
    // allocation to go, and the server said yes. It closes on the response,
    // with no renewal reported and no timer tick needed.
    TEST_CASE(
        "A Refresh command with a lifetime of zero: its success closes the allocation at once") {
        std::optional<std::uint32_t> granted = 0;
        SUBCASE("with LIFETIME zero") {}
        SUBCASE("with no LIFETIME") {
            granted = std::nullopt;
        }
        SUBCASE("with LIFETIME 600") {
            granted = 600;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Refresh, {}, 0, {}, 0));
        const auto txn = turn_txn_of(to_span(h.drain_one().bytes));
        h.deliver(sign(refresh_success(txn, granted)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        // Nothing else is reported, nothing is armed or left to send, and
        // nothing more is taken.
        CHECK(!h.poll_event().has_value());
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(!h.tc.poll_write().has_value());
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        CHECK(
            !h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendTo, peer, 0, Bytes{std::byte{1}}))
                 .has_value());
    }

    // RFC 8656 §8.3: a 437 answering a request to delete the allocation means
    // "the allocation no longer exists and it should consider its request as
    // having effectively succeeded".
    TEST_CASE("A Refresh command with a lifetime of zero, answered 437: AllocationClosed") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Refresh, {}, 0, {}, 0));
        const auto txn = turn_txn_of(to_span(h.drain_one().bytes));
        h.deliver(sign(make_error(txn, kMethodRefresh, 437, "Allocation Mismatch")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(ev->error.code == 437);
        CHECK(!h.poll_event().has_value());
        CHECK(h.tc.closed());
    }

    // A deletion that fails leaves the allocation with its maintenance
    // suspended, as a failed Delete does: the application asked for the
    // allocation to go, and nothing is refreshed until it says otherwise. The
    // allocation ends with the grant it had.
    TEST_CASE(
        "A Refresh command with a lifetime of zero that fails leaves the allocation, not "
        "refreshed") {
        bool by_error = true;
        SUBCASE("answered by an error") {}
        SUBCASE("timing out") {
            by_error = false;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Refresh, {}, 0, {}, 0));
        const auto txn = turn_txn_of(to_span(h.drain_one().bytes));
        if (by_error) h.deliver(sign(make_error(txn, kMethodRefresh, 400, "Bad Request")));
        if (!by_error) h.advance(std::chrono::seconds(11));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.code == (by_error ? 400 : 0));
        CHECK(!h.poll_event().has_value());
        CHECK(h.tc.allocated());
        CHECK(h.tc.relayed_address().has_value());

        // Through the second, 540, at which the grant would have been
        // refreshed, and past the grant's end: no request goes out, and the
        // one event is the grant ending.
        bool any_out = false;
        std::vector<TurnClientEvent::Kind> events;
        for (int i = 0; i < 620; ++i) {
            h.advance(std::chrono::seconds(1));
            while (h.tc.poll_write()) any_out = true;
            while (const auto later = h.tc.poll_event()) events.push_back(later->kind);
        }
        CHECK(!any_out);
        REQUIRE(events.size() == 1);
        CHECK(events[0] == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
    }

    // RFC 8656 §8.1: "All other forms of the request refresh the allocation."
    TEST_CASE("A Refresh command with no lifetime, or one more than zero, is a refresh") {
        std::optional<std::uint32_t> lifetime;
        SUBCASE("no lifetime") {}
        SUBCASE("300 seconds") {
            lifetime = 300;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Refresh, {}, 0, {}, lifetime));
        const auto request = h.drain_one();
        const auto decoded = byoio::turn::decode(to_span(request.bytes));
        REQUIRE(decoded);
        CHECK(lifetime_in(decoded.value()) == lifetime);
        // Allocated while the request is pending, and the grant reported.
        CHECK(h.tc.allocated());
        CHECK(h.tc.relayed_address().has_value());
        const auto txn = turn_txn_of(to_span(request.bytes));
        h.deliver(sign(refresh_success(txn, 300)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationRefreshed);
        CHECK(ev->lifetime == 300);
        CHECK(h.tc.allocated());
    }

    // RFC 8656 §8.3: "If the client receives a 437 ... error response to a
    // request to delete the allocation, then the allocation no longer exists
    // and it should consider its request as having effectively succeeded."
    // Regression: 437 used to fall into the generic error branch, wedging the
    // client in Deleting forever (this is the *expected* reply to a
    // retransmitted delete once the allocation expired, §8.2).
    TEST_CASE("Delete answered by 437 emits AllocationClosed, not a wedge") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_error(txn2, kMethodRefresh, 437, "Allocation Mismatch")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
    }

    // RFC 8656 §5: "A client receiving a 437 error response to a request
    // other than Allocate MUST assume the allocation no longer exists."
    TEST_CASE("437 on a non-delete Refresh closes the allocation") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_error(txn2, kMethodRefresh, 437, "Allocation Mismatch")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.code == 437);
        CHECK(h.tc.closed());
    }

    // Regression: start_delete() used to have no state guard, unlike every
    // other start_*; from Idle it burned a round-trip on a nonexistent
    // allocation and then got wedged by the 437 reply.
    TEST_CASE("Delete while not allocated is rejected with no outbound") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto r = h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Delete));
        REQUIRE(!r.has_value());
        CHECK(!h.tc.poll_write().has_value());
    }

    // An ordinary Refresh answered with LIFETIME zero while a Delete is in
    // flight says the allocation is over, and the Delete reports the end by
    // its own outcome, whichever order a timer and the reply come in. Closed
    // by the tick at the deadline -- which cancelled the Delete, whose later
    // success, 400 or 437 then had no event to report -- the application was
    // told the allocation closed, and never whether its Delete was answered.
    // The grant here is 20 s, so the deadline falls with the Delete in
    // flight; and nothing retransmits, a request having one deadline 30 s
    // after it was sent, so the allocation's deadline would be the first
    // wake-up the client named, were it still one.
    TEST_CASE(
        "A Refresh granted no lifetime while a Delete is in flight: no tick ends the allocation "
        "before the Delete's reply") {
        std::uint16_t code = 0;
        SUBCASE("the Delete's success closes the allocation") {}
        SUBCASE("its 437 closes the allocation") {
            code = 437;
        }
        SUBCASE("its 400 closes it after the Error") {
            code = 400;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.rto = Seconds{1};
        rp.max_retrans = 0;
        rp.final_wait_multiplier = 30.0;
        Harness h{rp};
        const auto deleting = gone_with_delete_in_flight(h, 20);
        // The one wake-up is the Delete's own, 30 s after it was sent, and
        // not the allocation's deadline at 20 s.
        CHECK(h.tc.poll_timeout() == std::optional<TimePoint>{TimePoint{} + Seconds{30}});
        // A tick a second, through the deadline: nothing is said or sent, the
        // allocation is neither closed nor allocated, and every wake-up is
        // still ahead.
        for (int second = 1; second <= 21; ++second) {
            h.advance(Seconds{1});
            INFO("at second " << second);
            CHECK(!h.tc.poll_event().has_value());
            CHECK(!h.tc.poll_write().has_value());
            check_still_deleting(h);
            const auto wake = h.tc.poll_timeout();
            REQUIRE(wake.has_value());
            CHECK(*wake > TurnClientTestAccess::get_now());
        }
        // The Delete's reply at 21 s: the clock is set first, as the README's
        // contract asks of every input.
        deliver_at(
            h, TimePoint{} + Seconds{21},
            sign(code == 0 ? refresh_success(deleting, 0)
                           : make_error(deleting, kMethodRefresh, code,
                                        code == 437 ? "Allocation Mismatch" : "Bad Request")));
        if (code == 400) {
            const auto failed = next_event(h);
            CHECK(failed.kind == TurnClientEvent::Kind::Error);
            CHECK(failed.error.code == 400);
            check_closed_gone(h);
            return;
        }
        const auto ev = one_event(h);
        CHECK(ev.kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(ev.error.code == code);
        if (code == 437) {
            CHECK(ev.error.message ==
                  std::optional<std::string>{"allocation gone (delete complete)"});
        } else {
            CHECK(ev.error.category == ErrorCategory::Ok);
        }
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(send_refused(h));
    }

    // The loop the README documents, on an allocation the server said was
    // over while a Delete was in flight: each wake-up the client names is
    // driven at its own instant. The grant's deadline passes meanwhile; it
    // is no wake-up, and nothing is closed or sent before the Delete's own
    // outcome -- its reply, or its giving up.
    TEST_CASE(
        "The documented loop on an allocation a Refresh was granted no lifetime for with a Delete "
        "in flight") {
        bool answered = true;
        SUBCASE("the Delete is answered once the deadline has passed") {}
        SUBCASE("the Delete is never answered and gives up") {
            answered = false;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.rto = Seconds{1};
        rp.max_retrans = 0;
        rp.final_wait_multiplier = 30.0;
        Harness h{rp};
        const auto deleting = gone_with_delete_in_flight(h, 20);
        // Nothing asks to be driven before the Delete's deadline, at 30 s:
        // in particular not the allocation's own, at 20 s.
        const auto run = run_documented_loop(h, TimePoint{} + Seconds{21});
        CHECK(run.drives == 0);
        CHECK(run.events.empty());
        CHECK(!run.spun);
        check_still_deleting(h);
        if (answered) {
            deliver_at(h, TimePoint{} + Seconds{21}, sign(refresh_success(deleting, 0)));
            const auto ev = one_event(h);
            CHECK(ev.kind == TurnClientEvent::Kind::AllocationClosed);
            CHECK(ev.error.category == ErrorCategory::Ok);
            CHECK(h.tc.closed());
        } else {
            const auto rest = run_documented_loop(h, TimePoint{} + Seconds{36});
            // Driven once, at the Delete's deadline, and there it gave up.
            CHECK(rest.drives == 1);
            CHECK(!rest.spun);
            REQUIRE(rest.events.size() == 2);
            CHECK(rest.events[0].kind == TurnClientEvent::Kind::Error);
            CHECK(rest.events[0].error.category == ErrorCategory::Transaction);
            CHECK(rest.events[0].error.code == 0);
            CHECK(rest.events[0].error.message == std::optional<std::string>{"request timeout"});
            check_gone_closed_event(rest.events[1]);
            CHECK(h.tc.closed());
        }
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(send_refused(h));
    }

    // Two ordinary Refreshes pending when a Delete starts, and the first
    // answered with LIFETIME zero: the server has said the allocation is
    // over, and a grant to the second does not bring it back, whether it
    // comes before the Delete's reply or after its failure. Applied, it
    // reported AllocationRefreshed and left the allocation alive for the
    // grant, past the Delete's own failure.
    TEST_CASE(
        "A grant to another Refresh does not revive an allocation a Refresh was granted no "
        "lifetime for") {
        bool before = true;
        SUBCASE("the grant comes before the Delete's reply") {}
        SUBCASE("the grant comes after the Delete failed") {
            before = false;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        const auto first = sent(h, TurnClientCmd::Kind::Refresh);
        const auto second = sent(h, TurnClientCmd::Kind::Refresh);
        const auto deleting = sent(h, TurnClientCmd::Kind::Delete);
        zero_said(h, first);
        if (before) {
            h.deliver(sign(refresh_success(second, 600)));
            const auto ev = one_event(h);
            CHECK(ev.kind == TurnClientEvent::Kind::Error);
            CHECK(ev.error.category == ErrorCategory::Transaction);
            CHECK(ev.error.code == 0);
            CHECK(ev.error.message ==
                  std::optional<std::string>{
                      "Refresh success not applied: the allocation was granted no lifetime"});
            check_still_deleting(h);
        }
        h.deliver(sign(make_error(deleting, kMethodRefresh, 400, "Bad Request")));
        const auto failed = next_event(h);
        CHECK(failed.kind == TurnClientEvent::Kind::Error);
        CHECK(failed.error.code == 400);
        check_closed_gone(h);
        if (!before) {
            // The grant is for no transaction of the client's now.
            h.deliver(sign(refresh_success(second, 600)));
            CHECK(!h.tc.poll_event().has_value());
        }
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(send_refused(h));
    }

    // The Delete's own failure, with the allocation gone: reported, and the
    // allocation closed after the Error that says so -- by every path a
    // Delete can fail by. Each returned the client to Allocated, where a
    // Send was taken and a later grant revived the allocation.
    TEST_CASE("A Delete that fails with the allocation gone closes it after its Error") {
        enum class How { Alternate, Challenge, Timeout, Integrity };
        How how = How::Alternate;
        SUBCASE("answered 300 and naming an alternate server") {}
        SUBCASE("answered by a 401 for the realm it was signed with") {
            how = How::Challenge;
        }
        SUBCASE("giving up unanswered") {
            how = How::Timeout;
        }
        SUBCASE("answered failing the integrity check on a reliable transport") {
            how = How::Integrity;
        }
        ErrorCategory category = ErrorCategory::Transaction;
        std::uint16_t code = 0;
        const char* message = "request timeout";
        const auto alternate = TransportAddress::ipv4({198, 51, 100, 2}, 3478);
        switch (how) {
            case How::Alternate:
                code = 300;
                message = "Try Alternate";
                break;
            case How::Challenge:
                category = ErrorCategory::Auth;
                code = 401;
                message = "invalid or repeated authentication challenge";
                break;
            case How::Timeout:
                break;
            case How::Integrity:
                category = ErrorCategory::Auth;
                message = "response integrity violated";
                break;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = Seconds{10};
        Harness h = how == How::Integrity ? Harness{ReliableTransport{Seconds{1}}} : Harness{rp};
        const auto deleting = gone_with_delete_in_flight(h, 600);
        switch (how) {
            case How::Alternate:
                h.deliver(sign(make_alternate(kMethodRefresh, deleting, alternate)));
                break;
            case How::Challenge:
                // Challenges may be unsigned (RFC 8489 §9.2.4), and this one
                // repeats the realm and the nonce the Delete was signed with.
                h.deliver(make_error(deleting, kMethodRefresh, 401, "Unauthenticated",
                                     "example.org", "nonce123"));
                break;
            case How::Timeout:
                h.advance(Seconds{11});
                break;
            case How::Integrity:
                // A signed request's success, unsigned.
                h.deliver(refresh_success(deleting, 0));
                break;
        }
        const auto failed = next_event(h);
        CHECK(failed.kind == TurnClientEvent::Kind::Error);
        CHECK(failed.error.category == category);
        CHECK(failed.error.code == code);
        CHECK(failed.error.message == std::optional<std::string>{message});
        // The retransmissions of a request that gave up are not left unsent.
        h.drain_outbound();
        check_closed_gone(h);
        if (how == How::Alternate) {
            CHECK(h.tc.alternate_server() == std::optional<TransportAddress>{alternate});
        }
    }

    // RFC 8656 §5: "A client receiving a 437 error response to a request
    // other than Allocate MUST assume the allocation no longer exists." A
    // request other than the Delete, answered 437 while the Delete is in
    // flight, fails by it, and the allocation is gone from then on: the
    // Delete reports the end by its own outcome, whichever it is. Read as
    // the Delete's, whichever request it answered, the 437 reported the
    // Delete complete with that request's peer, cancelled the Delete, and
    // the Delete's own reply then had no event to report.
    TEST_CASE(
        "A 437 answering a CreatePermission while the Delete is in flight fails the permission and "
        "leaves the end to the Delete") {
        enum class Outcome { Success, Mismatch, Failure, Timeout };
        Outcome outcome = Outcome::Success;
        SUBCASE("the Delete's success closes the allocation") {}
        SUBCASE("the Delete's own 437 closes the allocation") {
            outcome = Outcome::Mismatch;
        }
        SUBCASE("a failed Delete: the allocation closes after its Error") {
            outcome = Outcome::Failure;
        }
        SUBCASE("the Delete gives up: the allocation closes after its Error") {
            outcome = Outcome::Timeout;
        }
        Harness h{give_up_at_30s()};
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        const auto [permission, deleting] = permission_and_delete(h, peer);
        h.deliver(mismatch(permission, kMethodCreatePermission));
        // One event, the permission's own failure with its peer on it, and
        // the client is neither closed nor allocated.
        const auto said = all_events(h);
        REQUIRE(said.size() == 1);
        // By a PermissionError, as every failure of a CreatePermission is.
        CHECK(said[0].kind == TurnClientEvent::Kind::PermissionError);
        CHECK(said[0].peer == peer);
        CHECK(said[0].error.category == ErrorCategory::Transaction);
        CHECK(said[0].error.code == 437);
        CHECK(said[0].error.message == std::optional<std::string>{"Allocation Mismatch"});
        check_still_deleting(h);
        // The Delete is the one request still pending: its give-up is the one
        // wake-up, and a tick says and sends nothing.
        const auto give_up = TimePoint{} + Seconds{30};
        CHECK(h.tc.poll_timeout() == std::optional<TimePoint>{give_up});
        h.advance(Seconds{1});
        CHECK(!h.tc.poll_event().has_value());
        CHECK(!h.tc.poll_write().has_value());
        check_still_deleting(h);
        CHECK(h.tc.poll_timeout() == std::optional<TimePoint>{give_up});

        // The clock is at the first second. The Delete's outcome, at the
        // second or at its give-up.
        const auto at = TimePoint{} + Seconds{2};
        switch (outcome) {
            case Outcome::Success:
                deliver_at(h, at, sign(refresh_success(deleting, 0)));
                break;
            case Outcome::Mismatch:
                deliver_at(h, at, mismatch(deleting, kMethodRefresh));
                break;
            case Outcome::Failure:
                deliver_at(h, at, sign(make_error(deleting, kMethodRefresh, 400, "Bad Request")));
                break;
            case Outcome::Timeout:
                h.advance(Seconds{29});
                break;
        }
        const auto rest = all_events(h);
        if (outcome == Outcome::Failure || outcome == Outcome::Timeout) {
            // The Delete's own failure is reported, and after it the one
            // event that ends the allocation, saying what had said it was
            // gone.
            REQUIRE(rest.size() == 2);
            CHECK(rest[0].kind == TurnClientEvent::Kind::Error);
            CHECK(rest[0].peer == TransportAddress{});
            CHECK(rest[0].error.category == ErrorCategory::Transaction);
            CHECK(rest[0].error.code == (outcome == Outcome::Failure ? 400 : 0));
            CHECK(rest[0].error.message == std::optional<std::string>{outcome == Outcome::Failure
                                                                          ? "Bad Request"
                                                                          : "request timeout"});
            CHECK(rest[1].kind == TurnClientEvent::Kind::AllocationClosed);
            CHECK(rest[1].error.category == ErrorCategory::Transaction);
            CHECK(rest[1].error.code == 0);
            CHECK(rest[1].error.message ==
                  std::optional<std::string>{"allocation gone: a 437 answered another request"});
        } else {
            REQUIRE(rest.size() == 1);
            CHECK(rest[0].kind == TurnClientEvent::Kind::AllocationClosed);
            CHECK(rest[0].error.code == (outcome == Outcome::Mismatch ? 437 : 0));
            if (outcome == Outcome::Mismatch) {
                CHECK(rest[0].error.message ==
                      std::optional<std::string>{"allocation gone (delete complete)"});
            } else {
                CHECK(rest[0].error.category == ErrorCategory::Ok);
            }
        }
        // Exactly one event ends the allocation in the whole run.
        CHECK(closures(said) + closures(rest) == 1);
        // Closed, with nothing armed or left to send: nothing more is taken,
        // and a tick says nothing.
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(send_refused(h));
        h.advance(Seconds{600});
        CHECK(!h.tc.poll_event().has_value());
        CHECK(!h.tc.poll_write().has_value());
        CHECK(h.tc.closed());
    }

    // The same of an ordinary Refresh and of a ChannelBind, answered 437
    // while the Delete is in flight: each fails by it, with what identifies
    // it on the event, and the Delete's success then ends the allocation.
    TEST_CASE(
        "A 437 answering an ordinary Refresh or a ChannelBind while the Delete is in flight fails "
        "that request") {
        bool bound = false;
        SUBCASE("an ordinary Refresh") {}
        SUBCASE("a ChannelBind") {
            bound = true;
        }
        const auto channel = static_cast<std::uint16_t>(bound ? 0x4100 : 0);
        const auto method = static_cast<std::uint16_t>(bound ? kMethodChannelBind : kMethodRefresh);
        Harness h{give_up_at_30s()};
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        TurnClientTestAccess::set_now(TimePoint{});
        allocate_ok(h, 600);
        h.send(make_cmd(bound ? TurnClientCmd::Kind::ChannelBind : TurnClientCmd::Kind::Refresh,
                        peer, channel));
        const auto other = turn_txn_of(to_span(h.drain_one().bytes));
        const auto deleting = sent(h, TurnClientCmd::Kind::Delete);
        h.deliver(mismatch(other, method));
        // One event, the request's own failure, with the channel of a bind
        // on it and the peer of one that names a peer.
        const auto said = all_events(h);
        REQUIRE(said.size() == 1);
        CHECK(said[0].kind == TurnClientEvent::Kind::Error);
        CHECK(said[0].peer == (bound ? peer : TransportAddress{}));
        CHECK(said[0].channel == channel);
        CHECK(said[0].error.category == ErrorCategory::Transaction);
        CHECK(said[0].error.code == 437);
        check_still_deleting(h);
        deliver_at(h, TimePoint{} + Seconds{2}, sign(refresh_success(deleting, 0)));
        const auto rest = all_events(h);
        REQUIRE(rest.size() == 1);
        CHECK(rest[0].kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(rest[0].error.category == ErrorCategory::Ok);
        CHECK(closures(said) + closures(rest) == 1);
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(send_refused(h));
    }

    // The other order: the Delete's own reply comes first and ends the
    // allocation, and a 437 to another request after it is for no
    // transaction of the client's. One closure, whichever order.
    TEST_CASE(
        "The Delete's reply before a 437 to another request: one closure and nothing for the 437") {
        bool answered_437 = false;
        SUBCASE("the Delete's success") {}
        SUBCASE("the Delete's own 437") {
            answered_437 = true;
        }
        Harness h;
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        const auto [permission, deleting] = permission_and_delete(h, peer);
        deliver_at(
            h, TimePoint{} + Seconds{2},
            answered_437 ? mismatch(deleting, kMethodRefresh) : sign(refresh_success(deleting, 0)));
        const auto ended = all_events(h);
        REQUIRE(ended.size() == 1);
        CHECK(ended[0].kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(ended[0].error.code == (answered_437 ? 437 : 0));
        CHECK(h.tc.closed());
        // The 437 is for no transaction of the client's now.
        h.deliver(mismatch(permission, kMethodCreatePermission));
        const auto after = all_events(h);
        CHECK(after.empty());
        CHECK(closures(ended) + closures(after) == 1);
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(send_refused(h));
    }

    // The sequence the v0.24.0 review reported: two Refresh requests, a
    // CreatePermission and a Delete in flight; the first Refresh is granted
    // no lifetime, a tick passes, the second is granted 600 seconds, and
    // then the permission is answered 437. Each reply is said for the
    // request it answered, the allocation waits for its Delete, and the
    // close says what first said it was over: the Refresh granted no
    // lifetime.
    TEST_CASE(
        "After a Refresh is granted no lifetime a 437 to another request leaves the end to the "
        "Delete") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        allocate_ok(h, 600);
        const auto first = sent(h, TurnClientCmd::Kind::Refresh);
        const auto second = sent(h, TurnClientCmd::Kind::Refresh);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto permission = turn_txn_of(to_span(h.drain_one().bytes));
        const auto deleting = sent(h, TurnClientCmd::Kind::Delete);
        zero_said(h, first);
        // A tick, under the default policy: the requests still pending are
        // retransmitted, and nothing is said.
        h.advance(Seconds{1});
        CHECK(!h.tc.poll_event().has_value());
        h.drain_outbound();
        h.deliver(sign(refresh_success(second, 600)));
        const auto granted = one_event(h);
        CHECK(granted.kind == TurnClientEvent::Kind::Error);
        CHECK(granted.error.message ==
              std::optional<std::string>{
                  "Refresh success not applied: the allocation was granted no lifetime"});
        h.deliver(mismatch(permission, kMethodCreatePermission));
        const auto refused = one_event(h);
        CHECK(refused.kind == TurnClientEvent::Kind::PermissionError);
        CHECK(refused.peer == peer);
        CHECK(refused.error.code == 437);
        check_still_deleting(h);
        h.deliver(sign(make_error(deleting, kMethodRefresh, 400, "Bad Request")));
        const auto failed = next_event(h);
        CHECK(failed.kind == TurnClientEvent::Kind::Error);
        CHECK(failed.error.code == 400);
        check_closed_gone(h);
    }

    // After a 437 said the allocation was gone, what another Refresh is
    // answered meanwhile does not bring it back: a grant is not applied, and
    // a grant of no lifetime is no news. Each is said for the Refresh, and
    // the close says what first said the allocation was over: the 437.
    TEST_CASE(
        "Another Refresh answered after a 437 said the allocation was gone brings nothing back") {
        bool granted = true;
        SUBCASE("granted 600 seconds") {}
        SUBCASE("granted no lifetime") {
            granted = false;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        allocate_ok(h, 600);
        const auto second = sent(h, TurnClientCmd::Kind::Refresh);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto permission = turn_txn_of(to_span(h.drain_one().bytes));
        const auto deleting = sent(h, TurnClientCmd::Kind::Delete);
        h.deliver(mismatch(permission, kMethodCreatePermission));
        CHECK(all_events(h).size() == 1);
        h.deliver(sign(refresh_success(second, granted ? 600 : 0)));
        const auto said = one_event(h);
        CHECK(said.kind == TurnClientEvent::Kind::Error);
        CHECK(said.error.category == ErrorCategory::Transaction);
        CHECK(said.error.code == 0);
        CHECK(said.error.message ==
              std::optional<std::string>{granted ? "Refresh success not applied: a 437 answered "
                                                   "another request"
                                                 : "Refresh success with LIFETIME zero"});
        check_still_deleting(h);
        h.deliver(sign(make_error(deleting, kMethodRefresh, 400, "Bad Request")));
        const auto failed = next_event(h);
        CHECK(failed.kind == TurnClientEvent::Kind::Error);
        CHECK(failed.error.code == 400);
        // The one event that ends the allocation, the client closed with
        // nothing armed or left to send, and nothing more taken.
        const auto ev = one_event(h);
        CHECK(ev.kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(ev.error.category == ErrorCategory::Transaction);
        CHECK(ev.error.message ==
              std::optional<std::string>{"allocation gone: a 437 answered another request"});
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(send_refused(h));
        h.advance(Seconds{1});
        CHECK(!h.tc.poll_event().has_value());
    }

    // With no Delete in flight, a 437 to a request other than the Delete
    // ends the allocation on the response, as it always did: the request's
    // failure is the one event -- by a PermissionError, as every failure of
    // a CreatePermission is -- and the allocation is closed.
    TEST_CASE("A 437 on a CreatePermission with no Delete in flight closes the allocation") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        allocate_ok(h, 600);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto permission = turn_txn_of(to_span(h.drain_one().bytes));
        h.deliver(mismatch(permission, kMethodCreatePermission));
        const auto events = all_events(h);
        REQUIRE(events.size() == 1);
        CHECK(events[0].kind == TurnClientEvent::Kind::PermissionError);
        CHECK(events[0].peer == peer);
        CHECK(events[0].error.category == ErrorCategory::Transaction);
        CHECK(events[0].error.code == 437);
        CHECK(events[0].error.message == std::optional<std::string>{"Allocation Mismatch"});
        CHECK(closures(events) == 0);
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(send_refused(h));
    }

    // A success for a request still in flight after the server has said the
    // allocation is over, with the Delete in flight too. Reported as
    // installed, it said a permission on an allocation the server had said
    // was over. Not applied, and said as a grant to another Refresh is: by
    // the failure of its own request, naming the cause. The Delete then
    // reports the end, saying the same cause.
    TEST_CASE(
        "A CreatePermission answered success after the server said the allocation was over is said "
        "as not "
        "applied") {
        bool by_437 = false;
        SUBCASE("after a Refresh was granted no lifetime") {}
        SUBCASE("after a 437 answered another request") {
            by_437 = true;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        allocate_ok(h, 600);
        // The CreatePermission under test goes out first, then the request
        // whose reply will say the allocation is over, then the Delete.
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto permission = turn_txn_of(to_span(h.drain_one().bytes));
        TxnId other{};
        if (by_437) {
            h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
            other = turn_txn_of(to_span(h.drain_one().bytes));
        } else {
            other = sent(h, TurnClientCmd::Kind::Refresh);
        }
        const auto deleting = sent(h, TurnClientCmd::Kind::Delete);
        const std::string cause =
            by_437 ? "a 437 answered another request" : "the allocation was granted no lifetime";
        if (by_437) {
            h.deliver(mismatch(other, kMethodChannelBind));
            const auto refused = one_event(h);
            CHECK(refused.peer == peer);
            CHECK(refused.error.code == 437);
        } else {
            zero_said(h, other);
        }
        check_still_deleting(h);

        // The success, the server having said the allocation is over: no
        // PermissionOk, one PermissionError for the peer that says so.
        h.deliver(sign(make_createperm_success(permission)));
        const auto events = all_events(h);
        REQUIRE(events.size() == 1);
        CHECK(events[0].kind == TurnClientEvent::Kind::PermissionError);
        CHECK(events[0].peer == peer);
        CHECK(events[0].channel == 0);
        CHECK(events[0].error.category == ErrorCategory::Transaction);
        CHECK(events[0].error.code == 0);
        CHECK(events[0].error.message ==
              std::optional<std::string>{"Permission success not applied: " + cause});
        // The allocation still waits on its Delete.
        check_still_deleting(h);

        // The Delete fails: its Error, then the end, saying what first said
        // the allocation was over.
        h.deliver(sign(make_error(deleting, kMethodRefresh, 400, "Bad Request")));
        const auto failed = next_event(h);
        CHECK(failed.kind == TurnClientEvent::Kind::Error);
        CHECK(failed.error.code == 400);
        const auto ended = next_event(h);
        CHECK(ended.kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(ended.error.category == ErrorCategory::Transaction);
        CHECK(ended.error.code == 0);
        // The end's own words for the cause: not the clause an outcome not
        // applied ends with.
        const std::string closed_words = by_437
                                             ? "allocation gone: a 437 answered another request"
                                             : "allocation gone: a Refresh was granted no lifetime";
        CHECK(ended.error.message == std::optional<std::string>{closed_words});
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(send_refused(h));
        // Nothing is said of a permission afterwards.
        h.advance(Seconds{1});
        CHECK(!h.tc.poll_event().has_value());
        CHECK(!h.tc.poll_write().has_value());
    }

    // The same for a ChannelBind: not bound, and said by an Error with the
    // peer and the channel, as handle_error()'s default branch, fail_reissue()
    // and a timeout report a ChannelBind's failure.
    TEST_CASE(
        "A ChannelBind answered success after the server said the allocation was over is said as "
        "not applied") {
        bool by_437 = false;
        SUBCASE("after a Refresh was granted no lifetime") {}
        SUBCASE("after a 437 answered another request") {
            by_437 = true;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        allocate_ok(h, 600);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto binding = turn_txn_of(to_span(h.drain_one().bytes));
        TxnId other{};
        if (by_437) {
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            other = turn_txn_of(to_span(h.drain_one().bytes));
        } else {
            other = sent(h, TurnClientCmd::Kind::Refresh);
        }
        const auto deleting = sent(h, TurnClientCmd::Kind::Delete);
        const std::string cause =
            by_437 ? "a 437 answered another request" : "the allocation was granted no lifetime";
        if (by_437) {
            h.deliver(mismatch(other, kMethodCreatePermission));
            const auto refused = one_event(h);
            CHECK(refused.peer == peer);
            CHECK(refused.error.code == 437);
        } else {
            zero_said(h, other);
        }
        check_still_deleting(h);

        // The success, the server having said the allocation is over: no
        // ChannelBound, one Error for the peer and the channel that says so.
        h.deliver(sign(make_channelbind_success(binding)));
        const auto events = all_events(h);
        REQUIRE(events.size() == 1);
        CHECK(events[0].kind == TurnClientEvent::Kind::Error);
        CHECK(events[0].peer == peer);
        CHECK(events[0].channel == 0x4100);
        CHECK(events[0].error.category == ErrorCategory::Transaction);
        CHECK(events[0].error.code == 0);
        CHECK(events[0].error.message ==
              std::optional<std::string>{"ChannelBind success not applied: " + cause});
        check_still_deleting(h);

        h.deliver(sign(make_error(deleting, kMethodRefresh, 400, "Bad Request")));
        const auto failed = next_event(h);
        CHECK(failed.kind == TurnClientEvent::Kind::Error);
        CHECK(failed.error.code == 400);
        const auto ended = next_event(h);
        CHECK(ended.kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(ended.error.category == ErrorCategory::Transaction);
        CHECK(ended.error.code == 0);
        // The end's own words for the cause: not the clause an outcome not
        // applied ends with.
        const std::string closed_words = by_437
                                             ? "allocation gone: a 437 answered another request"
                                             : "allocation gone: a Refresh was granted no lifetime";
        CHECK(ended.error.message == std::optional<std::string>{closed_words});
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(send_refused(h));
        h.advance(Seconds{1});
        CHECK(!h.tc.poll_event().has_value());
        CHECK(!h.tc.poll_write().has_value());
    }
}
