#include <chrono>
#include <cstddef>
#include <cstdint>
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
}
