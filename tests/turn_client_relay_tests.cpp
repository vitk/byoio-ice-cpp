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

TEST_SUITE("TurnClient sans-IO: permissions and channels") {
    TEST_CASE("CreatePermission success emits PermissionOk and arms refresh") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_createperm_success(txn2)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::PermissionOk);
        CHECK(ev->peer == peer);
    }

    TEST_CASE("CreatePermission 440 emits PermissionError") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(
            sign(make_error(txn2, kMethodCreatePermission, 440, "Address Family not Supported")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::PermissionError);
        CHECK(ev->error.code == 440);
        // The STUN REASON-PHRASE must propagate into the Error message so callers
        // (and the coturn interop test) see the server's text, not a placeholder.
        CHECK(ev->error.message.value_or("") == "Address Family not Supported");
    }

    // P3-2 (v0.6.0 review): a timed-out CreatePermission reported Error
    // where every error-response path reports PermissionError, and its
    // one-shot refresh timer was never re-armed -- maintenance of that
    // permission silently stopped until expiry dropped it.
    TEST_CASE("a timed-out permission refresh emits PermissionError and retries") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);

        const auto peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_createperm_success(txn2)));
        (void)h.poll_event();  // PermissionOk

        // At refresh_at the auto-refresh fires; leave it unanswered.
        h.advance(std::chrono::seconds(240));
        (void)h.drain_one();
        h.advance(std::chrono::seconds(11));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::PermissionError);
        CHECK(ev->error.category == ErrorCategory::Transaction);

        // The re-armed timer must produce a retry, not a dead permission.
        h.advance(std::chrono::seconds(30));
        bool retried = false;
        while (auto o = h.tc.poll_write()) {
            auto m = byoio::turn::decode(to_span(o->bytes));
            REQUIRE(m);
            retried |= m.value().method == kMethodCreatePermission;
        }
        CHECK(retried);
    }

    TEST_CASE("ChannelBind success emits ChannelBound and installs permission") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 50}, 5000);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_channelbind_success(txn2)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::ChannelBound);
        CHECK(ev->peer == peer);
        CHECK(ev->channel == 0x4100);
    }
}

TEST_SUITE("TurnClient sans-IO: data send and receive") {
    TEST_CASE("Send indication emits outbound bytes and no result") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 9}, 9000);
        h.send(make_cmd(TurnClientCmd::Kind::SendTo, peer, 0, from_hex("deadbeef")));
        const auto o = h.drain_one();
        auto r = byoio::turn::decode(to_span(o.bytes));
        REQUIRE(r);
        CHECK(r.value().method == kMethodSend);
        CHECK(r.value().cls == MsgClass::Indication);
        CHECK(!has_attr(r.value(), kAttrMessageIntegrity));
        CHECK(!has_attr(r.value(), kAttrMessageIntegritySha256));
        CHECK(!h.poll_event().has_value());  // indications are fire-and-forget
    }

    TEST_CASE("ChannelData send emits ChannelData-formatted bytes") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 50}, 5000);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_channelbind_success(txn2)));
        (void)h.poll_event();  // ChannelBound

        h.send(make_cmd(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100, from_hex("cafebabe")));
        const auto o = h.drain_one();
        CHECK(byoio::turn::is_channel_data(to_span(o.bytes)));
        auto cd = byoio::turn::decode_channel_data(to_span(o.bytes));
        REQUIRE(cd);
        CHECK(cd.value().channel == 0x4100);
        CHECK(cd.value().data == from_hex("cafebabe"));
    }

    TEST_CASE("Data indication from server emits DataFromPeer") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        // Server sends a Data indication (peer data arrived at the relayed address).
        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 77}, 4000);
        // It is let in under a permission (RFC 8656 §11.4), which the success
        // of its request installs; what is let in without one, and when
        // nothing is, is tests/turn_client_inbound_tests.cpp.
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto asked = h.drain_one();
        h.deliver(sign(make_createperm_success(turn_txn_of(to_span(asked.bytes)))));
        const auto installed = h.poll_event();
        REQUIRE(installed.has_value());
        CHECK(installed->kind == TurnClientEvent::Kind::PermissionOk);
        h.deliver(make_data_indication({}, peer, from_hex("5254504f52545f")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::DataFromPeer);
        CHECK(ev->peer == peer);
        CHECK(ev->data == from_hex("5254504f52545f"));
    }

    TEST_CASE("ChannelData from server maps channel to peer and emits DataFromPeer") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 50}, 5000);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_channelbind_success(txn2)));
        (void)h.poll_event();

        h.deliver(make_channel_data(0x4100, from_hex("01020304")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::DataFromPeer);
        CHECK(ev->peer == peer);
        CHECK(ev->channel == 0x4100);
        CHECK(ev->data == from_hex("01020304"));
    }

    TEST_CASE("ChannelData on unbound channel is silently discarded") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        h.deliver(make_channel_data(0x4FFF, from_hex("zz")));
        CHECK(!h.poll_event().has_value());
    }
}

TEST_SUITE("TurnClient sans-IO: retransmission and timers") {
    TEST_CASE("Allocate retransmits the same bytes at RTO") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out1 = h.drain_one();
        // Advance 500ms (RTO): a retransmission should be enqueued.
        h.advance(std::chrono::milliseconds(500));
        const auto out2 = h.drain_one();
        // Retransmission sends the same encoded request bytes.
        CHECK(same_bytes(to_span(out1.bytes), to_span(out2.bytes)));
    }

    TEST_CASE("Permission refresh timer fires at 240s") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign(make_createperm_success(txn2)));
        (void)h.poll_event();

        // Advance 240s: permission refresh should fire.
        h.advance(std::chrono::seconds(240));
        const auto out3 = h.drain_one();
        auto r = byoio::turn::decode(to_span(out3.bytes));
        REQUIRE(r);
        CHECK(r.value().method == kMethodCreatePermission);
    }

    TEST_CASE("Allocation refresh timer fires at lifetime-60s") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        // Advance 540s (600-60): allocation refresh should fire.
        h.advance(std::chrono::seconds(540));
        const auto out2 = h.drain_one();
        auto r = byoio::turn::decode(to_span(out2.bytes));
        REQUIRE(r);
        CHECK(r.value().method == kMethodRefresh);
    }

    TEST_CASE("Allocation expiry emits AllocationClosed") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        h.advance(std::chrono::seconds(600));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
    }
}
