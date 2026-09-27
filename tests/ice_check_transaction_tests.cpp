#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/candidate_pair.hpp"
#include "byoio/ice/check.hpp"
#include "byoio/ice/check_transaction.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/codec.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::crypto;
using namespace byoio::stun;
using namespace byoio::ice;

namespace {

TransportAddress remote = TransportAddress::ipv4({198, 51, 100, 7}, 12345);
TransportAddress other = TransportAddress::ipv4({198, 51, 100, 8}, 12345);

using Txn = CheckClientTransaction<OpenSSLCrypto>;

// Test access to the injectable clock, mirroring TurnClientTestAccess.
struct CheckTxnTestAccess {
    static void set_now(TimePoint t) { Txn::now() = t; }
    static TimePoint get_now() { return Txn::now(); }
};

// Drive the sans-IO machine: push a command, drain outbound, optionally
// deliver a canned peer response, advance the fake clock, drain results.
struct Harness {
    Txn tx;

    void send(CheckCmd cmd) { (void)tx.handle_write(std::move(cmd)); }

    CheckOutbound drain_one() {
        auto o = tx.poll_write();
        REQUIRE(o.has_value());
        return *o;
    }

    void drain_outbound() {
        while (tx.poll_write().has_value()) {
        }
    }

    std::optional<CheckEvent> poll_event() { return tx.poll_event(); }

    void advance(Duration d) {
        auto& now = Txn::now();
        now += d;
        (void)tx.handle_timeout(now);
    }

    void deliver(TransportAddress from, Bytes bytes) {
        RawDatagram dg{from, std::move(bytes)};
        (void)tx.handle_read(std::move(dg));
    }
};

CheckCmd make_cmd(TransportAddress target = remote, bool use_candidate = false) {
    CheckCmd cmd;
    cmd.target = target;
    cmd.local_ufrag = "alice";
    cmd.peer = IceCredentials{"bob", "bobpwd"};
    cmd.priority = 2113932031u;
    cmd.role = IceRole::Controlling;
    cmd.tiebreaker = 0x1122334455667788ull;
    cmd.use_candidate = use_candidate;
    return cmd;
}

TxnId txn_of(ByteSpan bytes) {
    auto r = byoio::stun::decode(bytes);
    REQUIRE(r);
    return r.value().txn_id;
}

}  // namespace

TEST_SUITE("CheckClientTransaction (RFC 8445 §7.2)") {
    TEST_CASE("success round-trip: request sent, response correlated, mapped address emitted") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());

        auto out = h.drain_one();
        CHECK(out.to == remote);

        OpenSSLCrypto crypto;
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 54321);
        auto resp =
            build_check_success_response(txn_of(to_span(out.bytes)), mapped, "alicepwd", crypto);
        REQUIRE(resp);
        h.deliver(remote, resp.value());

        auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Success);
        CHECK(ev->mapped == mapped);
        CHECK_FALSE(h.poll_event().has_value());
    }

    TEST_CASE("response from a non-symmetric address is discarded") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();

        OpenSSLCrypto crypto;
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 1);
        auto resp =
            build_check_success_response(txn_of(to_span(out.bytes)), mapped, "alicepwd", crypto);
        REQUIRE(resp);
        h.deliver(other, resp.value());  // wrong source address

        CHECK_FALSE(h.poll_event().has_value());
        CHECK_FALSE(h.tx.done());
    }

    TEST_CASE("response with a mismatched transaction id is ignored") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());
        (void)h.drain_one();

        OpenSSLCrypto crypto;
        TxnId other_txn{};
        for (auto& b : other_txn) b = std::byte{0xAA};
        auto resp = build_check_success_response(
            other_txn, TransportAddress::ipv4({203, 0, 113, 9}, 1), "alicepwd", crypto);
        REQUIRE(resp);
        h.deliver(remote, resp.value());

        CHECK_FALSE(h.poll_event().has_value());
        CHECK_FALSE(h.tx.done());
    }

    TEST_CASE("role conflict (487) response is surfaced distinctly from a generic error") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();

        OpenSSLCrypto crypto;
        auto resp = build_role_conflict_response(txn_of(to_span(out.bytes)), "alicepwd", crypto);
        REQUIRE(resp);
        h.deliver(remote, resp.value());

        auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::RoleConflict);
        CHECK(ev->error_code == kErrRoleConflict);
    }

    TEST_CASE("a non-487 error response is a generic Error event") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();

        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Error;
        m.txn_id = txn_of(to_span(out.bytes));
        m.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{400, "Bad Request"}});
        Bytes encoded = encode(m);
        OpenSSLCrypto crypto;
        REQUIRE(add_message_integrity(encoded, to_span(short_term_key("alicepwd")), crypto));
        h.deliver(remote, encoded);

        auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Error);
        CHECK(ev->error_code == 400);
    }

    TEST_CASE("no response before the RTO elapses: retransmits the identical request") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());
        auto first = h.drain_one();

        h.advance(std::chrono::milliseconds(500));
        auto second = h.drain_one();
        CHECK(second.bytes == first.bytes);
        CHECK(second.to == remote);
    }

    TEST_CASE("giving up after all retransmissions emits a Timeout event") {
        RetxPolicy fast{
            .rto = std::chrono::milliseconds(1), .max_retrans = 1, .backoff_factor = 1.0};
        Harness h{Txn(fast)};
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());
        h.drain_outbound();

        h.advance(std::chrono::milliseconds(1));  // 1st retransmit
        h.drain_outbound();
        h.advance(std::chrono::milliseconds(1));  // gives up (max_retrans == 1)

        auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == CheckEvent::Kind::Timeout);
        CHECK(h.tx.done());
    }

    TEST_CASE("a datagram delivered after the transaction is already done is ignored") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();

        OpenSSLCrypto crypto;
        const auto mapped = TransportAddress::ipv4({203, 0, 113, 9}, 54321);
        auto resp =
            build_check_success_response(txn_of(to_span(out.bytes)), mapped, "alicepwd", crypto);
        REQUIRE(resp);
        h.deliver(remote, resp.value());
        REQUIRE(h.poll_event().has_value());  // consume the Success event
        REQUIRE(h.tx.done());

        // A duplicate/late copy of the same response must not produce a
        // second event.
        h.deliver(remote, resp.value());
        CHECK_FALSE(h.poll_event().has_value());
    }

    TEST_CASE("non-STUN garbage and undecodable STUN-shaped bytes are ignored") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());
        (void)h.drain_one();

        h.deliver(remote, Bytes{std::byte{0xFF}, std::byte{0x00}, std::byte{0x01}});
        CHECK_FALSE(h.poll_event().has_value());
        CHECK_FALSE(h.tx.done());

        // STUN-shaped (right magic cookie) but truncated body: is_stun()
        // passes but decode() fails.
        Bytes truncated(20, std::byte{0});
        auto* p = as_u8(truncated.data());
        store_be16(p, 0x0001);
        store_be16(p + 2, 4);  // claims a 4-byte body that isn't present
        store_be32(p + 4, kMagicCookie);
        h.deliver(remote, truncated);
        CHECK_FALSE(h.poll_event().has_value());
        CHECK_FALSE(h.tx.done());
    }

    TEST_CASE("a matching-txn-id message that is neither Success nor Error is ignored") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());
        auto out = h.drain_one();

        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Indication;
        m.txn_id = txn_of(to_span(out.bytes));
        Bytes encoded = encode(m);
        h.deliver(remote, encoded);

        // The transaction still finalizes (txn id matched, retx cancelled)
        // but emits no terminal event since it's neither Success nor Error.
        CHECK(h.tx.done());
        CHECK_FALSE(h.poll_event().has_value());
    }

    TEST_CASE("close() cancels retransmission and marks the transaction done") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd());
        (void)h.drain_one();
        CHECK_FALSE(h.tx.done());

        (void)h.tx.close();
        CHECK(h.tx.done());
        CHECK_FALSE(h.tx.poll_timeout().has_value());
    }

    TEST_CASE("USE-CANDIDATE is set on a nominating check") {
        Harness h;
        CheckTxnTestAccess::set_now(TimePoint{});
        h.send(make_cmd(remote, /*use_candidate=*/true));
        auto out = h.drain_one();

        auto decoded = byoio::stun::decode(to_span(out.bytes));
        REQUIRE(decoded);
        bool found = false;
        for (const auto& a : decoded.value().attrs) {
            if (a.type == kAttrUseCandidate) found = true;
        }
        CHECK(found);
    }
}
