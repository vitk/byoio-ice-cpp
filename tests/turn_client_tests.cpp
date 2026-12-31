#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN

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

// Every event queued, in order.
std::vector<TurnClientEvent> queued_events(Harness& h) {
    std::vector<TurnClientEvent> out;
    while (const auto ev = h.poll_event()) out.push_back(*ev);
    return out;
}

// An unknown comprehension-required attribute: 0x7FFE is in the range every
// reader has to understand, and nothing defines it.
constexpr std::uint16_t kUnknownRequired = 0x7FFE;

// The message again, with that attribute added.
Bytes with_unknown_required(Bytes bytes) {
    auto msg = unwrap(byoio::turn::decode(to_span(bytes)));
    msg.attrs.push_back(
        {kUnknownRequired, TurnAttrValue{byoio::stun::RawAttr{Bytes{std::byte{0x01}}}}});
    return unwrap(byoio::turn::encode(msg));
}

// The 401 dance for an Allocate: the challenge answered, and the signed
// request's transaction id.
TxnId challenged(Harness& h) {
    h.send(make_cmd(TurnClientCmd::Kind::Allocate));
    const auto first = turn_txn_of(to_span(h.drain_one().bytes));
    h.deliver(
        make_error(first, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
    CHECK(!h.poll_event().has_value());
    return turn_txn_of(to_span(h.drain_one().bytes));
}

const TransportAddress kRelayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
const TransportAddress kSrflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
// Other addresses, to tell the allocation the second answer grants from the first.
const TransportAddress kOtherRelayed = TransportAddress::ipv4({198, 51, 100, 51}, 50001);
const TransportAddress kOtherSrflx = TransportAddress::ipv4({192, 0, 2, 2}, 32854);

}  // namespace

TEST_SUITE("TurnClient sans-IO: Allocate flow") {
    TEST_CASE("Allocate success emits Allocated with relayed/srflx/lifetime") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // Long-term flow: unsigned Allocate -> 401 challenge -> signed
        // re-issue -> signed success (an unsigned success is discarded per
        // RFC 8489 §9.2.5).
        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        h.deliver(make_error(turn_txn_of(to_span(out.bytes)), kMethodAllocate, 401,
                             "Unauthenticated", "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        h.deliver(sign(make_alloc_success(turn_txn_of(to_span(out2.bytes)), relayed, srflx, 600)));

        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev->relayed == relayed);
        CHECK(ev->srflx == srflx);
        CHECK(ev->lifetime == 600);
        CHECK(h.tc.allocated());
        CHECK(h.tc.relayed_address() == relayed);
    }

    TEST_CASE("Allocate 401 then re-auth success") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));

        // The initial Allocate must carry no auth attrs — the nonce is unknown
        // until the 401 challenge.  Sending MESSAGE-INTEGRITY here would make a
        // real server reject with 400 instead of challenging with 401.
        {
            auto r = byoio::turn::decode(to_span(out.bytes));
            REQUIRE(r);
            const auto& m = r.value();
            CHECK(!has_attr(m, kAttrUsername));
            CHECK(!has_attr(m, kAttrRealm));
            CHECK(!has_attr(m, kAttrNonce));
            CHECK(!has_attr(m, kAttrMessageIntegrity));
        }

        // Server challenges with 401 + REALM + NONCE.
        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        // No result yet — the client re-issues.
        CHECK(!h.poll_event().has_value());
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        CHECK(txn2 != txn);

        // The re-issued Allocate must carry bare USERNAME (RFC 8489 §9.2.2),
        // REALM, NONCE, and MESSAGE-INTEGRITY.
        {
            auto r = byoio::turn::decode(to_span(out2.bytes));
            REQUIRE(r);
            const auto& m = r.value();
            CHECK(text_attr_of(m, kAttrUsername) == "alice");
            CHECK(text_attr_of(m, kAttrRealm) == "example.org");
            CHECK(text_attr_of(m, kAttrNonce) == "nonce123");
            CHECK(has_attr(m, kAttrMessageIntegrity));
        }

        // Server now accepts the re-issued request.
        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(sign(make_alloc_success(txn2, relayed, srflx, 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev->lifetime == 600);
    }

    TEST_CASE("Allocate 300 Try Alternate surfaces Error and stops") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));

        TransportAddress alt = TransportAddress::ipv4({203, 0, 113, 9}, 3478);
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Error;
        m.txn_id = txn;
        m.attrs.push_back(shared_attr(kAttrErrorCode, AttrValue{ErrorCode{300, "Try Alternate"}}));
        m.attrs.push_back(
            shared_attr(byoio::stun::kAttrAlternateServer, AttrValue{MappedAddr{alt}}));
        h.deliver(unwrap(byoio::turn::encode(m)));

        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.code == 300);
        CHECK(h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
        CHECK(h.tc.poll_write().has_value());
    }

    TEST_CASE("A 300 names the alternate server until the next Allocate goes out") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        CHECK_FALSE(h.tc.alternate_server().has_value());
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));

        TransportAddress alt = TransportAddress::ipv4({203, 0, 113, 9}, 3478);
        h.deliver(make_alternate(kMethodAllocate, txn, alt));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        REQUIRE(ev->kind == TurnClientEvent::Kind::Error);
        REQUIRE(ev->error.code == 300);
        // The application reads it after the Error event, whenever it gets to it.
        CHECK(h.tc.alternate_server() == alt);
        CHECK_FALSE(h.poll_event().has_value());
        CHECK(h.tc.alternate_server() == alt);

        // A request the client refuses is not an attempt on another server.
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Refresh)).has_value());
        CHECK(!h.tc.poll_write().has_value());
        CHECK(h.tc.alternate_server() == alt);

        // The next Allocate is one: what the 300 named was another server for
        // the request it answered.
        CHECK(h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
        const auto again = h.drain_one();
        REQUIRE(turn_txn_of(to_span(again.bytes)) != txn);
        CHECK_FALSE(h.tc.alternate_server().has_value());
        // The allocation it wins carries no trace of the redirect. As on any
        // server, the attempt is challenged before it succeeds.
        h.deliver(make_error(turn_txn_of(to_span(again.bytes)), kMethodAllocate, 401,
                             "Unauthenticated", "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        h.deliver(sign(make_alloc_success(turn_txn_of(to_span(out2.bytes)), relayed,
                                          TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600)));
        const auto allocated = h.poll_event();
        REQUIRE(allocated.has_value());
        REQUIRE(allocated->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.relayed_address() == relayed);
        CHECK_FALSE(h.tc.alternate_server().has_value());
    }

    TEST_CASE("A 300 that names no server leaves the one named before unreported") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto first = turn_txn_of(to_span(h.drain_one().bytes));
        TransportAddress alt = TransportAddress::ipv4({203, 0, 113, 9}, 3478);
        h.deliver(make_alternate(kMethodAllocate, first, alt));
        const auto first_ev = h.poll_event();
        REQUIRE(first_ev.has_value());
        REQUIRE(first_ev->error.code == 300);
        REQUIRE(h.tc.alternate_server() == alt);

        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto second = turn_txn_of(to_span(h.drain_one().bytes));
        h.deliver(make_alternate(kMethodAllocate, second));
        const auto second_ev = h.poll_event();
        REQUIRE(second_ev.has_value());
        REQUIRE(second_ev->error.code == 300);
        // To send the application to `alt` now would be this 300's word, not
        // the last one's.
        CHECK_FALSE(h.tc.alternate_server().has_value());
    }

    TEST_CASE("Of two ALTERNATE-SERVER attributes a 300 names the first") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto txn = turn_txn_of(to_span(h.drain_one().bytes));
        // RFC 8489 §10: the address family of the request comes first, and
        // the other family, when offered, after it.
        TransportAddress same_family = TransportAddress::ipv4({203, 0, 113, 9}, 3478);
        TransportAddress other_family = TransportAddress::ipv6(
            {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9}, 3478);
        h.deliver(make_alternate(kMethodAllocate, txn, same_family, other_family));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        REQUIRE(ev->error.code == 300);
        CHECK(h.tc.alternate_server() == same_family);
    }

    TEST_CASE("Requests on a live allocation leave the server a 300 named in place") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h);
        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 30}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto perm = turn_txn_of(to_span(h.drain_one().bytes));
        // A 300 answering another request names a server the same way, and
        // leaves the allocation as it was.
        TransportAddress alt = TransportAddress::ipv4({203, 0, 113, 9}, 3478);
        h.deliver(sign(make_alternate(kMethodCreatePermission, perm, alt)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        REQUIRE(ev->error.code == 300);
        REQUIRE(h.tc.alternate_server() == alt);
        REQUIRE(h.tc.allocated());

        // Another request goes out and is answered: only an Allocate is a new
        // attempt at a server.
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto again = turn_txn_of(to_span(h.drain_one().bytes));
        h.deliver(sign(make_createperm_success(again)));
        const auto ok = h.poll_event();
        REQUIRE(ok.has_value());
        CHECK(ok->kind == TurnClientEvent::Kind::PermissionOk);
        CHECK(h.tc.alternate_server() == alt);
    }

    // A 300 answering a request on a live allocation is that request's
    // failure as every other is: said for it by the kind of its failure,
    // with what identifies it on the event. It was an Error naming no
    // request, a CreatePermission's too.
    TEST_CASE("A 300 answering a CreatePermission is a PermissionError naming the peer") {
        bool deleting = false;
        SUBCASE("with no Delete in flight") {}
        SUBCASE("while the Delete is in flight") {
            deleting = true;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto peer = TransportAddress::ipv4({203, 0, 113, 30}, 4000);
        allocate_ok(h);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto perm = turn_txn_of(to_span(h.drain_one().bytes));
        TxnId deleting_txn{};
        if (deleting) {
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            deleting_txn = turn_txn_of(to_span(h.drain_one().bytes));
        }
        TransportAddress alt = TransportAddress::ipv4({203, 0, 113, 9}, 3478);
        h.deliver(sign(make_alternate(kMethodCreatePermission, perm, alt)));
        const auto events = queued_events(h);
        REQUIRE(events.size() == 1);
        CHECK(events[0].kind == TurnClientEvent::Kind::PermissionError);
        CHECK(events[0].peer == peer);
        CHECK(events[0].channel == 0);
        CHECK(events[0].error.category == ErrorCategory::Transaction);
        CHECK(events[0].error.code == 300);
        CHECK(events[0].error.message == std::optional<std::string>{"Try Alternate"});
        CHECK(h.tc.alternate_server() == alt);
        if (deleting) {
            // The allocation still waits on its Delete, which ends it by its
            // own outcome.
            CHECK(!h.tc.allocated());
            CHECK(!h.tc.closed());
            h.deliver(sign(make_error(deleting_txn, kMethodRefresh, 437, "Allocation Mismatch")));
            const auto rest = queued_events(h);
            REQUIRE(rest.size() == 1);
            CHECK(rest[0].kind == TurnClientEvent::Kind::AllocationClosed);
        } else {
            CHECK(h.tc.allocated());
        }
    }

    TEST_CASE("A 300 answering a ChannelBind is an Error naming the peer and the channel") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto peer = TransportAddress::ipv4({203, 0, 113, 30}, 4000);
        allocate_ok(h);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto binding = turn_txn_of(to_span(h.drain_one().bytes));
        TransportAddress alt = TransportAddress::ipv4({203, 0, 113, 9}, 3478);
        h.deliver(sign(make_alternate(kMethodChannelBind, binding, alt)));
        const auto events = queued_events(h);
        REQUIRE(events.size() == 1);
        CHECK(events[0].kind == TurnClientEvent::Kind::Error);
        CHECK(events[0].peer == peer);
        CHECK(events[0].channel == 0x4100);
        CHECK(events[0].error.category == ErrorCategory::Transaction);
        CHECK(events[0].error.code == 300);
        CHECK(events[0].error.message == std::optional<std::string>{"Try Alternate"});
        CHECK(h.tc.alternate_server() == alt);
        CHECK(h.tc.allocated());
    }

    // The rule, held over every way a CreatePermission can fail: one event,
    // a PermissionError with the peer on it. Four of these came as an Error
    // before -- a 437, a 300, a connection failed, and an answer failing
    // its integrity check on a reliable transport.
    TEST_CASE("Every failure of a CreatePermission is a PermissionError with its peer") {
        enum class How {
            BadRequest,
            Mismatch,
            Alternate,
            ChallengeRepeated,
            Timeout,
            ConnectionFailed,
            IntegrityViolated
        };
        How how = How::BadRequest;
        SUBCASE("a 400") {}
        SUBCASE("a 437, with no Delete in flight") {
            how = How::Mismatch;
        }
        SUBCASE("a 300") {
            how = How::Alternate;
        }
        SUBCASE("a challenge repeated") {
            how = How::ChallengeRepeated;
        }
        SUBCASE("a timeout") {
            how = How::Timeout;
        }
        SUBCASE("the connection failed") {
            how = How::ConnectionFailed;
        }
        SUBCASE("an answer failing its integrity check, on a reliable transport") {
            how = How::IntegrityViolated;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        const bool reliable = how == How::ConnectionFailed || how == How::IntegrityViolated;
        Harness h = reliable ? Harness{ReliableTransport{}} : Harness{rp};
        const auto peer = TransportAddress::ipv4({203, 0, 113, 30}, 4000);
        allocate_ok(h);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto perm = turn_txn_of(to_span(h.drain_one().bytes));
        ErrorCategory category = ErrorCategory::Transaction;
        std::uint16_t code = 0;
        const char* message = "request timeout";
        switch (how) {
            case How::BadRequest:
                h.deliver(sign(make_error(perm, kMethodCreatePermission, 400, "Bad Request")));
                code = 400;
                message = "Bad Request";
                break;
            case How::Mismatch:
                h.deliver(
                    sign(make_error(perm, kMethodCreatePermission, 437, "Allocation Mismatch")));
                code = 437;
                message = "Allocation Mismatch";
                break;
            case How::Alternate:
                h.deliver(sign(make_alternate(kMethodCreatePermission, perm,
                                              TransportAddress::ipv4({203, 0, 113, 9}, 3478))));
                code = 300;
                message = "Try Alternate";
                break;
            case How::ChallengeRepeated:
                // The realm and the nonce the request was signed with, again.
                // Challenges may be unsigned (RFC 8489 §9.2.4).
                h.deliver(make_error(perm, kMethodCreatePermission, 401, "Unauthorized",
                                     "example.org", "nonce123"));
                category = ErrorCategory::Auth;
                code = 401;
                message = "invalid or repeated authentication challenge";
                break;
            case How::Timeout:
                h.advance(std::chrono::seconds(11));
                break;
            case How::ConnectionFailed:
                (void)h.tc.handle_event({TurnClientSignal::Kind::ConnectionFailed});
                message = "connection failed";
                break;
            case How::IntegrityViolated:
                // A signed request's success, unsigned: on a reliable
                // transport it ends the transaction at once (RFC 8489
                // §9.2.5).
                h.deliver(make_createperm_success(perm));
                category = ErrorCategory::Auth;
                message = "response integrity violated";
                break;
        }
        const auto events = queued_events(h);
        REQUIRE(events.size() == 1);
        CHECK(events[0].kind == TurnClientEvent::Kind::PermissionError);
        CHECK(events[0].peer == peer);
        CHECK(events[0].channel == 0);
        CHECK(events[0].error.category == category);
        CHECK(events[0].error.code == code);
        CHECK(events[0].error.message == std::optional<std::string>{message});
    }

    // The other side of the rule: any other request fails by an Error, with
    // what identifies it on the event -- a ChannelBind's with its peer and
    // its channel.
    TEST_CASE("A ChannelBind fails by an Error with its peer and its channel") {
        enum class How { BadRequest, Mismatch, Alternate };
        How how = How::BadRequest;
        SUBCASE("a 400") {}
        SUBCASE("a 437, with no Delete in flight") {
            how = How::Mismatch;
        }
        SUBCASE("a 300") {
            how = How::Alternate;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto peer = TransportAddress::ipv4({203, 0, 113, 30}, 4000);
        allocate_ok(h);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto binding = turn_txn_of(to_span(h.drain_one().bytes));
        std::uint16_t code = 400;
        const char* message = "Bad Request";
        switch (how) {
            case How::BadRequest:
                h.deliver(sign(make_error(binding, kMethodChannelBind, 400, "Bad Request")));
                break;
            case How::Mismatch:
                h.deliver(
                    sign(make_error(binding, kMethodChannelBind, 437, "Allocation Mismatch")));
                code = 437;
                message = "Allocation Mismatch";
                break;
            case How::Alternate:
                h.deliver(sign(make_alternate(kMethodChannelBind, binding,
                                              TransportAddress::ipv4({203, 0, 113, 9}, 3478))));
                code = 300;
                message = "Try Alternate";
                break;
        }
        const auto events = queued_events(h);
        REQUIRE(events.size() == 1);
        CHECK(events[0].kind == TurnClientEvent::Kind::Error);
        CHECK(events[0].peer == peer);
        CHECK(events[0].channel == 0x4100);
        CHECK(events[0].error.category == ErrorCategory::Transaction);
        CHECK(events[0].error.code == code);
        CHECK(events[0].error.message == std::optional<std::string>{message});
        // A 437 says the allocation is over; the others leave it.
        CHECK(h.tc.closed() == (how == How::Mismatch));
    }

    TEST_CASE("Allocate timeout gives up and emits Error") {
        TurnClientTestAccess::set_now(TimePoint{});
        // Use a time-based give-up so the test doesn't need ~33s of fake-clock advance.
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        h.drain_one();
        h.advance(std::chrono::seconds(11));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(!h.tc.allocated());
    }

    TEST_CASE("Allocate 403 Forbidden surfaces Error with server reason text") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));
        // A 403 (e.g. coturn rejecting a loopback peer, or an authz denial) is
        // not 401/438/300, so it falls through to the generic Error branch.  The
        // REASON-PHRASE from the ERROR-CODE attribute must be carried through.
        h.deliver(sign(make_error(txn, kMethodAllocate, 403, "Forbidden IP")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.code == 403);
        CHECK(ev->error.message.value_or("") == "Forbidden IP");
        CHECK(!h.tc.allocated());
    }

    // RFC 8489 §9.2.5 (via the shared validator): with long-term
    // credentials in play, an unsigned Success is never trusted -- the
    // pre-401 Allocate has no key to verify one with. The hand-rolled
    // pipeline used to accept it (a spoofable relayed-address oracle).
    TEST_CASE("an unsigned Allocate success is discarded before the 401 dance") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));
        h.deliver(make_alloc_success(txn, TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                     TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        // The dance still completes normally afterwards.
        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        h.deliver(sign(make_alloc_success(turn_txn_of(to_span(out2.bytes)),
                                          TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                          TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
    }

    // RFC 8489 §6.3.3 has a success response with an unknown comprehension-required
    // attribute discarded, "and the transaction is considered to have failed";
    // §6.3.4 an error response with one. Both used to be taken as what they
    // said: an Allocate as allocated.
    TEST_CASE(
        "An Allocate success carrying an unknown comprehension-required attribute is discarded") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h);
        h.deliver(sign(with_unknown_required(make_alloc_success(txn, kRelayed, kSrflx, 600))));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        // Nothing usable came, so at RTO the request is sent again.
        h.advance(std::chrono::milliseconds(500));
        CHECK(h.tc.poll_write().has_value());

        h.deliver(sign(make_alloc_success(txn, kOtherRelayed, kOtherSrflx, 300)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev->relayed == kOtherRelayed);
        CHECK(ev->lifetime == 300);
        CHECK(h.tc.allocated());
    }

    TEST_CASE("A 400 answering the signed Allocate and carrying one is discarded the same way") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h);
        h.deliver(
            sign(with_unknown_required(make_error(txn, kMethodAllocate, 400, "Bad Request"))));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        h.advance(std::chrono::milliseconds(500));
        CHECK(h.tc.poll_write().has_value());

        h.deliver(sign(make_alloc_success(txn, kRelayed, kSrflx, 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
    }

    // With nothing better, the Allocate fails where one with no usable response
    // fails: at give-up, by a plain timeout. Not by the integrity violation of
    // RFC 8489 §9.2.5, which is for a response that failed its check.
    TEST_CASE("With every response carrying one, the Allocate fails at give-up by a timeout") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        const auto txn = challenged(h);
        const auto bad =
            sign(with_unknown_required(make_alloc_success(txn, kRelayed, kSrflx, 600)));

        h.deliver(bad);
        std::optional<TurnClientEvent> ev;
        int answered = 0;
        // Each retransmission (at 0.5, 1.5, 3.5 and 7.5 s) is answered the same way.
        for (int i = 0; i < 20 && !ev; ++i) {
            h.advance(std::chrono::milliseconds(500));
            ev = h.poll_event();
            if (ev) break;
            if (h.tc.poll_write().has_value()) {
                h.deliver(bad);
                ++answered;
            }
        }
        CHECK(answered == 4);
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.category == ErrorCategory::Transaction);
        CHECK(ev->error.message == std::optional<std::string>{"request timeout"});
        CHECK(!h.tc.allocated());
        CHECK(!h.poll_event().has_value());
    }

    // On a reliable transport a response that fails its integrity check ends
    // the transaction at once; one carrying an unknown comprehension-required
    // attribute does not: it concludes nothing, and the Allocate fails when
    // the transport's timeout runs out, as an unanswered one does.
    TEST_CASE(
        "On a reliable transport, a success carrying one concludes nothing and the Allocate times "
        "out") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h{ReliableTransport{}};
        const auto txn = challenged(h);
        h.deliver(sign(with_unknown_required(make_alloc_success(txn, kRelayed, kSrflx, 600))));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        h.advance(std::chrono::seconds(40));
        const auto events = queued_events(h);
        REQUIRE(events.size() == 1);
        CHECK(events[0].kind == TurnClientEvent::Kind::Error);
        CHECK(events[0].error.category == ErrorCategory::Transaction);
        CHECK(events[0].error.message == std::optional<std::string>{"request timeout"});
        CHECK(!h.tc.allocated());
    }

    // Regression: a terminal Allocate error used to leave state_ ==
    // Allocating forever (only the auth-challenge path rolled it back),
    // making every subsequent Allocate fail with "not idle".
    TEST_CASE("A failed Allocate returns to Idle and can be retried") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = turn_txn_of(to_span(out.bytes));
        h.deliver(sign(make_error(txn, kMethodAllocate, 403, "Forbidden IP")));
        (void)h.poll_event();  // Error

        // The retry must be accepted and produce a fresh Allocate request.
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out2 = h.drain_one();
        const auto msg = byoio::turn::decode(to_span(out2.bytes));
        REQUIRE(msg.has_value());
        CHECK(msg.value().method == kMethodAllocate);
        CHECK(msg.value().txn_id != txn);
    }
}

TEST_SUITE("TurnClient sans-IO: Refresh and Delete") {
    TEST_CASE("Refresh success updates lifetime and emits AllocationRefreshed") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto out2 = h.drain_one();
        const auto txn2 = turn_txn_of(to_span(out2.bytes));
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = txn2;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{1800}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationRefreshed);
        CHECK(ev->lifetime == 1800);
    }

    // P2-4 (v0.7.0 review): a sibling transaction's terminal failure must not
    // undo an in-flight Delete. terminal_recover() recovered Deleting ->
    // Allocated for ANY method (both the v0.6.0 error-response variant and
    // the v0.7.0 timeout variant), so a concurrent permission failure
    // cleared the Delete state and its later success read as an ordinary
    // refresh (allocated=1, no AllocationClosed, one AllocationRefreshed).
    TEST_CASE("a sibling failure does not undo an in-flight Delete") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        // An in-flight CreatePermission (the sibling) and the Delete.
        const auto peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto cp_out = h.drain_one();
        const auto cp_txn = turn_txn_of(to_span(cp_out.bytes));

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        const auto del_out = h.drain_one();
        const auto del_txn = turn_txn_of(to_span(del_out.bytes));

        // The sibling fails terminally (437) while the Delete is in flight.
        h.deliver(sign(make_error(cp_txn, kMethodCreatePermission, 403, "Forbidden")));
        const auto sib_ev = h.poll_event();
        REQUIRE(sib_ev.has_value());
        CHECK(sib_ev->kind == TurnClientEvent::Kind::PermissionError);

        // The Delete response must still close the allocation -- not be
        // reinterpreted as an ordinary refresh.
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = del_txn;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{0}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
        CHECK(!h.tc.allocated());
    }

    // P2-4 (v0.8.0 review): success handling needs the same transaction
    // ownership as failure recovery. An ordinary Refresh already pending
    // when the Delete started used to close the allocation on ITS success
    // (global-state check) and cancel_all() discarded the real Delete.
    TEST_CASE("a sibling Refresh success does not complete an in-flight Delete") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        // An ordinary Refresh is in flight when the application deletes.
        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto rf_out = h.drain_one();
        const auto rf_txn = turn_txn_of(to_span(rf_out.bytes));
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        const auto del_out = h.drain_one();
        const auto del_txn = turn_txn_of(to_span(del_out.bytes));

        // The ordinary Refresh succeeds: it must report AllocationRefreshed,
        // not close the allocation.
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = rf_txn;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto rf_ev = h.poll_event();
        REQUIRE(rf_ev.has_value());
        CHECK(rf_ev->kind == TurnClientEvent::Kind::AllocationRefreshed);
        CHECK(!h.tc.closed());  // Deleting stays in flight (allocated() means Allocated)

        // The Delete response still closes the allocation.
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = del_txn;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{0}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
    }

    // P2-7 (v0.7.0 review): the maintenance retry must fire while the
    // resource is still live under the DEFAULT retransmission policy too.
    // The fixed 30 s backoff plus the default 39.5 s give-up window overran
    // the 60 s refresh margin (permission refreshed at 240 s of a 300 s
    // lifetime: 279.5 + 30 = 309.5 > 300) -- the permission died unretried.
    TEST_CASE("a timed-out permission retry fires before expiry under the default policy") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;  // kDefaultRetxPolicy
        allocate_ok(h, 600);

        const auto peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out2 = h.drain_one();
        h.deliver(sign(make_createperm_success(turn_txn_of(to_span(out2.bytes)))));
        (void)h.poll_event();  // PermissionOk; expiry at +300 s

        // Auto-refresh fires at 240 s; let it give up (~39.5 s more).
        h.advance(std::chrono::seconds(240));
        (void)h.drain_one();
        for (int i = 0; i < 42; ++i) h.advance(std::chrono::seconds(1));  // t=282
        bool saw_permission_error = false;
        while (auto ev = h.poll_event()) {
            saw_permission_error |= ev->kind == TurnClientEvent::Kind::PermissionError;
        }
        REQUIRE(saw_permission_error);
        while (h.tc.poll_write()) {
        }  // drain the give-up phase's queued retransmissions

        // The retry must go out before the permission expires at 300 s.
        // (maintenance_retry_at clamps the backoff to the remaining
        // lifetime minus the retransmission budget.)
        bool retried = false;
        for (int i = 0; i < 17 && !retried; ++i) {  // drive to t=299
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                retried |= m.value().method == kMethodCreatePermission;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(retried);
    }

    // P3-10 (v0.8.0 review, self-review follow-up): the lifetime-bounded
    // retry must fire while the resource is live under the default policy
    // for the allocation and the channel binding too (the permission case
    // is covered above).
    TEST_CASE("a timed-out allocation retry fires before expiry under the default policy") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;  // kDefaultRetxPolicy
        allocate_ok(h, 600);

        // The allocation auto-refresh fires at 540 s; let it give up
        // (~39.5 s more), then the clamped retry must beat the 600 s expiry.
        h.advance(std::chrono::seconds(540));
        (void)h.drain_one();
        for (int i = 0; i < 42; ++i) h.advance(std::chrono::seconds(1));  // t=582
        bool saw_error = false;
        while (auto ev = h.poll_event()) {
            saw_error |= ev->kind == TurnClientEvent::Kind::Error;
        }
        REQUIRE(saw_error);
        while (h.tc.poll_write()) {
        }  // drain the give-up phase's queued retransmissions

        bool retried = false;
        for (int i = 0; i < 17 && !retried; ++i) {  // drive to t=599
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                retried |= m.value().method == kMethodRefresh;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(retried);
    }

    TEST_CASE("a timed-out channel retry fires before expiry under the default policy") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        const auto peer = TransportAddress::ipv4({203, 0, 113, 7}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto cb = h.drain_one();
        h.deliver(sign(make_channelbind_success(turn_txn_of(to_span(cb.bytes)))));
        (void)h.poll_event();  // ChannelBound; binding expires at +600 s

        h.advance(std::chrono::seconds(540));
        (void)h.drain_one();
        for (int i = 0; i < 42; ++i) h.advance(std::chrono::seconds(1));  // t=582
        while (h.tc.poll_event()) {
        }  // Error (channel rebind give-up)
        while (h.tc.poll_write()) {
        }

        bool retried = false;
        for (int i = 0; i < 17 && !retried; ++i) {
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                retried |= m.value().method == kMethodChannelBind;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(retried);
    }

    // The deadline itself. The three tests above only bound the retry from
    // above: it goes out before expiry. This one times it. The retry is armed
    // for the latest instant from which one more attempt can still give up
    // before expiry, an instant computed from an estimate of the give-up
    // window (give_up_estimate()). The window is measured here on the attempt
    // that was just lost, so the estimate is compared with what a transaction
    // of this client really takes: once under an ordinary policy, once under
    // one capped by max_total_time. kRefreshRetry's 30 s would be past that
    // instant in both.
    struct RetryTimes {
        int gave_up_at = -1;  // seconds; the attempt started at 240
        int retried_at = -1;
        int gave_up_again_at = -1;
    };
    auto retry_times = [](const RetxPolicy& policy) {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h(policy);
        allocate_ok(h, 600);
        const auto peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out = h.drain_one();
        h.deliver(sign(make_createperm_success(turn_txn_of(to_span(out.bytes)))));
        (void)h.poll_event();  // PermissionOk; the permission expires at +300 s

        // The auto-refresh goes out at 240 s and nothing answers it.
        h.advance(std::chrono::seconds(240));
        h.drain_one();
        RetryTimes t;
        for (int now = 241; now <= 299; ++now) {
            h.advance(std::chrono::seconds(1));
            bool sent = false;
            bool gave_up = false;
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                sent |= m.value().method == kMethodCreatePermission;
            }
            while (auto ev = h.poll_event()) {
                gave_up |= ev->kind == TurnClientEvent::Kind::PermissionError;
            }
            if (gave_up) (t.gave_up_at < 0 ? t.gave_up_at : t.gave_up_again_at) = now;
            if (sent && t.gave_up_at > 0 && t.retried_at < 0) t.retried_at = now;
        }
        return t;
    };

    TEST_CASE(
        "a retry is armed at the latest instant from which one more attempt can still give up "
        "before expiry") {
        // One second, four retransmissions doubling, then eight seconds: a
        // transaction gives up 23 s after it starts.
        const RetxPolicy ordinary{.rto = std::chrono::seconds(1),
                                  .max_retrans = 4,
                                  .backoff_factor = 2.0,
                                  .final_wait_multiplier = 8.0};
        const auto t = retry_times(ordinary);
        REQUIRE(t.gave_up_at == 263);
        CHECK(t.retried_at == 300 - (t.gave_up_at - 240) - 1);
        REQUIRE(t.retried_at == 276);  // not 263 + 30
        REQUIRE(t.gave_up_again_at == 299);
    }

    TEST_CASE("the instant a retry is armed for honours a cap on the give-up window") {
        // Uncapped, these retransmissions would take 71 s; the cap ends the
        // transaction after 20.
        RetxPolicy capped{.rto = std::chrono::seconds(1),
                          .max_retrans = 6,
                          .backoff_factor = 2.0,
                          .final_wait_multiplier = 8.0};
        capped.max_total_time = std::chrono::seconds(20);
        const auto t = retry_times(capped);
        REQUIRE(t.gave_up_at == 260);
        CHECK(t.retried_at == 300 - (t.gave_up_at - 240) - 1);
        REQUIRE(t.retried_at == 279);
        REQUIRE(t.gave_up_again_at == 299);
    }
}
