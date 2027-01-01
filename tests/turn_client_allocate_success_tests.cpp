// What the TURN client applies of a success (RFC 8656 §7.2, §7.3, §8.3). An
// Allocate success is applied only when it carries XOR-RELAYED-ADDRESS,
// XOR-MAPPED-ADDRESS and a LIFETIME that is more than zero: without one of
// them the Allocate fails, no allocation is reported or kept, the client is
// Idle again and an Error names what is missing. A Refresh success without
// LIFETIME fails the refresh, and the allocation keeps the deadline it had;
// one with LIFETIME zero reports no renewal and closes the allocation at
// once, a Delete in flight being left to report the end itself; the Delete's
// own success needs no LIFETIME. The relayed address is judged against the
// family the request asked for, which is IPv4 when it named none; one a
// RESERVATION-TOKEN asked for is not judged.
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/stun/codec.hpp"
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

using Seconds = std::chrono::seconds;

const TransportAddress kRelayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
const TransportAddress kSrflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
// What the Allocate that fails is granted: other addresses, to tell them from
// the ones the next Allocate is granted.
const TransportAddress kOtherRelayed = TransportAddress::ipv4({198, 51, 100, 51}, 50001);
const TransportAddress kOtherSrflx = TransportAddress::ipv4({192, 0, 2, 2}, 32854);
const TransportAddress kRelayed6 =
    TransportAddress::ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 50000);
constexpr std::uint64_t kToken = 0x0123456789ABCDEFULL;

// The one request the client has queued; the case fails if there is none, or
// if there is more than one.
Bytes one_request(Harness& h) {
    const auto out = h.drain_one();
    CHECK(!h.tc.poll_write().has_value());
    return out.bytes;
}

// The 401 dance for `cmd`: the request, the challenge, and the request as it
// is re-issued under the challenge's credentials. The signed request's
// transaction id.
TxnId challenged(Harness& h, TurnClientCmd cmd) {
    h.send(std::move(cmd));
    const auto first = turn_txn_of(to_span(one_request(h)));
    h.deliver(
        make_error(first, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
    CHECK(!h.poll_event().has_value());
    return turn_txn_of(to_span(one_request(h)));
}

// A success of `method` carrying what is given and nothing else.
Bytes success(TxnId txn, std::uint16_t method, std::optional<TransportAddress> relayed,
              std::optional<TransportAddress> srflx, std::optional<std::uint32_t> lifetime) {
    TurnMessage m;
    m.method = method;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    if (relayed) {
        m.attrs.push_back({kAttrXorRelayedAddress, TurnAttrValue{XorRelayedAddress{*relayed}}});
    }
    if (srflx)
        m.attrs.push_back(shared_attr(kAttrXorMappedAddress, AttrValue{XorMappedAddr{*srflx}}));
    if (lifetime) m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{*lifetime}}});
    return unwrap(byoio::turn::encode(m));
}

// The one event queued; the case fails if there is none, or if there is more
// than one.
TurnClientEvent one_event(Harness& h) {
    const auto ev = h.poll_event();
    REQUIRE(ev.has_value());
    CHECK(!h.poll_event().has_value());
    return *ev;
}

// How far in the future the client's wake-up is; the case fails if it has none.
Seconds wake_in(Harness& h) {
    const auto wake = h.tc.poll_timeout();
    REQUIRE(wake.has_value());
    return std::chrono::duration_cast<Seconds>(*wake - TurnClientTestAccess::get_now());
}

// The Allocate failed on its success: one Error names `missing`, no allocation
// is reported or kept, and the client is Idle with nothing armed and no
// transaction left -- so a plain Allocate goes out next and is granted like
// any other.
void check_allocate_failed(Harness& h, const char* missing) {
    const auto ev = one_event(h);
    CHECK(ev.kind == TurnClientEvent::Kind::Error);
    CHECK(ev.error.category == ErrorCategory::Parse);
    CHECK(ev.error.code == 0);
    CHECK(ev.error.message ==
          std::optional<std::string>{std::string{"Allocate success without "} + missing});
    CHECK(!h.tc.allocated());
    CHECK(!h.tc.closed());
    CHECK(!h.tc.relayed_address().has_value());
    CHECK(!h.tc.poll_timeout().has_value());
    CHECK(!h.tc.poll_write().has_value());

    // Nothing of the failed Allocate is kept. The application asks again: the
    // request goes out signed, with the nonce the challenge gave before, is
    // granted another address and another lifetime, and reports exactly those.
    h.send(make_cmd(TurnClientCmd::Kind::Allocate));
    const auto again = turn_txn_of(to_span(one_request(h)));
    h.deliver(sign(make_alloc_success(again, kRelayed, kSrflx, 300)));
    const auto allocated = one_event(h);
    CHECK(allocated.kind == TurnClientEvent::Kind::Allocated);
    CHECK(allocated.relayed == kRelayed);
    CHECK(allocated.srflx == kSrflx);
    CHECK(allocated.lifetime == 300);
    CHECK(h.tc.relayed_address() == std::optional<TransportAddress>{kRelayed});
    // A 300 s grant is refreshed 60 s before it ends.
    CHECK(wake_in(h) == Seconds{240});
}

// `bytes`, which MESSAGE-INTEGRITY already covers, with one more attribute
// after it: one the integrity does not cover, and which RFC 8489 §9 has an
// agent ignore.
Bytes then_attr_after_integrity(Bytes bytes, std::uint16_t type) {
    const auto body = byoio::core::load_be16(byoio::core::as_u8(bytes.data()) + 2) + 8;
    bytes[2] = static_cast<std::byte>(body >> 8);
    bytes[3] = static_cast<std::byte>(body & 0xFF);
    const std::byte tlv[]{static_cast<std::byte>(type >> 8),
                          static_cast<std::byte>(type & 0xFF),
                          std::byte{0x00},
                          std::byte{0x04},
                          std::byte{0x01},
                          std::byte{0x00},
                          std::byte{0x00},
                          std::byte{0x00}};
    bytes.insert(bytes.end(), std::begin(tlv), std::end(tlv));
    return bytes;
}

}  // namespace

TEST_SUITE("TurnClient sans-IO: what a success must carry (RFC 8656 §7.2, §8.3)") {
    TEST_CASE("An Allocate success without XOR-RELAYED-ADDRESS fails the Allocate") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(sign(success(txn, kMethodAllocate, {}, kOtherSrflx, 600)));
        check_allocate_failed(h, "XOR-RELAYED-ADDRESS");
    }

    TEST_CASE("An Allocate success without XOR-MAPPED-ADDRESS fails the Allocate") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(sign(success(txn, kMethodAllocate, kOtherRelayed, {}, 600)));
        check_allocate_failed(h, "XOR-MAPPED-ADDRESS");
    }

    TEST_CASE("An Allocate success without LIFETIME fails the Allocate") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(sign(success(txn, kMethodAllocate, kOtherRelayed, kOtherSrflx, {})));
        check_allocate_failed(h, "LIFETIME");
    }

    TEST_CASE("An Allocate success with LIFETIME zero fails the Allocate") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // RFC 8656 §7.2 has the server grant its default lifetime or more: a
        // LIFETIME of zero grants none. Applied, it reported Allocated and
        // closed the allocation on the next tick.
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(sign(success(txn, kMethodAllocate, kOtherRelayed, kOtherSrflx, 0)));
        check_allocate_failed(h, "LIFETIME");
    }

    TEST_CASE(
        "A Refresh success without LIFETIME fails the refresh, and the allocation keeps its "
        "deadline") {
        bool with_lifetime = false;
        SUBCASE("without LIFETIME") {}
        SUBCASE("with LIFETIME, for contrast: the refresh is taken") {
            with_lifetime = true;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(sign(make_alloc_success(txn, kRelayed, kSrflx, 600)));
        CHECK(one_event(h).kind == TurnClientEvent::Kind::Allocated);

        // A 600 s grant is refreshed 60 s before it ends: the request goes out
        // by itself then.
        h.advance(Seconds{540});
        const auto request = one_request(h);
        const auto decoded = byoio::turn::decode(to_span(request));
        REQUIRE(decoded);
        CHECK(decoded.value().method == kMethodRefresh);
        h.deliver(sign(success(decoded.value().txn_id, kMethodRefresh, {}, {},
                               with_lifetime ? std::optional<std::uint32_t>{300} : std::nullopt)));
        const auto ev = one_event(h);
        if (with_lifetime) {
            CHECK(ev.kind == TurnClientEvent::Kind::AllocationRefreshed);
            CHECK(ev.lifetime == 300);
            CHECK(wake_in(h) == Seconds{240});
        } else {
            CHECK(ev.kind == TurnClientEvent::Kind::Error);
            CHECK(ev.error.category == ErrorCategory::Parse);
            CHECK(ev.error.message ==
                  std::optional<std::string>{"Refresh success without LIFETIME"});
            // The allocation is as it was: its address, and the deadline the
            // Allocate set, 600 s from it. No refresh is armed.
            CHECK(h.tc.allocated());
            CHECK(h.tc.relayed_address() == std::optional<TransportAddress>{kRelayed});
            CHECK(wake_in(h) == Seconds{60});
            h.advance(Seconds{60});
            CHECK(one_event(h).kind == TurnClientEvent::Kind::AllocationClosed);
            CHECK(h.tc.closed());
        }
    }

    // RFC 8656 §8.2 has a Refresh success carry "the current value of the
    // time-to-expiry timer". A zero is the server's word that the allocation
    // is over: no renewal is reported, and the allocation closes on the
    // response. Reported as a renewal of no seconds, it closed on the next
    // timer tick, and the client was allocated() until then. The event says
    // why it closed.
    TEST_CASE(
        "A Refresh success with LIFETIME zero reports no renewal and closes the allocation at "
        "once") {
        int which = 0;
        SUBCASE("the refresh a timer fired at second 540") {}
        SUBCASE("a Refresh command with no lifetime") {
            which = 1;
        }
        SUBCASE("a Refresh command for 300 seconds") {
            which = 2;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(sign(make_alloc_success(txn, kRelayed, kSrflx, 600)));
        CHECK(one_event(h).kind == TurnClientEvent::Kind::Allocated);

        TxnId request{};
        if (which == 0) {
            // A 600 s grant is refreshed 60 s before it ends.
            h.advance(Seconds{540});
            request = turn_txn_of(to_span(one_request(h)));
        } else {
            h.send(make_cmd(TurnClientCmd::Kind::Refresh, {}, 0, {},
                            which == 2 ? std::optional<std::uint32_t>{300} : std::nullopt));
            request = turn_txn_of(to_span(one_request(h)));
        }
        h.deliver(sign(success(request, kMethodRefresh, {}, {}, 0)));
        // One event, and it says why. Nothing is armed or left to send, and
        // nothing more is taken.
        const auto ev = one_event(h);
        CHECK(ev.kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(ev.error.category == ErrorCategory::Transaction);
        CHECK(ev.error.code == 0);
        CHECK(ev.error.message ==
              std::optional<std::string>{"allocation gone: a Refresh was granted no lifetime"});
        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(!h.tc.poll_write().has_value());
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        CHECK(
            !h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendTo, peer, 0, Bytes{std::byte{1}}))
                 .has_value());
    }

    // The Refresh that was pending when a Delete started is answered with
    // LIFETIME zero. The Delete reports the end: its own reply closes the
    // allocation, and a failed one closes it too, after the Error that says
    // it failed. The zero is said, as an Error, and no renewal is.
    TEST_CASE(
        "An ordinary Refresh answered with LIFETIME zero while a Delete is in flight leaves the "
        "Delete alone") {
        bool deleted = true;
        SUBCASE("the Delete's success closes the allocation") {}
        SUBCASE("a failed Delete: the allocation closes after its Error") {
            deleted = false;
        }
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(sign(make_alloc_success(txn, kRelayed, kSrflx, 600)));
        CHECK(one_event(h).kind == TurnClientEvent::Kind::Allocated);

        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto refresh = turn_txn_of(to_span(one_request(h)));
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        const auto deleting = turn_txn_of(to_span(one_request(h)));
        h.deliver(sign(success(refresh, kMethodRefresh, {}, {}, 0)));
        // Said as one Error: no renewal, and the client neither closed nor
        // allocated, the Delete being in flight.
        const auto said = one_event(h);
        CHECK(said.kind == TurnClientEvent::Kind::Error);
        CHECK(said.error.category == ErrorCategory::Transaction);
        CHECK(said.error.code == 0);
        CHECK(said.error.message ==
              std::optional<std::string>{"Refresh success with LIFETIME zero"});
        CHECK(!h.tc.closed());
        CHECK(!h.tc.allocated());
        if (deleted) {
            // Still in flight: its own reply is what closes, and says nothing
            // of a grant, as the Delete's success does.
            h.deliver(sign(success(deleting, kMethodRefresh, {}, {}, 0)));
            const auto ev = one_event(h);
            CHECK(ev.kind == TurnClientEvent::Kind::AllocationClosed);
            CHECK(ev.error.category == ErrorCategory::Ok);
            CHECK(!ev.error.message.has_value());
            CHECK(h.tc.closed());
        } else {
            // Still in flight: its failure is reported, and what the server
            // said stands. The allocation is closed after the Error, with no
            // tick in between: nothing is returned to, nothing is armed, and
            // no Send is taken.
            h.deliver(sign(make_error(deleting, kMethodRefresh, 400, "Bad Request")));
            // The Error first, and after it the one event that ends the
            // allocation.
            const auto failed = h.poll_event();
            REQUIRE(failed.has_value());
            CHECK(failed->kind == TurnClientEvent::Kind::Error);
            CHECK(failed->error.category == ErrorCategory::Transaction);
            CHECK(failed->error.code == 400);
            CHECK(failed->error.message == std::optional<std::string>{"Bad Request"});
            const auto ev = one_event(h);
            CHECK(ev.kind == TurnClientEvent::Kind::AllocationClosed);
            CHECK(ev.error.category == ErrorCategory::Transaction);
            CHECK(ev.error.code == 0);
            CHECK(ev.error.message ==
                  std::optional<std::string>{"allocation gone: a Refresh was granted no lifetime"});
            CHECK(h.tc.closed());
            CHECK(!h.tc.poll_timeout().has_value());
            CHECK(!h.tc.poll_write().has_value());
            const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
            CHECK(!h.tc.handle_write(
                           make_cmd(TurnClientCmd::Kind::SendTo, peer, 0, Bytes{std::byte{1}}))
                       .has_value());
        }
    }

    TEST_CASE("The Delete's own success needs no LIFETIME") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(sign(make_alloc_success(txn, kRelayed, kSrflx, 600)));
        CHECK(one_event(h).kind == TurnClientEvent::Kind::Allocated);

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        const auto request = one_request(h);
        const auto decoded = byoio::turn::decode(to_span(request));
        REQUIRE(decoded);
        CHECK(decoded.value().method == kMethodRefresh);
        h.deliver(sign(success(decoded.value().txn_id, kMethodRefresh, {}, {}, {})));
        CHECK(one_event(h).kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
    }

    TEST_CASE("A plain Allocate granted an IPv4 relayed address: no other family is said") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(sign(make_alloc_success(txn, kRelayed, kSrflx, 600)));
        const auto ev = one_event(h);
        CHECK(ev.kind == TurnClientEvent::Kind::Allocated);
        CHECK(!ev.other_address_family);
    }

    TEST_CASE("A plain Allocate granted an IPv6 relayed address: Allocated says so") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // RFC 8656 §7.2: asked for no family, the server allocates an IPv4
        // relayed transport address, or answers 440.
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(sign(success(txn, kMethodAllocate, kRelayed6, kSrflx, 600)));
        const auto ev = one_event(h);
        CHECK(ev.kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev.other_address_family);
        CHECK(ev.relayed == kRelayed6);
        CHECK(h.tc.allocated());
    }

    TEST_CASE(
        "An Allocate with a RESERVATION-TOKEN granted an address of either family: no other "
        "family is said") {
        // The port a token reserved decides its own family; none is asked.
        const bool six = GENERATE(false, true);
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn =
            challenged(h, make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, {}, {}, kToken));
        h.deliver(sign(success(txn, kMethodAllocate, six ? kRelayed6 : kRelayed, kSrflx, 600)));
        const auto ev = one_event(h);
        CHECK(ev.kind == TurnClientEvent::Kind::Allocated);
        CHECK(!ev.other_address_family);
    }

    // RFC 8489 §6.3.3 has a success carrying an unknown comprehension-required
    // attribute discarded, but §9 has an agent ignore what follows
    // MESSAGE-INTEGRITY: one there is not read, and the success stands.
    TEST_CASE(
        "An Allocate success with an unknown comprehension-required attribute after "
        "MESSAGE-INTEGRITY is taken") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        h.deliver(then_attr_after_integrity(
            sign(success(txn, kMethodAllocate, kRelayed, kSrflx, 600)), 0x7FFE));
        const auto ev = one_event(h);
        CHECK(ev.kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev.relayed == kRelayed);
        CHECK(h.tc.allocated());
    }
    // RFC 8489 §6.3.3 has a client ignore a mapped address of a family it
    // does not support; the decoders leave such an address out of a response.
    // So the success is one without the attribute, and the Allocate fails as
    // one, at once. Until it was so, the response did not decode, and the
    // Allocate went on retransmitting to a timeout.
    TEST_CASE(
        "An Allocate success whose XOR-RELAYED-ADDRESS names a family no reader reads fails the "
        "Allocate") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        // 0x04 is defined by no RFC.
        const auto odd = with_address_family(success(txn, kMethodAllocate, kRelayed, kSrflx, 600),
                                             kAttrXorRelayedAddress, 0x04);
        // What the message is: a success with no relayed address, its mapped
        // address as it was.
        const auto decoded = byoio::turn::decode(to_span(odd));
        REQUIRE(decoded);
        CHECK(count_attr(decoded.value(), kAttrXorRelayedAddress) == 0);
        CHECK(count_attr(decoded.value(), kAttrXorMappedAddress) == 1);
        h.deliver(sign(odd));
        check_allocate_failed(h, "XOR-RELAYED-ADDRESS");
    }

    TEST_CASE(
        "An Allocate success whose XOR-MAPPED-ADDRESS names a family no reader reads fails the "
        "Allocate") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto txn = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate));
        const auto odd = with_address_family(success(txn, kMethodAllocate, kRelayed, kSrflx, 600),
                                             kAttrXorMappedAddress, 0x04);
        const auto decoded = byoio::turn::decode(to_span(odd));
        REQUIRE(decoded);
        CHECK(count_attr(decoded.value(), kAttrXorRelayedAddress) == 1);
        CHECK(count_attr(decoded.value(), kAttrXorMappedAddress) == 0);
        h.deliver(sign(odd));
        check_allocate_failed(h, "XOR-MAPPED-ADDRESS");
    }
}
