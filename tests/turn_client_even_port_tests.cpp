// An even relayed port asked for by this library's client (RFC 8656 §7.1,
// §18.7). A command that sets even_port puts EVEN-PORT in the Allocate, its R
// bit the command's reserve_pair, and the attribute is still there after a
// 401 or a 438 re-issues the request. Three combinations are refused before
// anything is built, as §7.1 rules them out: EVEN-PORT with a
// RESERVATION-TOKEN, a REQUESTED-ADDRESS-FAMILY with one, and an R bit with
// no EVEN-PORT to ride in. A success that carries a RESERVATION-TOKEN reports
// it in the Allocated event, for a later Allocate from another transport
// address; a 508 is reported and leaves the client Idle (§7.4), for the
// application to ask once more without the attribute. The Allocated event
// says what a success did not give of what the request asked (§7.2): an odd
// port for EVEN-PORT, no token for the R bit, another family than the one
// requested; the allocation stands all the same. The server's side of
// the same attribute is turn_server_even_port_tests.cpp; the two together are
// in netsim_turn_tests.cpp, and against coturn in tests/run_coturn_auth.py.
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/stun/attr.hpp"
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

const TransportAddress kRelayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
const TransportAddress kSrflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
constexpr std::uint64_t kToken = 0x0123456789ABCDEFULL;
// An odd relayed port, and relayed and mapped addresses on IPv6.
const TransportAddress kOdd = TransportAddress::ipv4({198, 51, 100, 50}, 50001);
const TransportAddress kRelayed6 =
    TransportAddress::ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 50000);
const TransportAddress kSrflx6 =
    TransportAddress::ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}, 32853);

// EVEN-PORT on the wire (§18.7): type, length one, the value, three of padding.
const Bytes kEvenR0 = from_hex("0018000100000000");
const Bytes kEvenR1 = from_hex("0018000180000000");

// An Allocate command, its even_port and reserve_pair as given.
TurnClientCmd allocate(bool even_port, bool reserve_pair = false) {
    auto cmd = make_cmd(TurnClientCmd::Kind::Allocate);
    cmd.even_port = even_port;
    cmd.reserve_pair = reserve_pair;
    return cmd;
}

// The one request the client has queued, with its bytes: the case fails if
// there is none, or if there is more than one.
struct Request {
    Bytes bytes;
    TurnMessage message;
    TxnId txn;
};

Request one_request(Harness& h) {
    const auto out = h.drain_one();
    CHECK(!h.tc.poll_write().has_value());
    auto decoded = byoio::turn::decode(to_span(out.bytes));
    REQUIRE(decoded);
    return Request{out.bytes, std::move(decoded.value()), turn_txn_of(to_span(out.bytes))};
}

// What a request asks of the relayed port: nothing (no EVEN-PORT), or the
// attribute's R bit.
std::optional<bool> even_port_asked(const TurnMessage& m) {
    std::optional<bool> asked;
    std::size_t count = 0;
    for (const auto& a : m.attrs) {
        if (a.type == kAttrEvenPort) {
            const auto* v = std::get_if<EvenPort>(&a.value);
            REQUIRE(v != nullptr);
            asked = v->reserve;
            ++count;
        }
    }
    CHECK(count <= 1);
    return asked;
}

// How many attributes of this type the message holds.
std::size_t count_attr(const TurnMessage& m, std::uint16_t type) {
    return static_cast<std::size_t>(std::count_if(
        m.attrs.begin(), m.attrs.end(), [type](const TurnAttr& a) { return a.type == type; }));
}

// The types of a message's attributes, in their order on the wire.
std::vector<std::uint16_t> attr_types(const TurnMessage& m) {
    std::vector<std::uint16_t> types;
    types.reserve(m.attrs.size());
    for (const auto& a : m.attrs) types.push_back(a.type);
    return types;
}

// Whether `bytes` holds `part` in order.
bool holds(const Bytes& bytes, const Bytes& part) {
    return std::search(bytes.begin(), bytes.end(), part.begin(), part.end()) != bytes.end();
}

// The 401 dance for `cmd`: the request, the challenge, and the request as it
// is re-issued under the challenge's credentials.
Request challenged(Harness& h, TurnClientCmd cmd) {
    h.send(std::move(cmd));
    const auto first = one_request(h);
    h.deliver(
        make_error(first.txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
    CHECK(!h.poll_event().has_value());
    return one_request(h);
}

// An Allocate success with a RESERVATION-TOKEN, the answer to a reserved pair.
Bytes make_alloc_success_with_token(TxnId txn, TransportAddress relayed, TransportAddress srflx,
                                    std::uint32_t lifetime, std::uint64_t token) {
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorRelayedAddress, TurnAttrValue{XorRelayedAddress{relayed}}});
    m.attrs.push_back(shared_attr(kAttrXorMappedAddress, AttrValue{XorMappedAddr{srflx}}));
    m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{lifetime}}});
    m.attrs.push_back({kAttrReservationToken, TurnAttrValue{ReservationToken{token}}});
    return unwrap(byoio::turn::encode(m));
}

// A command refused before the wire: it comes back Invalid with `words` in
// its message, and the client is as it was -- Idle, nothing queued, no wake-up
// and no event -- so that a plain Allocate goes out next.
void check_refused(Harness& h, TurnClientCmd cmd, const char* words) {
    const auto refused = h.tc.handle_write(std::move(cmd));
    REQUIRE(!refused);
    CHECK(refused.error().category == ErrorCategory::Invalid);
    CHECK(refused.error().message.value_or("").find(words) != std::string::npos);
    CHECK(!h.tc.poll_write().has_value());
    CHECK(!h.tc.poll_event().has_value());
    CHECK(!h.tc.poll_timeout().has_value());
    CHECK(!h.tc.allocated());
    h.send(make_cmd(TurnClientCmd::Kind::Allocate));
    const auto next = one_request(h);
    CHECK(even_port_asked(next.message) == std::nullopt);
}

// What an Allocated event says of what the request asked and the success did
// not give (RFC 8656 §7.2): its three flags.
struct Said {
    bool odd_port;
    bool no_reservation_token;
    bool other_address_family;
    bool operator==(const Said&) const = default;
};
constexpr Said kNothingSaid{false, false, false};

// What the one event after an Allocate success says; the case fails if there
// is none, if it is not Allocated, or if another follows it.
Said said_of(const std::optional<TurnClientEvent>& ev) {
    REQUIRE(ev.has_value());
    REQUIRE(ev->kind == TurnClientEvent::Kind::Allocated);
    return Said{ev->odd_port, ev->no_reservation_token, ev->other_address_family};
}

}  // namespace

TEST_SUITE("TurnClient sans-IO: an even relayed port (RFC 8656 §7.1)") {
    TEST_CASE("An Allocate that asks for no port in particular carries no EVEN-PORT") {
        TurnClientTestAccess::set_now(TimePoint{});
        bool with_the_rest = false;
        SUBCASE("the command as it is written with nothing but its kind") {}
        SUBCASE("a requested address family and a lifetime") {
            with_the_rest = true;
        }
        Harness h;
        h.send(with_the_rest ? make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, 600, kFamilyIpv4)
                             : make_cmd(TurnClientCmd::Kind::Allocate));
        const auto request = one_request(h);
        CHECK(request.message.method == kMethodAllocate);
        CHECK(even_port_asked(request.message) == std::nullopt);
        CHECK(!holds(request.bytes, kEvenR0));
        CHECK(!holds(request.bytes, kEvenR1));
        CHECK(count_attr(request.message, kAttrRequestedTransport) == 1);
    }

    TEST_CASE("even_port: the Allocate carries EVEN-PORT with R = 0 and nothing else new") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(allocate(true));
        const auto request = one_request(h);
        CHECK(even_port_asked(request.message) == std::optional<bool>{false});
        CHECK(holds(request.bytes, kEvenR0));
        CHECK(!holds(request.bytes, kEvenR1));
        CHECK(count_attr(request.message, kAttrRequestedTransport) == 1);
        CHECK(count_attr(request.message, kAttrReservationToken) == 0);
        CHECK(count_attr(request.message, kAttrRequestedAddressFamily) == 0);
        CHECK(count_attr(request.message, kAttrLifetime) == 0);
    }

    TEST_CASE("even_port with reserve_pair: EVEN-PORT with the R bit") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(allocate(true, true));
        const auto request = one_request(h);
        CHECK(even_port_asked(request.message) == std::optional<bool>{true});
        CHECK(holds(request.bytes, kEvenR1));
        CHECK(!holds(request.bytes, kEvenR0));
    }

    TEST_CASE("EVEN-PORT comes after the transport the family and the lifetime") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        auto cmd = allocate(true, true);
        cmd.requested_family = kFamilyIpv4;
        cmd.lifetime = 300;
        h.send(std::move(cmd));
        const auto request = one_request(h);
        CHECK(attr_types(request.message) ==
              std::vector<std::uint16_t>{kAttrRequestedTransport, kAttrRequestedAddressFamily,
                                         kAttrLifetime, kAttrEvenPort});
    }

    TEST_CASE("What RFC 8656 §7.1 rules out is refused before the wire") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        SUBCASE("EVEN-PORT with a RESERVATION-TOKEN") {
            auto cmd = allocate(true);
            cmd.reservation_token = kToken;
            check_refused(h, std::move(cmd), "reservation token");
        }
        SUBCASE("a requested address family with a RESERVATION-TOKEN") {
            auto cmd = make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, {}, kFamilyIpv4, kToken);
            check_refused(h, std::move(cmd), "reservation token");
        }
        SUBCASE("the R bit with no EVEN-PORT to ride in") {
            check_refused(h, allocate(false, true), "R bit");
        }
        SUBCASE("a lifetime beside EVEN-PORT is no refusal") {
            // The one combination of these fields that is allowed goes out.
            auto cmd = allocate(true, true);
            cmd.lifetime = 300;
            h.send(std::move(cmd));
            const auto request = one_request(h);
            CHECK(even_port_asked(request.message) == std::optional<bool>{true});
            CHECK(count_attr(request.message, kAttrLifetime) == 1);
        }
    }

    TEST_CASE(
        "After a 401 and after a 438 the re-issued Allocate carries EVEN-PORT with its R bit") {
        const bool reserve = GENERATE(false, true);
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto signed_request = challenged(h, allocate(true, reserve));
        CHECK(even_port_asked(signed_request.message) == std::optional<bool>{reserve});
        CHECK(holds(signed_request.bytes, reserve ? kEvenR1 : kEvenR0));

        h.deliver(make_error(signed_request.txn, kMethodAllocate, 438, "Stale Nonce", "example.org",
                             "nonce456"));
        CHECK(!h.poll_event().has_value());
        const auto re_issued = one_request(h);
        CHECK(re_issued.txn != signed_request.txn);
        CHECK(even_port_asked(re_issued.message) == std::optional<bool>{reserve});
        CHECK(holds(re_issued.bytes, reserve ? kEvenR1 : kEvenR0));
        CHECK(count_attr(re_issued.message, kAttrReservationToken) == 0);
    }

    TEST_CASE("A success that carries a RESERVATION-TOKEN reports it in the Allocated event") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto request = challenged(h, allocate(true, true));
        h.deliver(sign(make_alloc_success_with_token(request.txn, kRelayed, kSrflx, 600, kToken)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev->reservation_token == std::optional<std::uint64_t>{kToken});
        CHECK(ev->relayed == kRelayed);
        CHECK(ev->srflx == kSrflx);
        CHECK(ev->lifetime == 600);
        CHECK(h.tc.allocated());
        CHECK(!h.poll_event().has_value());
    }

    TEST_CASE("A success with no RESERVATION-TOKEN reports none") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // Asked for the pair or not: what is reported is what the server sent.
        const bool reserve = GENERATE(false, true);
        const auto request = challenged(h, allocate(true, reserve));
        h.deliver(sign(make_alloc_success(request.txn, kRelayed, kSrflx, 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(!ev->reservation_token.has_value());
        CHECK(ev->relayed == kRelayed);
    }

    TEST_CASE(
        "The token one client is given goes into another client's Allocate and no EVEN-PORT with "
        "it") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness first;
        const auto request = challenged(first, allocate(true, true));
        first.deliver(
            sign(make_alloc_success_with_token(request.txn, kRelayed, kSrflx, 600, kToken)));
        const auto given = first.poll_event();
        REQUIRE(given.has_value());
        REQUIRE(given->reservation_token.has_value());

        // The reserved port is asked for from another transport address
        // (RFC 8656 §7.2): another client, with the token and nothing else.
        Harness second;
        auto cmd = make_cmd(TurnClientCmd::Kind::Allocate);
        cmd.reservation_token = given->reservation_token;
        cmd.lifetime = 300;
        second.send(std::move(cmd));
        const auto asked = one_request(second);
        CHECK(attr_types(asked.message) == std::vector<std::uint16_t>{kAttrRequestedTransport,
                                                                      kAttrLifetime,
                                                                      kAttrReservationToken});
        CHECK(!holds(asked.bytes, kEvenR0));
        CHECK(!holds(asked.bytes, kEvenR1));
        REQUIRE(count_attr(asked.message, kAttrReservationToken) == 1);
        for (const auto& a : asked.message.attrs) {
            if (a.type != kAttrReservationToken) continue;
            const auto* token = std::get_if<ReservationToken>(&a.value);
            REQUIRE(token != nullptr);
            CHECK(token->token == kToken);
        }
    }

    TEST_CASE(
        "508 to an Allocate that asked for an even port is reported and leaves the client Idle") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const bool reserve = GENERATE(false, true);
        const auto request = challenged(h, allocate(true, reserve));
        h.deliver(sign(make_error(request.txn, kMethodAllocate, 508, "Insufficient Capacity")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.code == 508);
        CHECK(!h.tc.allocated());
        CHECK(!h.tc.poll_write().has_value());
        CHECK(!h.tc.poll_timeout().has_value());

        // RFC 8656 §7.4: the client "MAY choose to remove or modify this
        // attribute and try again immediately". The application does, and the
        // next Allocate goes out at once, without EVEN-PORT.
        h.send(allocate(false));
        const auto again = one_request(h);
        CHECK(even_port_asked(again.message) == std::nullopt);
        CHECK(!holds(again.bytes, kEvenR0));
        CHECK(!holds(again.bytes, kEvenR1));
        h.deliver(sign(make_alloc_success(again.txn, kRelayed, kSrflx, 600)));
        const auto allocated = h.poll_event();
        REQUIRE(allocated.has_value());
        CHECK(allocated->kind == TurnClientEvent::Kind::Allocated);
    }

    TEST_CASE(
        "An even port asked and an odd one granted: Allocated says so, and the allocation stands") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // With the R bit the odd port comes with its token; without it, alone.
        const bool reserve = GENERATE(false, true);
        const auto request = challenged(h, allocate(true, reserve));
        if (reserve) {
            h.deliver(sign(make_alloc_success_with_token(request.txn, kOdd, kSrflx, 600, kToken)));
        } else {
            h.deliver(sign(make_alloc_success(request.txn, kOdd, kSrflx, 600)));
        }
        const auto ev = h.poll_event();
        CHECK(said_of(ev) == Said{true, false, false});
        REQUIRE(ev.has_value());
        CHECK(ev->relayed == kOdd);
        CHECK(ev->reservation_token ==
              (reserve ? std::optional<std::uint64_t>{kToken} : std::nullopt));
        // The allocation is the server's, on the port it chose: the client
        // holds it, and the application can delete it as it would any other.
        CHECK(h.tc.allocated());
        CHECK(h.tc.relayed_address() == std::optional<TransportAddress>{kOdd});
        h.send(make_cmd(TurnClientCmd::Kind::Refresh, {}, 0, {}, 0));
        const auto del = one_request(h);
        CHECK(del.message.method == kMethodRefresh);
        CHECK(count_attr(del.message, kAttrLifetime) == 1);
        for (const auto& a : del.message.attrs) {
            if (a.type != kAttrLifetime) continue;
            const auto* lifetime = std::get_if<Lifetime>(&a.value);
            REQUIRE(lifetime != nullptr);
            CHECK(lifetime->seconds == 0);
        }
    }

    TEST_CASE("The R bit asked and no token granted: Allocated says so") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // An odd port beside it is said too.
        const bool odd = GENERATE(false, true);
        const auto request = challenged(h, allocate(true, true));
        h.deliver(sign(make_alloc_success(request.txn, odd ? kOdd : kRelayed, kSrflx, 600)));
        CHECK(said_of(h.poll_event()) ==
              (odd ? Said{true, true, false} : Said{false, true, false}));
        CHECK(h.tc.allocated());
    }

    TEST_CASE("A family asked and another granted: Allocated says so") {
        TurnClientTestAccess::set_now(TimePoint{});
        // IPv6 asked and IPv4 granted, or the other way round.
        const bool six = GENERATE(false, true);
        Harness h;
        const auto request = challenged(h, make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, {},
                                                    six ? kFamilyIpv6 : kFamilyIpv4, {}));
        h.deliver(sign(make_alloc_success(request.txn, six ? kRelayed : kRelayed6, kSrflx, 600)));
        const auto ev = h.poll_event();
        CHECK(said_of(ev) == Said{false, false, true});
        REQUIRE(ev.has_value());
        CHECK(ev->relayed == (six ? kRelayed : kRelayed6));
        CHECK(h.tc.allocated());
    }

    TEST_CASE("A family asked and granted, the mapped address of another: nothing is said") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // REQUESTED-ADDRESS-FAMILY asks for the relayed address's family. The
        // mapped address is the 5-tuple's, and is not judged by what was asked.
        const auto request =
            challenged(h, make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, {}, kFamilyIpv6, {}));
        h.deliver(sign(make_alloc_success(request.txn, kRelayed6, kSrflx, 600)));
        CHECK(said_of(h.poll_event()) == kNothingSaid);
    }

    TEST_CASE("A token asked and an odd port granted: nothing is said") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // RFC 8656 §7.2: the port a token reserved is the one above an even
        // one, odd by design, and the request carries no EVEN-PORT to be
        // judged by.
        const auto request =
            challenged(h, make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, 300, {}, kToken));
        h.deliver(sign(make_alloc_success(request.txn, kOdd, kSrflx, 600)));
        CHECK(said_of(h.poll_event()) == kNothingSaid);
        CHECK(h.tc.relayed_address() == std::optional<TransportAddress>{kOdd});
    }

    TEST_CASE("What the request asked was granted, or nothing was asked: nothing is said") {
        TurnClientTestAccess::set_now(TimePoint{});
        bool even = true;
        bool reserve = false;
        std::optional<std::uint8_t> family;
        TransportAddress relayed = kRelayed;
        std::optional<std::uint64_t> token;
        SUBCASE("the R bit: an even port and a token") {
            reserve = true;
            token = kToken;
        }
        SUBCASE("an even port, alone") {}
        SUBCASE("the family asked, and granted") {
            even = false;
            family = kFamilyIpv4;
        }
        SUBCASE("nothing asked, an odd port and a token granted") {
            even = false;
            relayed = kOdd;
            token = kToken;
        }
        Harness h;
        auto cmd = make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, {}, family, {});
        cmd.even_port = even;
        cmd.reserve_pair = reserve;
        const auto request = challenged(h, std::move(cmd));
        h.deliver(
            sign(token ? make_alloc_success_with_token(request.txn, relayed, kSrflx, 600, *token)
                       : make_alloc_success(request.txn, relayed, kSrflx, 600)));
        CHECK(said_of(h.poll_event()) == kNothingSaid);
        CHECK(h.tc.allocated());
    }
}
