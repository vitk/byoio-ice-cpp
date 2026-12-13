// Even-port provisioning without a reservation (RFC 8656 §7.2). An Allocate
// with EVEN-PORT and R = 0 reaches the adapter with the action's even_port
// set; a relay socket on an even port completes the allocation, and one on an
// odd port -- from an adapter that did not read the flag -- is released and
// refused with 508, as a bind that failed is. The R bit, which asks for a
// reserved pair, is refused as before. The cases here drive the agent with
// relay events of chosen addresses. The bind itself, retried until the port
// is even, is the adapters' (examples/turn_echo.cpp and the server program of
// tests/interop_auth/), and coturn's own client is put against that one by
// tests/run_coturn_auth.py.
#include <chrono>
#include <cstdint>
#include <optional>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/turn/attr.hpp"
#include "byoio/turn/codec.hpp"
#include "byoio/turn/server.hpp"
#include "doctest.h"
#include "turn_server_support.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;

using namespace byoio::test;

namespace {

// An Allocate with EVEN-PORT, its R bit as given.
Bytes make_even_allocate(bool reserve) {
    auto message =
        byoio::turn::decode(to_span(make_allocate(random_txn_id(test_id_crypto), kProtoUdp)));
    REQUIRE(message);
    message.value().attrs.push_back({kAttrEvenPort, TurnAttrValue{EvenPort{reserve}}});
    return unwrap(byoio::turn::encode(message.value()));
}

// The fixture's `relayed` is on port 50000, an even one; this is the same
// host on the odd port after it.
const TransportAddress odd_relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50001);

TurnMessage answered(Harness<>& h) {
    return decode_resp(to_span(h.drain_one().bytes));
}

// The one action asked for so far, which is for a relay socket.
const ServerAction& the_relay_action(Harness<>& h) {
    REQUIRE(h.actions.size() == 1);
    REQUIRE(h.actions[0].kind == ServerAction::Kind::AllocateRelaySocket);
    return h.actions[0];
}

}  // namespace

// RFC 8656 §7.2: of an EVEN-PORT with the R bit set to 0 the server "allocates
// a relayed transport address with an even port number". The agent has no
// sockets, so the adapter is asked, and told.
TEST_CASE("EVEN-PORT with R = 0: the adapter is asked for a relay socket, even_port set") {
    Harness h;
    h.deliver(client, make_even_allocate(false));
    const auto& action = the_relay_action(h);
    CHECK(action.even_port);
    CHECK(action.client == client);
    CHECK(action.family == kFamilyIpv4);
    CHECK(action.operation != 0);
    // Nothing is answered until the adapter has bound a socket.
    CHECK(!h.try_write().has_value());
    // The flag's default: an action built with nothing said asks for no even
    // port. The agent fills every field itself, so this is the only place the
    // default is read.
    CHECK(ServerAction{}.even_port == false);
}

// An Allocate that asks for no even port: the flag is clear, and an odd port
// is no reason to refuse one.
TEST_CASE("An Allocate without EVEN-PORT asks for any relay port") {
    Harness h;
    h.deliver(client, make_allocate(random_txn_id(test_id_crypto)));
    CHECK(the_relay_action(h).even_port == false);
    h.relay_bound(client, odd_relayed);
    const auto response = answered(h);
    CHECK(response.cls == MsgClass::Success);
    CHECK(xor_relayed_of(response) == odd_relayed);
    REQUIRE(h.actions.size() == 1);  // nothing released
}

TEST_CASE("EVEN-PORT with R = 0: a relay socket on an even port completes the allocation") {
    Harness h;
    h.deliver(client, make_even_allocate(false));
    h.relay_bound(client, relayed);  // port 50000
    const auto response = answered(h);
    CHECK(response.cls == MsgClass::Success);
    CHECK(xor_relayed_of(response) == relayed);
    CHECK(lifetime_of(response) == 600);
    REQUIRE(h.actions.size() == 1);  // the socket is kept, nothing released
    // And the allocation is the 5-tuple's now: a second Allocate on it is a 437.
    h.deliver(client, make_allocate(random_txn_id(test_id_crypto)));
    CHECK(error_code_of(answered(h)) == 437);
}

TEST_CASE("EVEN-PORT with R = 0: a relay socket on an odd port is released and refused with 508") {
    Harness h;
    h.deliver(client, make_even_allocate(false));
    h.actions.clear();
    h.relay_bound(client, odd_relayed);
    const auto response = answered(h);
    CHECK(response.cls == MsgClass::Error);
    CHECK(error_code_of(response) == 508);
    // The socket the adapter bound is released...
    REQUIRE(h.actions.size() == 1);
    CHECK(h.actions[0].kind == ServerAction::Kind::FreeRelaySocket);
    CHECK(h.actions[0].relayed == odd_relayed);
    // ... and nothing is allocated: the 5-tuple takes a new Allocate, which
    // asks the adapter again, with the flag.
    h.actions.clear();
    h.deliver(client, make_even_allocate(false));
    CHECK(the_relay_action(h).even_port);
}

// An adapter that finds no even port reports a failure; the 508 is the same,
// and the request is not left in flight: the same Allocate sent again asks
// the adapter again, with the flag. The 508 answered a request that carried
// no integrity, so none is cached for it (RFC 8489 §6.3.1).
TEST_CASE("EVEN-PORT with R = 0: no relay socket is refused with 508") {
    Harness h;
    const auto allocate = make_even_allocate(false);
    h.deliver(client, allocate);
    h.actions.clear();
    h.relay_error(client);
    CHECK(error_code_of(answered(h)) == 508);
    CHECK(h.actions.empty());
    h.deliver(client, allocate);
    CHECK(the_relay_action(h).even_port);
}

// The granted allocation is not left in flight, waiting for an adapter that
// has already reported: once its cached response is gone, the same Allocate
// is answered -- 437, the 5-tuple having an allocation -- and not dropped as
// a retransmission of one still pending.
TEST_CASE("EVEN-PORT with R = 0: the granted allocation is not left in flight") {
    Harness h;
    const auto allocate = make_even_allocate(false);
    h.deliver(client, allocate);
    h.relay_bound(client, relayed);
    CHECK(answered(h).cls == MsgClass::Success);
    // While the response is cached, the request again has it again (RFC 8489
    // §6.3.1).
    h.deliver(client, allocate);
    CHECK(answered(h).cls == MsgClass::Success);
    // The cached response lives 40 seconds; the allocation, 600.
    h.advance(std::chrono::seconds{41});
    h.deliver(client, allocate);
    CHECK(error_code_of(answered(h)) == 437);
}

// RFC 8656 §7.2, step 8 looks at the R bit: a reserved pair of ports and a
// token back are more than an even port, and are refused before the adapter
// is asked.
TEST_CASE("EVEN-PORT with the R bit: refused with 508, the adapter not asked") {
    Harness h;
    h.deliver(client, make_even_allocate(true));
    CHECK(h.actions.empty());
    CHECK(error_code_of(answered(h)) == 508);
}

// Step 8 asks a 400 for the R bit together with ADDITIONAL-ADDRESS-FAMILY and
// for no other EVEN-PORT: with R = 0 the two are not that 400. The second
// family is what is refused then, with 508 (step 9), and no socket is bound.
TEST_CASE("EVEN-PORT with R = 0 and ADDITIONAL-ADDRESS-FAMILY: 508, not the 400 of the R bit") {
    auto message = byoio::turn::decode(to_span(make_even_allocate(false)));
    REQUIRE(message);
    message.value().attrs.push_back(
        {kAttrAdditionalAddressFamily, TurnAttrValue{AdditionalAddressFamily{kFamilyIpv6}}});
    Harness h;
    h.deliver(client, unwrap(byoio::turn::encode(message.value())));
    CHECK(h.actions.empty());
    CHECK(error_code_of(answered(h)) == 508);
}

// The two attributes are no conflict: step 8 of RFC 8656 §7.2 asks what an
// EVEN-PORT with the R bit goes with, and REQUESTED-ADDRESS-FAMILY is not it.
TEST_CASE("EVEN-PORT with R = 0 and REQUESTED-ADDRESS-FAMILY: both reach the adapter") {
    std::uint8_t family = kFamilyIpv4;
    SUBCASE("IPv4") {}
    SUBCASE("IPv6") {
        family = kFamilyIpv6;
    }
    auto message = byoio::turn::decode(to_span(make_even_allocate(false)));
    REQUIRE(message);
    message.value().attrs.push_back(
        {kAttrRequestedAddressFamily, TurnAttrValue{RequestedAddressFamily{family}}});
    Harness h;
    h.agent.set_supports_ipv6(true);  // a relay socket of either family is this server's to bind
    h.deliver(client, unwrap(byoio::turn::encode(message.value())));
    const auto& action = the_relay_action(h);
    CHECK(action.even_port);
    CHECK(action.family == family);
    CHECK(!h.try_write().has_value());
}

TEST_CASE("EVEN-PORT with R = 0 and a family the server has not: 440, the adapter not asked") {
    auto message = byoio::turn::decode(to_span(make_even_allocate(false)));
    REQUIRE(message);
    message.value().attrs.push_back(
        {kAttrRequestedAddressFamily, TurnAttrValue{RequestedAddressFamily{kFamilyIpv6}}});
    Harness h;  // IPv6 is not supported by default
    h.deliver(client, unwrap(byoio::turn::encode(message.value())));
    CHECK(error_code_of(answered(h)) == 440);
    CHECK(h.actions.empty());
}

// The R bit asks for a reserved pair, which is step 8's 508; the family is
// step 7's, and is answered first (RFC 8656 §7.2). It was the other way round:
// the reserved pair's 508 covered a family the server has not, where a
// request without the R bit was answered 440.
TEST_CASE("EVEN-PORT with the R bit: the family is answered before the reserved pair") {
    auto message = byoio::turn::decode(to_span(make_even_allocate(true)));
    REQUIRE(message);
    message.value().attrs.push_back(
        {kAttrRequestedAddressFamily, TurnAttrValue{RequestedAddressFamily{kFamilyIpv6}}});
    bool has_ipv6 = false;  // the default: no relay socket of that family
    SUBCASE("a family the server has not: 440") {}
    SUBCASE("a family the server has: 508, for the reserved pair") {
        has_ipv6 = true;
    }
    Harness h;
    if (has_ipv6) h.agent.set_supports_ipv6(true);
    h.deliver(client, unwrap(byoio::turn::encode(message.value())));
    CHECK(error_code_of(answered(h)) == (has_ipv6 ? 508u : 440u));
    CHECK(h.actions.empty());  // nothing is bound for either
}
