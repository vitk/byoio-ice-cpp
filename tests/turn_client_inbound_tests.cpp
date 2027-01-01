// What the TURN client lets in from the server: a Data indication and a
// ChannelData (RFC 8656 §11.4, §11.6, §12.6). Each is delivered exactly while
// the client believes there is an active permission for that peer -- installed
// by a CreatePermission's or a ChannelBind's success, its lifetime not past,
// on an allocation the server has not said is over -- and a ChannelData also
// while its binding stands. A Data indication is said as what it carries: one
// with an ICMP attribute as an ICMP from the peer, one with neither a DATA nor
// an ICMP attribute as nothing. The cases are the states a client can be in,
// each with the messages let into it.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/null_crypto.hpp"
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

const TransportAddress kPeer = TransportAddress::ipv4({203, 0, 113, 10}, 4000);
const TransportAddress kOther = TransportAddress::ipv4({203, 0, 113, 11}, 4000);
constexpr std::uint16_t kChannel = 0x4100;
const Bytes kPayload = from_hex("5254504f");  // "RRPO"

// A Data indication: always XOR-PEER-ADDRESS, and DATA.
Bytes indication(TransportAddress peer, Bytes data) {
    TurnMessage m;
    m.method = kMethodData;
    m.cls = MsgClass::Indication;
    m.txn_id = random_txn_id(test_id_crypto);
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
    m.attrs.push_back({kAttrData, TurnAttrValue{Data{std::move(data)}}});
    return unwrap(byoio::turn::encode(m));
}

// An ICMP error as a server relays one (RFC 8656 §11.5, §18.13): destination
// unreachable, fragmentation needed and DF set, with the next-hop link's MTU,
// 1500, in the attribute's Error Data.
const Icmp kIcmp{3, 4, from_hex("000005dc")};

// A Data indication carrying what the case names: XOR-PEER-ADDRESS always,
// then a DATA attribute and an ICMP attribute as given, in that order. Null
// is an attribute left out.
Bytes about(TransportAddress peer, const Bytes* data, const Icmp* icmp) {
    TurnMessage m;
    m.method = kMethodData;
    m.cls = MsgClass::Indication;
    m.txn_id = random_txn_id(test_id_crypto);
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
    if (data) m.attrs.push_back({kAttrData, TurnAttrValue{Data{*data}}});
    if (icmp) m.attrs.push_back({kAttrIcmp, TurnAttrValue{*icmp}});
    return unwrap(byoio::turn::encode(m));
}

// The same with the ICMP attribute ahead of the DATA one.
Bytes about_icmp_first(TransportAddress peer, const Bytes& data, const Icmp& icmp) {
    TurnMessage m;
    m.method = kMethodData;
    m.cls = MsgClass::Indication;
    m.txn_id = random_txn_id(test_id_crypto);
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
    m.attrs.push_back({kAttrIcmp, TurnAttrValue{icmp}});
    m.attrs.push_back({kAttrData, TurnAttrValue{Data{data}}});
    return unwrap(byoio::turn::encode(m));
}

Bytes channel_data(Bytes data) {
    return make_channel_data(kChannel, std::move(data));
}

// What letting one message in made the client say, drained.
std::vector<TurnClientEvent> let_in(Harness& h, Bytes bytes) {
    h.deliver(std::move(bytes));
    std::vector<TurnClientEvent> out;
    while (auto ev = h.poll_event()) out.push_back(std::move(*ev));
    return out;
}

// A Refresh success, as answers the Delete and an ordinary Refresh.
Bytes refresh_success(TxnId txn, std::uint32_t lifetime) {
    TurnMessage m;
    m.method = kMethodRefresh;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{lifetime}}});
    return unwrap(byoio::turn::encode(m));
}

// A client with an allocation, and a permission for the peer, said by its
// request's success.
Harness with_permission() {
    Harness h;
    allocate_ok(h, 3600);
    h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, kPeer));
    const auto out = h.drain_one();
    h.deliver(sign(make_createperm_success(turn_txn_of(to_span(out.bytes)))));
    const auto ev = h.poll_event();
    REQUIRE(ev.has_value());
    REQUIRE(ev->kind == TurnClientEvent::Kind::PermissionOk);
    return h;
}

// The same, and a channel bound to the peer.
Harness with_channel() {
    Harness h = with_permission();
    h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, kPeer, kChannel));
    const auto out = h.drain_one();
    h.deliver(sign(make_channelbind_success(turn_txn_of(to_span(out.bytes)))));
    const auto ev = h.poll_event();
    REQUIRE(ev.has_value());
    REQUIRE(ev->kind == TurnClientEvent::Kind::ChannelBound);
    return h;
}

bool is_data_from(const TurnClientEvent& ev, TransportAddress peer, std::uint16_t channel,
                  const Bytes& data) {
    return ev.kind == TurnClientEvent::Kind::DataFromPeer && ev.peer == peer &&
           ev.channel == channel && ev.data == data;
}

// Whether what letting one message in made the client say is exactly an ICMP
// from `peer`: its type, code and data as the indication carried them, and
// nothing of any other kind of event.
bool is_one_icmp_from(const std::vector<TurnClientEvent>& said, TransportAddress peer,
                      const Icmp& icmp) {
    return said.size() == 1 && said[0].kind == TurnClientEvent::Kind::PeerIcmp &&
           said[0].peer == peer && said[0].icmp == icmp && said[0].channel == 0 &&
           said[0].data.empty() && said[0].error.code == 0;
}

// Every shape of a Data indication for the peer, each let in alone: none may
// make the client say anything. Built here, not at static initialization: the
// builder holds a REQUIRE.
void nothing_is_let_in(Harness& h, const char* where) {
    const std::pair<const char*, Bytes> shapes[] = {
        {"a DATA attribute", indication(kPeer, kPayload)},
        {"an ICMP attribute", about(kPeer, nullptr, &kIcmp)},
        {"a DATA and an ICMP attribute", about(kPeer, &kPayload, &kIcmp)},
        {"neither", about(kPeer, nullptr, nullptr)},
    };
    for (const auto& [shape, bytes] : shapes) {
        INFO((std::string{where} + ": a Data indication with " + shape));
        CHECK(let_in(h, bytes).empty());
    }
}

// The message again, with one more attribute of `type`, of one byte.
Bytes with_attr(Bytes bytes, std::uint16_t type) {
    auto msg = unwrap(byoio::turn::decode(to_span(bytes)));
    msg.attrs.push_back({type, TurnAttrValue{byoio::stun::RawAttr{Bytes{std::byte{0x01}}}}});
    return unwrap(byoio::turn::encode(msg));
}

}  // namespace

TEST_SUITE("TurnClient sans-IO: what is let in from the server") {
    TEST_CASE(
        "under a live permission, a Data indication and a ChannelData are data from the peer") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_channel();
        REQUIRE(h.tc.allocated());

        const auto data = let_in(h, indication(kPeer, kPayload));
        REQUIRE(data.size() == 1);
        CHECK(is_data_from(data[0], kPeer, 0, kPayload));

        const auto bound = let_in(h, channel_data(kPayload));
        REQUIRE(bound.size() == 1);
        CHECK(is_data_from(bound[0], kPeer, kChannel, kPayload));
    }

    TEST_CASE("a Data indication with a zero-length DATA is an empty datagram from the peer") {
        // RFC 8656 §11.4: a DATA attribute is allowed to contain zero bytes.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_permission();
        const auto data = let_in(h, indication(kPeer, Bytes{}));
        REQUIRE(data.size() == 1);
        CHECK(is_data_from(data[0], kPeer, 0, Bytes{}));
    }

    TEST_CASE("a Data indication with an ICMP attribute is said as an ICMP from the peer") {
        // RFC 8656 §11.4, §11.6: the error is signalled to the application,
        // with the peer it was received from, by its type and code.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_channel();
        REQUIRE(h.tc.allocated());

        const auto said = let_in(h, about(kPeer, nullptr, &kIcmp));
        REQUIRE(said.size() == 1);
        CHECK(said[0].kind == TurnClientEvent::Kind::PeerIcmp);
        CHECK(said[0].peer == kPeer);
        CHECK(said[0].icmp.type == 3);
        CHECK(said[0].icmp.code == 4);
        CHECK(said[0].icmp.data == from_hex("000005dc"));
        // And as nothing else: no data, no channel, no error.
        CHECK(said[0].data.empty());
        CHECK(said[0].channel == 0);
        CHECK(said[0].error.code == 0);
        CHECK(is_one_icmp_from(said, kPeer, kIcmp));
    }

    TEST_CASE(
        "a Data indication with a DATA and an ICMP attribute: the ICMP is said and the data "
        "is not") {
        // RFC 8656 §11.4: an indication with an ICMP attribute is processed as
        // §11.6 has it, whatever else it carries; the order of the attributes
        // is the server's.
        TurnClientTestAccess::set_now(TimePoint{});
        for (const bool icmp_first : {false, true}) {
            CAPTURE(icmp_first);
            Harness h = with_permission();
            const Bytes bytes = icmp_first ? about_icmp_first(kPeer, kPayload, kIcmp)
                                           : about(kPeer, &kPayload, &kIcmp);
            CHECK(is_one_icmp_from(let_in(h, bytes), kPeer, kIcmp));
        }
    }

    TEST_CASE("a Data indication with neither a DATA nor an ICMP attribute is discarded") {
        // RFC 8656 §11.4. A zero-length DATA is something carried (see above);
        // no DATA attribute at all is not.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_channel();
        REQUIRE(h.tc.allocated());

        CHECK(let_in(h, about(kPeer, nullptr, nullptr)).empty());
        // The peer named by port 0, as a server names one it has no port for.
        auto portless = kPeer;
        portless.port = 0;
        CHECK(let_in(h, about(portless, nullptr, nullptr)).empty());
        // And the client is where it was: the next indication is data.
        const auto data = let_in(h, indication(kPeer, kPayload));
        REQUIRE(data.size() == 1);
        CHECK(is_data_from(data[0], kPeer, 0, kPayload));
    }

    TEST_CASE("a Data indication for a peer with no permission is discarded") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 3600);
        REQUIRE(h.tc.allocated());
        CHECK(let_in(h, indication(kPeer, kPayload)).empty());
    }

    TEST_CASE("a Data indication for a peer whose CreatePermission is in flight is discarded") {
        // The permission is the success's: until the server says so, none is
        // installed.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 3600);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, kPeer));
        (void)h.drain_one();
        CHECK(let_in(h, indication(kPeer, kPayload)).empty());
    }

    TEST_CASE("a Data indication for another address than the permitted one is discarded") {
        // The permission is the address's, every port of it (RFC 8656 §9).
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_permission();

        auto other_port = kPeer;
        other_port.port = 5000;
        const auto data = let_in(h, indication(other_port, kPayload));
        REQUIRE(data.size() == 1);
        CHECK(is_data_from(data[0], other_port, 0, kPayload));

        CHECK(let_in(h, indication(kOther, kPayload)).empty());
    }

    TEST_CASE("an ICMP from the peer is said under a permission, and then only") {
        // RFC 8656 §11.6 asks of an indication with an ICMP attribute what
        // §11.4 asks of one with data: a permission the client believes active.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness none;
        allocate_ok(none, 3600);
        REQUIRE(none.tc.allocated());
        CHECK(let_in(none, about(kPeer, nullptr, &kIcmp)).empty());

        Harness in_flight;
        allocate_ok(in_flight, 3600);
        in_flight.send(make_cmd(TurnClientCmd::Kind::CreatePermission, kPeer));
        (void)in_flight.drain_one();
        CHECK(let_in(in_flight, about(kPeer, nullptr, &kIcmp)).empty());

        Harness other = with_permission();
        CHECK(let_in(other, about(kOther, nullptr, &kIcmp)).empty());
    }

    TEST_CASE("an ICMP for a peer named with port 0 is said under the address's permission") {
        // RFC 8656 §11.5: a server names the peer of an ICMP by the address
        // of the packet it is about, and by its port where the server knows
        // it, by zero where it does not. A permission is the address's.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_permission();
        auto portless = kPeer;
        portless.port = 0;
        CHECK(is_one_icmp_from(let_in(h, about(portless, nullptr, &kIcmp)), portless, kIcmp));

        auto other_port = kPeer;
        other_port.port = 5000;
        CHECK(is_one_icmp_from(let_in(h, about(other_port, nullptr, &kIcmp)), other_port, kIcmp));
    }

    TEST_CASE(
        "an ICMP for a peer whose permission has expired is discarded, before any timer drive") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_permission();  // installed at 0 s, to 300 s

        // 299 s on: still said.
        const auto at_299 = TimePoint{} + std::chrono::seconds(299);
        TurnClientTestAccess::set_now(at_299);
        h.tc.set_now(at_299);
        CHECK(is_one_icmp_from(let_in(h, about(kPeer, nullptr, &kIcmp)), kPeer, kIcmp));

        // 301 s on, and no drive has said the permission expired yet.
        const auto at_301 = TimePoint{} + std::chrono::seconds(301);
        TurnClientTestAccess::set_now(at_301);
        h.tc.set_now(at_301);
        CHECK(let_in(h, about(kPeer, nullptr, &kIcmp)).empty());

        // The drive says it, and the same message is nothing after it too.
        REQUIRE(h.tc.handle_timeout(at_301));
        std::size_t expired = 0;
        while (auto ev = h.poll_event()) {
            if (ev->kind == TurnClientEvent::Kind::PermissionExpired) ++expired;
        }
        REQUIRE(expired == 1);
        CHECK(let_in(h, about(kPeer, nullptr, &kIcmp)).empty());
    }

    TEST_CASE(
        "a Data indication for a peer whose permission has expired is discarded, before any "
        "timer drive") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_permission();  // installed at 0 s, to 300 s

        // 299 s on: the refresh by timer went out at 240 s and was not answered.
        const auto at_299 = TimePoint{} + std::chrono::seconds(299);
        TurnClientTestAccess::set_now(at_299);
        h.tc.set_now(at_299);
        const auto data = let_in(h, indication(kPeer, kPayload));
        REQUIRE(data.size() == 1);
        CHECK(is_data_from(data[0], kPeer, 0, kPayload));

        // 301 s on, and no drive has said the permission expired yet.
        const auto at_301 = TimePoint{} + std::chrono::seconds(301);
        TurnClientTestAccess::set_now(at_301);
        h.tc.set_now(at_301);
        CHECK(let_in(h, indication(kPeer, kPayload)).empty());

        // The drive says it, and the same message is nothing after it too.
        REQUIRE(h.tc.handle_timeout(at_301));
        std::size_t expired = 0;
        while (auto ev = h.poll_event()) {
            if (ev->kind == TurnClientEvent::Kind::PermissionExpired) ++expired;
        }
        REQUIRE(expired == 1);
        CHECK(let_in(h, indication(kPeer, kPayload)).empty());
    }

    TEST_CASE("a ChannelData on a bound channel is discarded once the permission is gone") {
        // RFC 8656 §12.6: a binding lives to 600 s and the permission it was
        // bound under to 300 s.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_channel();
        const auto data = let_in(h, channel_data(kPayload));
        REQUIRE(data.size() == 1);
        CHECK(is_data_from(data[0], kPeer, kChannel, kPayload));

        // The permission's refresh at 240 s is not answered: at 301 s the drive
        // says PermissionExpired and drops it. The channel is bound to 600 s.
        h.advance(std::chrono::seconds(301));
        std::size_t expired = 0;
        while (auto ev = h.poll_event()) {
            if (ev->kind == TurnClientEvent::Kind::PermissionExpired) ++expired;
        }
        REQUIRE(expired == 1);
        REQUIRE(h.tc.allocated());
        CHECK(let_in(h, channel_data(kPayload)).empty());
        CHECK(let_in(h, indication(kPeer, kPayload)).empty());
        CHECK(let_in(h, about(kPeer, nullptr, &kIcmp)).empty());
    }

    TEST_CASE("on a client that is not allocated, a Data indication is discarded") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness idle;
        CHECK(let_in(idle, indication(kPeer, kPayload)).empty());
        nothing_is_let_in(idle, "Idle");

        Harness allocating;
        allocating.send(make_cmd(TurnClientCmd::Kind::Allocate));
        (void)allocating.drain_one();
        REQUIRE(!allocating.tc.allocated());
        CHECK(let_in(allocating, indication(kPeer, kPayload)).empty());
        nothing_is_let_in(allocating, "Allocating");
    }

    TEST_CASE("while a Delete is in flight, data for a permitted peer is still delivered") {
        // The allocation is the server's to end: until it does, the permission
        // stands and the peer's data comes through.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_channel();
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();
        REQUIRE(!h.tc.closed());

        const auto data = let_in(h, indication(kPeer, kPayload));
        REQUIRE(data.size() == 1);
        CHECK(is_data_from(data[0], kPeer, 0, kPayload));
        const auto bound = let_in(h, channel_data(kPayload));
        REQUIRE(bound.size() == 1);
        CHECK(is_data_from(bound[0], kPeer, kChannel, kPayload));
        // And an ICMP from the peer with it.
        CHECK(is_one_icmp_from(let_in(h, about(kPeer, nullptr, &kIcmp)), kPeer, kIcmp));
    }

    TEST_CASE(
        "once the server has said the allocation is over, with its Delete in flight, nothing is "
        "let in") {
        // A 437 to a request other than the Delete (RFC 8656 §5) says the
        // allocation is over; the request is said failed, and the Delete in
        // flight reports the end.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_channel();
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, kPeer));
        const auto again = h.drain_one();
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();
        std::vector<TurnClientEvent> said;
        h.deliver(sign(make_error(turn_txn_of(to_span(again.bytes)), kMethodCreatePermission, 437,
                                  "Allocation Mismatch")));
        while (auto ev = h.poll_event()) said.push_back(std::move(*ev));
        REQUIRE(said.size() == 1);
        CHECK(said[0].kind == TurnClientEvent::Kind::PermissionError);
        CHECK(said[0].error.code == 437);
        CHECK(said[0].peer == kPeer);
        // The Delete is in flight, and nothing has ended the allocation yet.
        REQUIRE(!h.tc.closed());

        CHECK(let_in(h, indication(kPeer, kPayload)).empty());
        CHECK(let_in(h, channel_data(kPayload)).empty());
        nothing_is_let_in(h, "the allocation said over, its Delete in flight");
    }

    TEST_CASE("after the allocation has closed, nothing is let in") {
        // Each way an allocation ends, with a permission and a channel bound
        // when it does.
        const auto ends = std::vector<std::pair<const char*, std::function<void(Harness&)>>>{
            {"the Delete's success",
             [](Harness& h) {
                 h.send(make_cmd(TurnClientCmd::Kind::Delete));
                 const auto out = h.drain_one();
                 h.deliver(sign(refresh_success(turn_txn_of(to_span(out.bytes)), 0)));
             }},
            {"the Delete's 437",
             [](Harness& h) {
                 h.send(make_cmd(TurnClientCmd::Kind::Delete));
                 const auto out = h.drain_one();
                 h.deliver(sign(make_error(turn_txn_of(to_span(out.bytes)), kMethodRefresh, 437,
                                           "Allocation Mismatch")));
             }},
            {"a Refresh granted no lifetime",
             [](Harness& h) {
                 h.send(make_cmd(TurnClientCmd::Kind::Refresh, {}, 0, {}, 600));
                 const auto out = h.drain_one();
                 h.deliver(sign(refresh_success(turn_txn_of(to_span(out.bytes)), 0)));
             }},
            {"a 437 to another request, no Delete in flight",
             [](Harness& h) {
                 h.send(make_cmd(TurnClientCmd::Kind::Refresh, {}, 0, {}, 600));
                 const auto out = h.drain_one();
                 h.deliver(sign(make_error(turn_txn_of(to_span(out.bytes)), kMethodRefresh, 437,
                                           "Allocation Mismatch")));
             }},
            {"the allocation's deadline",
             [](Harness& h) { h.advance(std::chrono::seconds(3601)); }},
            {"a connection's failing",
             [](Harness& h) {
                 (void)h.tc.handle_event(
                     TurnClientSignal{TurnClientSignal::Kind::ConnectionFailed});
             }},
            {"Cancel",
             [](Harness& h) {
                 (void)h.tc.handle_event(TurnClientSignal{TurnClientSignal::Kind::Cancel});
             }},
            {"close()", [](Harness& h) { (void)h.tc.close(); }},
        };
        for (const auto& [how, end] : ends) {
            CAPTURE(how);
            TurnClientTestAccess::set_now(TimePoint{});
            Harness h = with_channel();
            end(h);
            // Where the end is said, it is said once, and it is the last thing.
            std::size_t closed_events = 0;
            bool last_was_the_end = false;
            while (auto ev = h.poll_event()) {
                last_was_the_end = ev->kind == TurnClientEvent::Kind::AllocationClosed;
                if (last_was_the_end)
                    ++closed_events;
                else
                    CHECK(closed_events == 0);  // nothing is said after the end
            }
            REQUIRE(h.tc.closed());
            // Cancel, close() and a connection's failing say no AllocationClosed.
            CHECK(closed_events <= 1);
            CHECK(let_in(h, indication(kPeer, kPayload)).empty());
            CHECK(let_in(h, channel_data(kPayload)).empty());
            CHECK(h.tc.closed());
            nothing_is_let_in(h, how);
        }
    }

    // RFC 8489 §6.3.2: "If the indication contains unknown comprehension-required
    // attributes, the indication is discarded and processing ceases." One was
    // delivered as data from the peer, a permission standing.
    TEST_CASE("a Data indication with an unknown comprehension-required attribute is not let in") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_channel();

        // The indication by itself is data from the peer.
        REQUIRE(let_in(h, indication(kPeer, kPayload)).size() == 1);

        // With the attribute -- 0x7FFE, in the range every reader has to
        // understand and defined by nothing --: nothing.
        CHECK(let_in(h, with_attr(indication(kPeer, kPayload), 0x7FFE)).empty());

        // Nothing was latched: the indication by itself is let in again.
        REQUIRE(let_in(h, indication(kPeer, kPayload)).size() == 1);

        // An unknown comprehension-optional attribute (0xBEEF) is no reason to
        // discard one (§6.3).
        REQUIRE(let_in(h, with_attr(indication(kPeer, kPayload), 0xBEEF)).size() == 1);

        // Nor is it an ICMP from the peer that is let in instead.
        CHECK(let_in(h, with_attr(about(kPeer, nullptr, &kIcmp), 0x7FFE)).empty());
    }
    // An address of a family no reader reads is left out of a response, which
    // a client reads (RFC 8489 §6.3.3), and fails an indication as unreadable,
    // as it did before: a Data indication naming the peer by one is not let
    // in, and nothing is.
    TEST_CASE(
        "a Data indication whose XOR-PEER-ADDRESS names a family no reader reads is not let in") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h = with_channel();

        // The indication by itself is data from the peer.
        REQUIRE(let_in(h, indication(kPeer, kPayload)).size() == 1);

        // With the family byte of its XOR-PEER-ADDRESS -- 0x04, defined by no
        // RFC --: the indication does not decode, and nothing is let in.
        const auto odd =
            with_address_family(indication(kPeer, kPayload), kAttrXorPeerAddress, 0x04);
        CHECK(!byoio::turn::decode(to_span(odd)).has_value());
        CHECK(let_in(h, odd).empty());

        // Nothing was latched: the indication by itself is let in again.
        REQUIRE(let_in(h, indication(kPeer, kPayload)).size() == 1);
    }
}
