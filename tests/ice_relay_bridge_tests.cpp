#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest.h>

#include "byoio/ice/relay_bridge.hpp"

using namespace byoio::core;
using namespace byoio::turn;
using namespace byoio::ice;

namespace {
TransportAddress v4(std::array<std::uint8_t, 4> o, std::uint16_t p) {
    return TransportAddress::ipv4(o, p);
}
IceOutboundDatagram outbound(Bytes bytes, TransportAddress local, TransportAddress to) {
    return IceOutboundDatagram{std::move(bytes), local, to};
}
}  // namespace

TEST_CASE("non-relay datagrams pass through untouched") {
    const auto relay = v4({203, 0, 113, 20}, 50000);
    const auto host_base = v4({192, 168, 1, 5}, 4000);
    RelayBridge bridge{relay};
    auto dg = outbound(Bytes{std::byte{1}}, host_base, v4({198, 51, 100, 1}, 3478));
    const Bytes original = dg.bytes;
    auto t = bridge.translate(std::move(dg));
    CHECK(t.direct);
    CHECK(t.datagram.bytes == original);
    CHECK(t.datagram.local == host_base);
}

TEST_CASE("relay-local datagrams become TURN SendTo commands") {
    const auto relay = v4({203, 0, 113, 20}, 50000);
    const auto peer = v4({198, 51, 100, 7}, 6000);
    RelayBridge bridge{relay};
    auto t = bridge.translate(outbound(Bytes{std::byte{0xAA}}, relay, peer));
    CHECK_FALSE(t.direct);
    CHECK(t.cmd.kind == TurnClientCmd::Kind::SendTo);
    CHECK(t.cmd.peer == peer);
    CHECK(t.cmd.data == Bytes{std::byte{0xAA}});
}

TEST_CASE("bound channels switch translation to ChannelData") {
    const auto relay = v4({203, 0, 113, 20}, 50000);
    const auto peer = v4({198, 51, 100, 7}, 6000);
    const auto other = v4({198, 51, 100, 8}, 6001);
    RelayBridge bridge{relay};
    bridge.bind_channel(peer, 0x4100);
    auto t = bridge.translate(outbound(Bytes{std::byte{1}}, relay, peer));
    CHECK_FALSE(t.direct);
    CHECK(t.cmd.kind == TurnClientCmd::Kind::SendDataChannel);
    CHECK(t.cmd.channel == 0x4100);
    CHECK(t.cmd.peer == peer);
    // Un-chanled peers keep using Send indications.
    auto t2 = bridge.translate(outbound(Bytes{std::byte{1}}, relay, other));
    CHECK(t2.cmd.kind == TurnClientCmd::Kind::SendTo);
    bridge.drop_channel(peer);
    auto t3 = bridge.translate(outbound(Bytes{std::byte{1}}, relay, peer));
    CHECK(t3.cmd.kind == TurnClientCmd::Kind::SendTo);
}

TEST_CASE("DataFromPeer becomes an agent inbound datagram stamped with the relay base") {
    const auto relay = v4({203, 0, 113, 20}, 50000);
    const auto peer = v4({198, 51, 100, 7}, 6000);
    RelayBridge bridge{relay};
    TurnClientEvent ev{};
    ev.kind = TurnClientEvent::Kind::DataFromPeer;
    ev.peer = peer;
    ev.data = Bytes{std::byte{0x42}};
    auto dg = bridge.turn_event(ev);
    REQUIRE(dg.has_value());
    CHECK(dg->local == relay);
    CHECK(dg->from == peer);
    CHECK(dg->data == Bytes{std::byte{0x42}});
    // Other events are not the bridge's business.
    TurnClientEvent other{};
    other.kind = TurnClientEvent::Kind::AllocationClosed;
    CHECK_FALSE(bridge.turn_event(other).has_value());
}

TEST_CASE("an ICMP from the peer is no datagram: the bridge has nothing to say of it") {
    // The TURN client signals an ICMP error as an event of its own kind (RFC
    // 8656 §11.6), with no data in it. An adapter that wants it reads it from
    // the client; the bridge turns no ICMP into an empty inbound datagram.
    const auto relay = v4({203, 0, 113, 20}, 50000);
    const auto peer = v4({198, 51, 100, 7}, 0);
    RelayBridge bridge{relay};
    TurnClientEvent ev{};
    ev.kind = TurnClientEvent::Kind::PeerIcmp;
    ev.peer = peer;
    ev.icmp = Icmp{3, 4, Bytes{std::byte{0}, std::byte{0}, std::byte{5}, std::byte{0xdc}}};
    CHECK_FALSE(bridge.turn_event(ev).has_value());
}
