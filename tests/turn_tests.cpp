#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/turn/attr.hpp"
#include "byoio/turn/codec.hpp"
#include "common_support.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;
using namespace byoio::test;

namespace {

// Helpers to build TurnAttr values concisely.
TurnAttr turn_attr(std::uint16_t type, TurnAttrValue v) {
    return TurnAttr{type, std::move(v)};
}
TurnAttr shared_text(std::uint16_t type, std::string s) {
    AttrValue av{TextAttr{std::move(s)}};
    return TurnAttr{type, TurnAttrValue{std::move(av)}};
}
template <class T>
TurnAttr shared(std::uint16_t type, T v) {
    AttrValue av{std::move(v)};
    return TurnAttr{type, TurnAttrValue{std::move(av)}};
}

bool same_turn(const TurnMessage& a, const TurnMessage& b) {
    if (a.method != b.method || a.cls != b.cls || a.txn_id != b.txn_id) return false;
    if (a.attrs.size() != b.attrs.size()) return false;
    for (std::size_t i = 0; i < a.attrs.size(); ++i) {
        if (!(a.attrs[i] == b.attrs[i])) return false;
    }
    return true;
}

// Encode a message, decode it, and assert the round-trip matches `m`.
void round_trip(const TurnMessage& m) {
    const auto bytes = unwrap(byoio::turn::encode(m));
    auto r = byoio::turn::decode(to_span(bytes));
    REQUIRE(r);
    CHECK(same_turn(m, r.value()));
}

// A fixed transaction id used across tests.
const TxnId kTxn = [] {
    TxnId t{};
    const std::uint8_t seed[12] = {0x78, 0xad, 0x34, 0x33, 0xc6, 0xad,
                                   0x72, 0xc0, 0x29, 0xda, 0x41, 0x2e};
    std::copy_n(as_byte(seed), 12, t.begin());
    return t;
}();

}  // namespace

TEST_SUITE("TURN attribute round-trips") {
    TEST_CASE("CHANNEL-NUMBER") {
        for (auto ch : {kChannelMin, std::uint16_t{0x4123}, kChannelMax}) {
            TurnMessage m;
            m.method = kMethodChannelBind;
            m.txn_id = kTxn;
            m.attrs.push_back(turn_attr(kAttrChannelNumber, ChannelNumber{ch}));
            round_trip(m);
            const auto r = byoio::turn::decode(to_span(unwrap(byoio::turn::encode(m))));
            CHECK(std::get<ChannelNumber>(r.value().attrs[0].value).channel == ch);
        }
    }
    TEST_CASE("LIFETIME") {
        TurnMessage m;
        m.method = kMethodRefresh;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(kAttrLifetime, Lifetime{3600}));
        round_trip(m);
    }
    TEST_CASE("XOR-PEER-ADDRESS v4 and v6") {
        TurnMessage m;
        m.method = kMethodCreatePermission;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(
            kAttrXorPeerAddress, XorPeerAddress{TransportAddress::ipv4({203, 0, 113, 77}, 49152)}));
        round_trip(m);

        TurnMessage m6;
        m6.method = kMethodCreatePermission;
        m6.txn_id = kTxn;
        std::array<std::uint8_t, 16> oct{};
        for (int i = 0; i < 16; ++i) oct[i] = static_cast<std::uint8_t>(0x20 + i);
        m6.attrs.push_back(
            turn_attr(kAttrXorPeerAddress, XorPeerAddress{TransportAddress::ipv6(oct, 32853)}));
        round_trip(m6);
    }
    TEST_CASE("DATA") {
        TurnMessage m;
        m.method = kMethodData;
        m.cls = MsgClass::Indication;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(kAttrData, Data{from_hex("deadbeefcafebabe")}));
        round_trip(m);
    }
    TEST_CASE("XOR-RELAYED-ADDRESS v4 and v6") {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Success;
        m.txn_id = kTxn;
        m.attrs.push_back(
            turn_attr(kAttrXorRelayedAddress,
                      XorRelayedAddress{TransportAddress::ipv4({198, 51, 100, 1}, 50000)}));
        round_trip(m);

        TurnMessage m6;
        m6.method = kMethodAllocate;
        m6.cls = MsgClass::Success;
        m6.txn_id = kTxn;
        std::array<std::uint8_t, 16> oct{};
        for (int i = 0; i < 16; ++i) oct[i] = static_cast<std::uint8_t>(0x20 + i);
        m6.attrs.push_back(turn_attr(kAttrXorRelayedAddress,
                                     XorRelayedAddress{TransportAddress::ipv6(oct, 50000)}));
        round_trip(m6);
    }
    TEST_CASE("REQUESTED-ADDRESS-FAMILY and ADDITIONAL-ADDRESS-FAMILY") {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.txn_id = kTxn;
        m.attrs.push_back(
            turn_attr(kAttrRequestedAddressFamily, RequestedAddressFamily{kFamilyIpv4}));
        m.attrs.push_back(
            turn_attr(kAttrAdditionalAddressFamily, AdditionalAddressFamily{kFamilyIpv6}));
        const auto r = byoio::turn::decode(to_span(unwrap(byoio::turn::encode(m))));
        REQUIRE(r);
        CHECK(same_turn(m, r.value()));
        CHECK(std::get<RequestedAddressFamily>(r.value().attrs[0].value).family == kFamilyIpv4);
        CHECK(std::get<AdditionalAddressFamily>(r.value().attrs[1].value).family == kFamilyIpv6);
    }
    TEST_CASE("EVEN-PORT R=0 and R=1") {
        for (bool r : {false, true}) {
            TurnMessage m;
            m.method = kMethodAllocate;
            m.txn_id = kTxn;
            m.attrs.push_back(turn_attr(kAttrEvenPort, EvenPort{r}));
            const auto rd = byoio::turn::decode(to_span(unwrap(byoio::turn::encode(m))));
            REQUIRE(rd);
            CHECK(same_turn(m, rd.value()));
            CHECK(std::get<EvenPort>(rd.value().attrs[0].value).reserve == r);
        }
    }
    TEST_CASE("REQUESTED-TRANSPORT UDP") {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(kAttrRequestedTransport, RequestedTransport{kProtoUdp}));
        const auto r = byoio::turn::decode(to_span(unwrap(byoio::turn::encode(m))));
        REQUIRE(r);
        CHECK(std::get<RequestedTransport>(r.value().attrs[0].value).protocol == kProtoUdp);
    }
    TEST_CASE("DONT-FRAGMENT presence flag") {
        TurnMessage m;
        m.method = kMethodSend;
        m.cls = MsgClass::Indication;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(kAttrDontFragment, DontFragment{}));
        const auto r = byoio::turn::decode(to_span(unwrap(byoio::turn::encode(m))));
        REQUIRE(r);
        CHECK(r.value().attrs[0].type == kAttrDontFragment);
        CHECK(std::holds_alternative<DontFragment>(r.value().attrs[0].value));
    }
    TEST_CASE("RESERVATION-TOKEN") {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Success;
        m.txn_id = kTxn;
        m.attrs.push_back(
            turn_attr(kAttrReservationToken, ReservationToken{0x0123456789ABCDEFULL}));
        const auto r = byoio::turn::decode(to_span(unwrap(byoio::turn::encode(m))));
        REQUIRE(r);
        CHECK(std::get<ReservationToken>(r.value().attrs[0].value).token == 0x0123456789ABCDEFULL);
    }
    TEST_CASE("CONNECTION-ID") {
        TurnMessage m;
        m.method = kMethodConnect;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(kAttrConnectionId, ConnectionId{0xCAFEBABE}));
        const auto r = byoio::turn::decode(to_span(unwrap(byoio::turn::encode(m))));
        REQUIRE(r);
        CHECK(std::get<ConnectionId>(r.value().attrs[0].value).id == 0xCAFEBABE);
    }
    TEST_CASE("ADDRESS-ERROR-CODE") {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Error;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(kAttrAddressErrorCode,
                                    AddressErrorCode{kFamilyIpv4, kErrAddressFamilyNotSupported,
                                                     "Address Family not Supported"}));
        const auto r = byoio::turn::decode(to_span(unwrap(byoio::turn::encode(m))));
        REQUIRE(r);
        const auto& a = std::get<AddressErrorCode>(r.value().attrs[0].value);
        CHECK(a.family == kFamilyIpv4);
        CHECK(a.code == kErrAddressFamilyNotSupported);
        CHECK(a.reason == "Address Family not Supported");
    }
    TEST_CASE("ICMP") {
        TurnMessage m;
        m.method = kMethodData;
        m.cls = MsgClass::Indication;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(kAttrIcmp, Icmp{3, 4, from_hex("000005dc")}));  // MTU=1500
        const auto r = byoio::turn::decode(to_span(unwrap(byoio::turn::encode(m))));
        REQUIRE(r);
        const auto& a = std::get<Icmp>(r.value().attrs[0].value);
        CHECK(a.type == 3);
        CHECK(a.code == 4);
        CHECK(a.data == from_hex("000005dc"));
    }
}

TEST_SUITE("TURN message round-trips") {
    TEST_CASE("Allocate request + success response") {
        TurnMessage req;
        req.method = kMethodAllocate;
        req.txn_id = kTxn;
        req.attrs.push_back(turn_attr(kAttrRequestedTransport, RequestedTransport{kProtoUdp}));
        req.attrs.push_back(shared_text(kAttrUsername, "evtj:h6vY"));
        round_trip(req);

        TurnMessage resp;
        resp.method = kMethodAllocate;
        resp.cls = MsgClass::Success;
        resp.txn_id = kTxn;
        resp.attrs.push_back(
            turn_attr(kAttrXorRelayedAddress,
                      XorRelayedAddress{TransportAddress::ipv4({198, 51, 100, 2}, 60000)}));
        resp.attrs.push_back(shared(kAttrXorMappedAddress,
                                    XorMappedAddr{TransportAddress::ipv4({192, 0, 2, 1}, 32853)}));
        resp.attrs.push_back(turn_attr(kAttrLifetime, Lifetime{600}));
        round_trip(resp);
    }
    TEST_CASE("Refresh request + success response") {
        TurnMessage req;
        req.method = kMethodRefresh;
        req.txn_id = kTxn;
        req.attrs.push_back(turn_attr(kAttrLifetime, Lifetime{1800}));
        round_trip(req);

        TurnMessage resp;
        resp.method = kMethodRefresh;
        resp.cls = MsgClass::Success;
        resp.txn_id = kTxn;
        resp.attrs.push_back(turn_attr(kAttrLifetime, Lifetime{1800}));
        round_trip(resp);
    }
    TEST_CASE("CreatePermission request") {
        TurnMessage m;
        m.method = kMethodCreatePermission;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(
            kAttrXorPeerAddress, XorPeerAddress{TransportAddress::ipv4({203, 0, 113, 5}, 4000)}));
        round_trip(m);
    }
    TEST_CASE("Send indication with DATA + DONT-FRAGMENT") {
        TurnMessage m;
        m.method = kMethodSend;
        m.cls = MsgClass::Indication;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(
            kAttrXorPeerAddress, XorPeerAddress{TransportAddress::ipv4({203, 0, 113, 9}, 9000)}));
        m.attrs.push_back(turn_attr(kAttrData, Data{from_hex("5254504f52545f")}));
        m.attrs.push_back(turn_attr(kAttrDontFragment, DontFragment{}));
        round_trip(m);
    }
    TEST_CASE("ChannelBind request") {
        TurnMessage m;
        m.method = kMethodChannelBind;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(kAttrChannelNumber, ChannelNumber{0x4100}));
        m.attrs.push_back(turn_attr(
            kAttrXorPeerAddress, XorPeerAddress{TransportAddress::ipv4({203, 0, 113, 50}, 5000)}));
        round_trip(m);
    }
    TEST_CASE("shared STUN attrs in a TURN message (USERNAME/REALM/NONCE)") {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.txn_id = kTxn;
        m.attrs.push_back(shared_text(kAttrUsername, "alice"));
        m.attrs.push_back(shared_text(kAttrRealm, "example.org"));
        m.attrs.push_back(shared_text(kAttrNonce, "obMatJos2AAACf//499k954d6OL34oL9FSTvy64sA"));
        const auto r = byoio::turn::decode(to_span(unwrap(byoio::turn::encode(m))));
        REQUIRE(r);
        CHECK(same_turn(m, r.value()));
        const auto& a0 = r.value().attrs[0];
        CHECK(a0.type == kAttrUsername);
        const auto* sv = std::get_if<AttrValue>(&a0.value);
        REQUIRE(sv);
        CHECK(std::get_if<TextAttr>(sv) != nullptr);
        CHECK(std::get<TextAttr>(*sv).s == "alice");
    }
}

TEST_SUITE("TURN and STUN codec layering") {
    TEST_CASE("stun::decode sees TURN-specific attrs as RawAttr") {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.txn_id = kTxn;
        m.attrs.push_back(turn_attr(kAttrChannelNumber, ChannelNumber{0x4100}));
        m.attrs.push_back(turn_attr(kAttrLifetime, Lifetime{3600}));
        const auto bytes = unwrap(byoio::turn::encode(m));
        auto sr = byoio::stun::decode(to_span(bytes));
        REQUIRE(sr);
        CHECK(sr.value().method == kMethodAllocate);
        CHECK(sr.value().attrs.size() == 2);
        CHECK(sr.value().attrs[0].type == kAttrChannelNumber);
        CHECK(std::holds_alternative<RawAttr>(sr.value().attrs[0].value));
        CHECK(sr.value().attrs[1].type == kAttrLifetime);
        CHECK(std::holds_alternative<RawAttr>(sr.value().attrs[1].value));
        auto tr = byoio::turn::decode(to_span(bytes));
        REQUIRE(tr);
        CHECK(std::holds_alternative<ChannelNumber>(tr.value().attrs[0].value));
        CHECK(std::holds_alternative<Lifetime>(tr.value().attrs[1].value));
    }
}

TEST_SUITE("ChannelData message") {
    TEST_CASE("round-trip with and without padding") {
        for (std::size_t len :
             {std::size_t{0}, std::size_t{1}, std::size_t{4}, std::size_t{5}, std::size_t{100}}) {
            ChannelData cd;
            cd.channel = 0x4321;
            cd.data.assign(len, std::byte{0xAB});
            const auto bytes = unwrap(encode_channel_data(cd));
            CHECK(bytes.size() == 4u + ((len + 3u) & ~std::size_t{3u}));
            CHECK(is_channel_data(to_span(bytes)));
            const auto r = decode_channel_data(to_span(bytes));
            REQUIRE(r);
            CHECK(r.value().channel == cd.channel);
            CHECK(r.value().data == cd.data);
        }
    }
    TEST_CASE("bytes after the payload and its padding are ignored") {
        // RFC 8656 §12.5: over UDP the padding "is not required but MAY be
        // included". The frame at the datagram's start is read, and nothing
        // refuses what follows it: no padding, some, or bytes no rule
        // accounts for. Pinned so that a change is a decision, not an
        // accident.
        ChannelData cd;
        cd.channel = 0x4321;
        cd.data = from_hex("010203");  // 3 bytes -> 1 byte of padding
        const auto frame = unwrap(encode_channel_data(cd));
        CHECK(to_hex(to_span(frame)) == "4321000301020300");
        for (const std::size_t extra : {std::size_t{0}, std::size_t{2}, std::size_t{9}}) {
            CAPTURE(extra);
            Bytes datagram = frame;
            datagram.resize(datagram.size() + extra, std::byte{0x5a});
            const auto r = decode_channel_data(to_span(datagram));
            REQUIRE(r);
            CHECK(r.value().channel == cd.channel);
            CHECK(r.value().data == cd.data);
        }
    }
    TEST_CASE("framing fields are big-endian and length is unpadded") {
        ChannelData cd;
        cd.channel = 0x4077;
        cd.data = from_hex("01020304");  // 4 bytes -> no padding
        CHECK(to_hex(to_span(unwrap(encode_channel_data(cd)))) == "4077000401020304");
        ChannelData cd2;
        cd2.channel = 0x40FF;
        cd2.data = from_hex("010203");  // 3 bytes -> 1 byte padding
        CHECK(to_hex(to_span(unwrap(encode_channel_data(cd2)))) == "40ff000301020300");
    }
    TEST_CASE("error paths") {
        CHECK(!decode_channel_data(ByteSpan{}).has_value());
        CHECK(
            !decode_channel_data(ByteSpan{as_byte(reinterpret_cast<const std::uint8_t*>("xx")), 3})
                 .has_value());
        Bytes bad = from_hex("3fff00040001020304");  // channel out of range
        CHECK(!decode_channel_data(to_span(bad)).has_value());
        Bytes shortbuf = from_hex("400000080102");  // length exceeds buffer
        CHECK(!decode_channel_data(to_span(shortbuf)).has_value());
    }
}

TEST_SUITE("RFC 7983 demux with TURN") {
    TEST_CASE("classify first byte across TURN and STUN") {
        CHECK(byoio::stun::classify(0x00) == byoio::stun::DemuxType::Stun);
        CHECK(byoio::stun::classify(0x01) == byoio::stun::DemuxType::Stun);
        CHECK(byoio::stun::classify(0x40) == byoio::stun::DemuxType::ChannelData);
        CHECK(byoio::stun::classify(0x4F) == byoio::stun::DemuxType::ChannelData);
        CHECK(byoio::stun::classify(0x14) == byoio::stun::DemuxType::Dtls);
        CHECK(byoio::stun::classify(0x80) == byoio::stun::DemuxType::Srtp);
    }
}

TEST_SUITE("TURN decode error paths") {
    TEST_CASE("short buffer and bad magic") {
        CHECK(!byoio::turn::decode(ByteSpan{}).has_value());
        auto badmagic = from_hex("0003000cdeadbeef000000000000000000000000000000000000");
        CHECK(!byoio::turn::decode(to_span(badmagic)).has_value());
    }
}

// Build a STUN-formatted message carrying one TURN attribute with a raw
// (possibly malformed-length) value, so decode_turn_attr_value's size guards
// can be hit via byoio::turn::decode.
Bytes turn_msg_with_attr(std::uint16_t type, ByteSpan val) {
    const std::size_t padded = (val.size() + 3u) & ~std::size_t{3u};
    Bytes m;
    m.resize(20 + 4 + padded);
    auto* p = as_u8(m.data());
    store_be16(p, 0x0003);  // Allocate Request (a TURN method)
    store_be16(p + 2, static_cast<std::uint16_t>(4 + padded));
    store_be32(p + 4, 0x2112A442u);
    store_be16(p + 20, type);
    store_be16(p + 22, static_cast<std::uint16_t>(val.size()));
    std::copy(as_u8(val.data()), as_u8(val.data()) + val.size(), p + 24);
    return m;
}

Bytes tz(std::size_t n) {
    return Bytes(n, std::byte{0});
}

TEST_SUITE("TURN attribute decode size guards") {
    TEST_CASE("CHANNEL-NUMBER wrong length -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrChannelNumber, tz(2))))
                   .has_value());
    }
    TEST_CASE("LIFETIME wrong length -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrLifetime, tz(2)))).has_value());
    }
    TEST_CASE("REQUESTED-ADDRESS-FAMILY wrong length -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrRequestedAddressFamily, tz(2))))
                   .has_value());
    }
    TEST_CASE("ADDITIONAL-ADDRESS-FAMILY wrong length -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrAdditionalAddressFamily, tz(2))))
                   .has_value());
    }
    TEST_CASE("EVEN-PORT wrong length -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrEvenPort, tz(2)))).has_value());
    }
    TEST_CASE("REQUESTED-TRANSPORT wrong length -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrRequestedTransport, tz(2))))
                   .has_value());
    }
    TEST_CASE("DONT-FRAGMENT non-empty -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrDontFragment, tz(1))))
                   .has_value());
    }
    TEST_CASE("RESERVATION-TOKEN wrong length -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrReservationToken, tz(4))))
                   .has_value());
    }
    TEST_CASE("CONNECTION-ID wrong length -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrConnectionId, tz(2))))
                   .has_value());
    }
    TEST_CASE("ADDRESS-ERROR-CODE too short -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrAddressErrorCode, tz(2))))
                   .has_value());
    }
    TEST_CASE("ADDRESS-ERROR-CODE class outside 3-6 or number above 99 -> error") {
        // RFC 8656 §18.12 defines Class and Number as RFC 8489 §14.8 does --
        // the rule stun::decode applies to ERROR-CODE. Family 0x01, class 7,
        // number 90 used to decode as code 790.
        const Bytes bad_cls{std::byte{0x01}, std::byte{0x00}, std::byte{0x07}, std::byte{0x5A}};
        CHECK(!byoio::turn::decode(
                   to_span(turn_msg_with_attr(kAttrAddressErrorCode, to_span(bad_cls))))
                   .has_value());
        // Class 4, number 150: used to decode as code 550.
        const Bytes bad_num{std::byte{0x01}, std::byte{0x00}, std::byte{0x04}, std::byte{0x96}};
        CHECK(!byoio::turn::decode(
                   to_span(turn_msg_with_attr(kAttrAddressErrorCode, to_span(bad_num))))
                   .has_value());
        // Class 2, number 0.
        const Bytes bad_low{std::byte{0x01}, std::byte{0x00}, std::byte{0x02}, std::byte{0x00}};
        CHECK(!byoio::turn::decode(
                   to_span(turn_msg_with_attr(kAttrAddressErrorCode, to_span(bad_low))))
                   .has_value());
    }
    TEST_CASE("ADDRESS-ERROR-CODE 440 and 508, the codes RFC 8656 defines, decode") {
        for (const std::uint16_t code : {std::uint16_t{440}, std::uint16_t{508}}) {
            const Bytes value{std::byte{0x01}, std::byte{0x00}, static_cast<std::byte>(code / 100),
                              static_cast<std::byte>(code % 100)};
            const auto r = byoio::turn::decode(
                to_span(turn_msg_with_attr(kAttrAddressErrorCode, to_span(value))));
            REQUIRE(r);
            CHECK(std::get<AddressErrorCode>(r.value().attrs[0].value).code == code);
        }
    }
    TEST_CASE("ADDRESS-ERROR-CODE cannot be encoded outside 300-699") {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Error;
        m.txn_id = kTxn;
        m.attrs.push_back(
            turn_attr(kAttrAddressErrorCode, AddressErrorCode{kFamilyIpv4, 790, "no"}));
        CHECK(!byoio::turn::encode(m).has_value());
    }
    TEST_CASE("ICMP too short -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrIcmp, tz(2)))).has_value());
    }
    TEST_CASE("XOR-PEER-ADDRESS too short -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrXorPeerAddress, tz(2))))
                   .has_value());
    }
    TEST_CASE("XOR-RELAYED-ADDRESS too short -> error") {
        CHECK(!byoio::turn::decode(to_span(turn_msg_with_attr(kAttrXorRelayedAddress, tz(2))))
                   .has_value());
    }
}

TEST_SUITE("TURN encoder 16-bit length limits") {
    TEST_CASE("a DATA attribute over 65535 bytes fails instead of truncating") {
        TurnMessage m;
        m.method = byoio::stun::kMethodSend;
        m.cls = MsgClass::Indication;
        m.attrs.push_back({byoio::turn::kAttrData, byoio::turn::TurnAttrValue{byoio::turn::Data{
                                                       Bytes(70000, std::byte{0})}}});
        auto r = byoio::turn::encode(m);
        REQUIRE(!r);
    }

    TEST_CASE("ChannelData at and over the 16-bit length boundary") {
        ChannelData ok;
        ok.channel = 0x4000;
        ok.data = Bytes(65535, std::byte{0});
        auto r = unwrap(byoio::turn::encode_channel_data(ok));
        CHECK(r.size() == 4 + 65535 + 1);  // padded to a 4-byte boundary

        ChannelData over;
        over.channel = 0x4000;
        over.data = Bytes(65536, std::byte{0});
        auto bad = byoio::turn::encode_channel_data(over);
        REQUIRE(!bad);
        CHECK(bad.error().message.value_or("").find("65535") != std::string::npos);
    }
}
