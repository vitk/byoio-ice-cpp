// Fixtures shared by the TurnClient test executable's translation units.
//
// `turn_client_tests.cpp` was split into several translation units that link into one
// executable. What their anonymous namespaces held is here, in `byoio::test`. Every
// function and variable says `inline`, because more than one translation unit
// includes this header; the clock `test_now` is one variable for them all.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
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

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;

namespace byoio::test {

// The checked encoders return result<Bytes, Error>; every test-built message
// is known-small, so unwrap once here.
template <class T>
T unwrap(byoio::core::result<T, byoio::core::Error> r) {
    REQUIRE(r.has_value());
    return std::move(r.value());
}

inline int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}
inline Bytes from_hex(std::string_view h) {
    Bytes out;
    out.reserve(h.size() / 2);
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) {
        out.push_back(std::byte{static_cast<std::uint8_t>((hexval(h[i]) << 4) | hexval(h[i + 1]))});
    }
    return out;
}

// Deterministic crypto stub: HMAC/MD5/SHA256 return zeros, CRC32 returns a fixed value.
// This lets us build valid-looking STUN messages without depending on real OpenSSL
// in the state-machine tests (the codec's byte-exact vectors are covered elsewhere).
static_assert(byoio::crypto::CryptoProvider<byoio::crypto::NullCrypto>);

using Client = TurnClient<byoio::crypto::NullCrypto>;
// Randomness for test-built requests. NullCrypto yields a deterministic
// sequence, so ids never collide across independently built messages.
inline byoio::crypto::NullCrypto test_id_crypto{};
static_assert(byoio::core::Protocol<Client, RawDatagram, TurnClientCmd, TurnClientSignal>);

inline TransportAddress server = TransportAddress::ipv4({198, 51, 100, 1}, 3478);
inline const Client::Credentials creds{"alice", "example.org", "secret", ""};

// Test access to the injectable clock.
inline TimePoint test_now{};

struct TurnClientTestAccess {
    static void set_now(TimePoint t) { test_now = t; }
    static TimePoint get_now() { return test_now; }
};

// Drive the sans-IO machine: push a command, drain outbound, optionally deliver
// a canned server response, advance the fake clock, drain results.
struct Harness {
    Client tc;
    explicit Harness(RetxPolicy rp = kDefaultRetxPolicy) : tc(server, creds, rp) {
        tc.set_now(test_now);
    }

    void send(TurnClientCmd cmd) { (void)tc.handle_write(std::move(cmd)); }

    Outbound drain_one() {
        auto o = tc.poll_write();
        REQUIRE(o.has_value());
        return *o;
    }

    void drain_outbound() {
        while (tc.poll_write().has_value()) {
        }
    }

    std::optional<TurnClientEvent> poll_event() { return tc.poll_event(); }

    void advance(Duration d) {
        test_now += d;
        (void)tc.handle_timeout(test_now);
    }

    void deliver(Bytes bytes) {
        RawDatagram dg{server, std::move(bytes)};
        (void)tc.handle_read(std::move(dg));
    }
};

// Build a TurnClientCmd using designated initializers (silences -Wmissing-field-initializers
// while keeping test call sites readable).
inline TurnClientCmd make_cmd(TurnClientCmd::Kind kind, TransportAddress peer = {},
                              std::uint16_t channel = 0, Bytes data = {},
                              std::optional<std::uint32_t> lifetime = {},
                              std::optional<std::uint8_t> family = {},
                              std::optional<std::uint64_t> token = {}) {
    return {.kind = kind,
            .peer = peer,
            .channel = channel,
            .data = std::move(data),
            .lifetime = lifetime,
            .requested_family = family,
            .reservation_token = token};
}

inline bool same_bytes(ByteSpan a, ByteSpan b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

// Build a TurnAttr holding a shared STUN AttrValue (delegation).  Two-step
// construction avoids nested-variant brace-init ambiguity.
inline TurnAttr shared_attr(std::uint16_t type, AttrValue v) {
    TurnAttr a;
    a.type = type;
    a.value = TurnAttrValue(std::in_place_type<AttrValue>, std::move(v));
    return a;
}
// Build a canned Allocate success response with the given transaction id.
inline Bytes make_alloc_success(TxnId txn, TransportAddress relayed, TransportAddress srflx,
                                std::uint32_t lifetime) {
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorRelayedAddress, TurnAttrValue{XorRelayedAddress{relayed}}});
    m.attrs.push_back(shared_attr(kAttrXorMappedAddress, AttrValue{XorMappedAddr{srflx}}));
    m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{lifetime}}});
    return unwrap(byoio::turn::encode(m));
}

// Build a canned error response with the given transaction id and error code.
inline Bytes make_error(TxnId txn, std::uint16_t method, std::uint16_t code, std::string reason,
                        std::string realm = {}, std::string nonce = {}) {
    TurnMessage m;
    m.method = method;
    m.cls = MsgClass::Error;
    m.txn_id = txn;
    m.attrs.push_back(shared_attr(kAttrErrorCode, AttrValue{ErrorCode{code, reason}}));
    if (!realm.empty()) {
        m.attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{realm}}));
    }
    if (!nonce.empty()) {
        m.attrs.push_back(shared_attr(kAttrNonce, AttrValue{TextAttr{nonce}}));
    }
    return unwrap(byoio::turn::encode(m));
}

// Build a canned CreatePermission success response (no attrs).
inline Bytes make_createperm_success(TxnId txn) {
    TurnMessage m;
    m.method = kMethodCreatePermission;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    return unwrap(byoio::turn::encode(m));
}

// Build a canned ChannelBind success response.
inline Bytes make_channelbind_success(TxnId txn) {
    TurnMessage m;
    m.method = kMethodChannelBind;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    return unwrap(byoio::turn::encode(m));
}

// Build a canned Data indication.
inline Bytes make_data_indication(TxnId txn, TransportAddress peer, Bytes data) {
    TurnMessage m;
    m.method = kMethodData;
    m.cls = MsgClass::Indication;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
    m.attrs.push_back({kAttrData, TurnAttrValue{Data{data}}});
    return unwrap(byoio::turn::encode(m));
}

// Build canned ChannelData bytes.
inline Bytes make_channel_data(std::uint16_t channel, Bytes data) {
    ChannelData cd;
    cd.channel = channel;
    cd.data = std::move(data);
    return unwrap(byoio::turn::encode_channel_data(cd));
}

// Extract the transaction id from a STUN-formatted request (for correlating responses).
inline TxnId txn_of(ByteSpan bytes) {
    auto r = byoio::turn::decode(bytes);
    REQUIRE(r);
    return r.value().txn_id;
}

// Append MESSAGE-INTEGRITY via byoio::crypto::NullCrypto, whose HMAC ignores its inputs and
// always returns zero bytes -- so any key "verifies", but the attribute must
// still be *present* once a request has been signed (post-401/438 challenge),
// per the fix in turn/client.hpp requiring MESSAGE-INTEGRITY on responses to
// signed requests.
inline Bytes sign(Bytes enc) {
    byoio::crypto::NullCrypto crypto;
    (void)byoio::stun::add_message_integrity(enc, to_span(Bytes{}), crypto);
    return enc;
}

// Like sign(), but adds MESSAGE-INTEGRITY-SHA256 instead -- byoio::crypto::NullCrypto's HMAC
// ignores its inputs and always returns zero bytes, so any key "verifies".
inline Bytes sign_sha256(Bytes enc) {
    byoio::crypto::NullCrypto crypto;
    (void)byoio::stun::add_message_integrity_sha256(enc, to_span(Bytes{}), crypto);
    return enc;
}

// Complete the full 401 dance + signed Allocate success: the client ends up
// Allocated and every subsequent request it sends is signed, so canned
// responses to those must be sign()-wrapped (RFC 8489 §9.2.5 discards an
// unsigned response to a signed request -- and an unsigned Success even to
// the first, unsigned request).
inline TxnId allocate_ok(Harness& h, std::uint32_t lifetime = 600,
                         TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50},
                                                                           50000),
                         TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853)) {
    h.send(make_cmd(TurnClientCmd::Kind::Allocate));
    const auto out = h.drain_one();
    const auto txn = txn_of(to_span(out.bytes));
    h.deliver(make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
    const auto out2 = h.drain_one();
    const auto txn2 = txn_of(to_span(out2.bytes));
    h.deliver(sign(make_alloc_success(txn2, relayed, srflx, lifetime)));
    const auto ev = h.poll_event();
    REQUIRE(ev.has_value());
    REQUIRE(ev->kind == TurnClientEvent::Kind::Allocated);
    return txn2;
}

// Does the TURN message carry an attribute of this type?
inline bool has_attr(const TurnMessage& m, std::uint16_t type) {
    for (const auto& a : m.attrs)
        if (a.type == type) return true;
    return false;
}

// Extract a shared STUN text attribute (USERNAME/REALM/NONCE) from a TURN message.
inline std::optional<std::string> text_attr_of(const TurnMessage& m, std::uint16_t type) {
    for (const auto& a : m.attrs) {
        if (a.type == type) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* t = std::get_if<TextAttr>(sv)) return t->s;
            }
        }
    }
    return std::nullopt;
}

inline void allocate_for_expiry(Harness& h) {
    TurnClientTestAccess::set_now(TimePoint{});
    h.tc.set_now(TimePoint{});
    allocate_ok(h, 2400);
}
inline void bind_for_expiry(Harness& h, TransportAddress peer, std::uint16_t channel) {
    h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, channel));
    const auto request = h.drain_one();
    h.deliver(sign(make_channelbind_success(txn_of(to_span(request.bytes)))));
    (void)h.poll_event();
}

}  // namespace byoio::test
