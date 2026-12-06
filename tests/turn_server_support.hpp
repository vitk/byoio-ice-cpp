// Fixtures shared by the TurnServerAgent test executable's translation units.
//
// `turn_server_tests.cpp` was split into several translation units that link into one
// executable. What their anonymous namespaces held is here, in `byoio::test`. Every
// function and variable says `inline`, because more than one translation unit
// includes this header; the clock `test_now` is one variable for them all.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <stdexcept>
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
#include "byoio/turn/codec.hpp"
#include "byoio/turn/server.hpp"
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

// Deterministic crypto stub: HMAC/MD5/SHA256 return zeros.  This lets us build
// integrity-protected requests with a known key and have the server verify them
// (zeros == zeros) without depending on real OpenSSL in the state-machine tests.
static_assert(byoio::crypto::CryptoProvider<byoio::crypto::NullCrypto>);
// A provider whose generator fails once `random_fails` is set. CryptoProvider
// lets random_bytes throw, and OpenSSLCrypto does when RAND_bytes fails;
// everything else about this one is NullCrypto's. It has to work at first:
// the agent's nonce validator seeds its secret from the provider at
// construction.
inline bool random_fails = false;
struct RandomFailsCrypto : byoio::crypto::NullCrypto {
    void random_bytes(byoio::core::MutByteSpan out) const {
        if (random_fails) throw std::runtime_error("random generator failed");
        byoio::crypto::NullCrypto::random_bytes(out);
    }
};
static_assert(byoio::crypto::CryptoProvider<RandomFailsCrypto>);

inline TimePoint test_now{};

using Server = TurnServerAgent<byoio::crypto::NullCrypto>;
// Randomness for test-built requests. NullCrypto yields a deterministic
// sequence, so ids never collide across independently built messages.
inline byoio::crypto::NullCrypto test_id_crypto{};
static_assert(byoio::core::Protocol<Server, TurnServerDatagram, std::monostate, TurnServerEvent>);

// Test access to the injectable clock.
struct TestAccess {
    static void set_now(TimePoint t) { test_now = t; }
};

inline const TransportAddress client = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
inline const TransportAddress client2 = TransportAddress::ipv4({192, 0, 2, 2}, 32854);
inline const TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
inline const TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
inline const TransportAddress peer6 =
    TransportAddress::ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}, 4000);

// Build a TurnAttr holding a shared STUN AttrValue (delegation).  Two-step
// construction avoids nested-variant brace-init ambiguity.
inline TurnAttr shared_attr(std::uint16_t type, AttrValue v) {
    TurnAttr a;
    a.type = type;
    a.value = TurnAttrValue(std::in_place_type<AttrValue>, std::move(v));
    return a;
}

// ---- canned client requests ----

inline Bytes make_allocate(TxnId txn, std::uint8_t proto = kProtoUdp,
                           std::optional<std::uint8_t> family = std::nullopt) {
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{proto}}});
    if (family) {
        m.attrs.push_back(
            {kAttrRequestedAddressFamily, TurnAttrValue{RequestedAddressFamily{*family}}});
    }
    return unwrap(byoio::turn::encode(m));
}

template <class Agent>
std::string issued_nonce(Agent& agent, TransportAddress source) {
    REQUIRE(agent.handle_read({source, make_allocate(random_txn_id(test_id_crypto))}));
    auto out = agent.poll_write();
    REQUIRE(out);
    auto message = byoio::turn::decode(to_span(out->bytes));
    REQUIRE(message);
    for (const auto& attribute : message.value().attrs)
        if (attribute.type == kAttrNonce)
            if (const auto* shared = std::get_if<AttrValue>(&attribute.value))
                if (const auto* text = std::get_if<TextAttr>(shared)) return text->s;
    FAIL("server did not issue a nonce");
    return {};
}

inline Bytes make_allocate_with_username(TxnId txn, std::string username) {
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
    m.attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{std::move(username)}}));
    return byoio::turn::encode(m).value();
}

inline Bytes make_refresh(TxnId txn, std::uint32_t lifetime) {
    TurnMessage m;
    m.method = kMethodRefresh;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{lifetime}}});
    return unwrap(byoio::turn::encode(m));
}

inline Bytes make_create_permission(TxnId txn, TransportAddress p) {
    TurnMessage m;
    m.method = kMethodCreatePermission;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{p}}});
    return unwrap(byoio::turn::encode(m));
}

// RFC 8656 §10.2: one request, several XOR-PEER-ADDRESS attributes.
inline Bytes make_create_permission_multi(TxnId txn, std::vector<TransportAddress> peers) {
    TurnMessage m;
    m.method = kMethodCreatePermission;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    for (const auto& p : peers) {
        m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{p}}});
    }
    return unwrap(byoio::turn::encode(m));
}

inline Bytes make_channel_bind(TxnId txn, std::uint16_t channel, TransportAddress p) {
    TurnMessage m;
    m.method = kMethodChannelBind;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrChannelNumber, TurnAttrValue{ChannelNumber{channel}}});
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{p}}});
    return unwrap(byoio::turn::encode(m));
}

inline Bytes make_send_indication(TxnId txn, TransportAddress p, Bytes data) {
    TurnMessage m;
    m.method = kMethodSend;
    m.cls = MsgClass::Indication;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{p}}});
    m.attrs.push_back({kAttrData, TurnAttrValue{Data{data}}});
    return unwrap(byoio::turn::encode(m));
}

inline Bytes make_channel_data_msg(std::uint16_t channel, Bytes data) {
    ChannelData cd;
    cd.channel = channel;
    cd.data = std::move(data);
    return unwrap(byoio::turn::encode_channel_data(cd));
}

// A CreatePermission request with no XOR-PEER-ADDRESS (malformed).
inline Bytes make_create_permission_no_peer(TxnId txn) {
    TurnMessage m;
    m.method = kMethodCreatePermission;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    return unwrap(byoio::turn::encode(m));
}

// A request with an unrecognized method (hits the dispatch default -> 400).
inline Bytes make_unknown_method_request(TxnId txn) {
    TurnMessage m;
    m.method = 0x0001;  // Binding — valid STUN, not handled by the TURN server
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    return unwrap(byoio::turn::encode(m));
}

// A Data indication from the client (method=Data, cls=Indication).  The server
// only relays Send indications, so a Data indication is silently discarded.
inline Bytes make_data_indication_from_client(TxnId txn) {
    TurnMessage m;
    m.method = kMethodData;
    m.cls = MsgClass::Indication;
    m.txn_id = txn;
    return unwrap(byoio::turn::encode(m));
}

// A Send indication with no XOR-PEER-ADDRESS.
inline Bytes make_send_no_peer(TxnId txn, Bytes data) {
    TurnMessage m;
    m.method = kMethodSend;
    m.cls = MsgClass::Indication;
    m.txn_id = txn;
    m.attrs.push_back({kAttrData, TurnAttrValue{Data{data}}});
    return unwrap(byoio::turn::encode(m));
}

// A Send indication with a peer but missing DATA.
inline Bytes make_send_empty_data(TxnId txn, TransportAddress p) {
    TurnMessage m;
    m.method = kMethodSend;
    m.cls = MsgClass::Indication;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{p}}});
    return unwrap(byoio::turn::encode(m));
}

// An integrity-protected Allocate (long-term creds).  `key` is the ha1 the
// server's policy will return for this username; with byoio::crypto::NullCrypto the HMAC is
// all zeros, so verification succeeds iff the policy returns the same key.
inline Bytes make_authed_allocate(TxnId txn, std::string username, std::string realm,
                                  std::string nonce, ByteSpan key,
                                  const byoio::crypto::NullCrypto& crypto) {
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
    m.attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{std::move(username)}}));
    m.attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{std::move(realm)}}));
    m.attrs.push_back(shared_attr(kAttrNonce, AttrValue{TextAttr{std::move(nonce)}}));
    Bytes enc = unwrap(byoio::turn::encode(m));
    (void)add_message_integrity(enc, key, crypto);
    return enc;
}

// ---- response inspection ----

inline TurnMessage decode_resp(ByteSpan b) {
    auto r = byoio::turn::decode(b);
    REQUIRE(r);
    return r.value();
}

inline std::optional<std::uint16_t> error_code_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrErrorCode) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* e = std::get_if<ErrorCode>(sv)) return e->code;
            }
        }
    }
    return std::nullopt;
}

inline std::optional<TransportAddress> xor_relayed_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrXorRelayedAddress) {
            if (const auto* v = std::get_if<XorRelayedAddress>(&a.value)) return v->addr;
        }
    }
    return std::nullopt;
}

inline std::optional<TransportAddress> xor_mapped_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrXorMappedAddress) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* x = std::get_if<XorMappedAddr>(sv)) return x->addr;
            }
        }
    }
    return std::nullopt;
}

inline std::optional<std::uint32_t> lifetime_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrLifetime) {
            if (const auto* v = std::get_if<Lifetime>(&a.value)) return v->seconds;
        }
    }
    return std::nullopt;
}

inline std::optional<TransportAddress> xor_peer_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrXorPeerAddress) {
            if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) return v->addr;
        }
    }
    return std::nullopt;
}

inline std::optional<Bytes> data_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrData) {
            if (const auto* v = std::get_if<Data>(&a.value)) return v->data;
        }
    }
    return std::nullopt;
}

inline std::optional<Icmp> icmp_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrIcmp) {
            if (const auto* v = std::get_if<Icmp>(&a.value)) return *v;
        }
    }
    return std::nullopt;
}

inline const ServerAction* find_action(const std::vector<ServerAction>& v, ServerAction::Kind k) {
    for (const auto& a : v) {
        if (a.kind == k) return &a;
    }
    return nullptr;
}

// ---- harness ----

template <class CP = byoio::crypto::NullCrypto>
struct Harness {
    TurnServerAgent<CP> agent;
    std::vector<ServerAction> actions;

    Harness() { agent.set_now(test_now); }

    void deliver(TransportAddress from, Bytes bytes) {
        (void)agent.handle_read({from, std::move(bytes)});
        drain_actions();
    }

    void drain_actions() {
        while (auto a = agent.poll_read()) {
            if (a->kind == ServerAction::Kind::AllocateRelaySocket) {
                relay_operation_by_client[a->client] = a->operation;
            }
            actions.push_back(*a);
        }
    }

    TurnServerOutbound drain_one() {
        auto o = agent.poll_write();
        REQUIRE(o.has_value());
        return *o;
    }

    std::optional<TurnServerOutbound> try_write() { return agent.poll_write(); }

    // Per-client operation tokens seen in AllocateRelaySocket actions
    // (mandatory correlation since the token-omission rejection); survives
    // tests clearing `actions` before completing the bind.
    std::map<TransportAddress, std::uint32_t> relay_operation_by_client;

    std::uint32_t relay_token(TransportAddress c) {
        auto it = relay_operation_by_client.find(c);
        REQUIRE(it != relay_operation_by_client.end());
        return it->second;
    }

    void relay_bound(TransportAddress c, TransportAddress r) {
        TurnServerEvent ev{};
        ev.kind = TurnServerEvent::Kind::RelaySocketBound;
        ev.client = c;
        ev.relayed = r;
        ev.operation = relay_token(c);
        (void)agent.handle_event(ev);
        drain_actions();
    }

    void relay_error(TransportAddress c) {
        TurnServerEvent ev{};
        ev.kind = TurnServerEvent::Kind::RelaySocketError;
        ev.client = c;
        ev.operation = relay_token(c);
        (void)agent.handle_event(ev);
        drain_actions();
    }

    void peer_datagram(TransportAddress r, TransportAddress p, Bytes data) {
        TurnServerEvent ev{};
        ev.kind = TurnServerEvent::Kind::PeerDatagram;
        ev.relayed = r;
        ev.peer = p;
        ev.data = std::move(data);
        (void)agent.handle_event(ev);
        drain_actions();
    }

    void peer_icmp(TransportAddress r, TransportAddress p, Icmp icmp) {
        TurnServerEvent ev{};
        ev.kind = TurnServerEvent::Kind::PeerIcmp;
        ev.relayed = r;
        ev.peer = p;
        ev.icmp = std::move(icmp);
        (void)agent.handle_event(ev);
        drain_actions();
    }

    void advance(Duration d) {
        test_now += d;
        (void)agent.handle_timeout(test_now);
        drain_actions();
    }
};

// Complete an allocation for `c` on `r`, draining the AllocateRelaySocket action.
template <class H>
void complete_allocate(H& h, TransportAddress c, TransportAddress r) {
    TxnId txn{};
    txn[0] = std::byte{0x01};
    h.deliver(c, make_allocate(txn));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    h.relay_bound(c, r);
    (void)h.drain_one();  // Allocate success response
    h.actions.clear();
}

}  // namespace byoio::test
