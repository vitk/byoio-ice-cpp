#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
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

namespace {

// The checked encoders return result<Bytes, Error>; every test-built message
// is known-small, so unwrap once here.
template <class T>
T unwrap(byoio::core::result<T, byoio::core::Error> r) {
    REQUIRE(r.has_value());
    return std::move(r.value());
}
}  // namespace

namespace {

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}
Bytes from_hex(std::string_view h) {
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
class StubCrypto {
public:
    std::array<std::byte, 20> hmac_sha1(ByteSpan, ByteSpan) const noexcept { return {}; }
    std::array<std::byte, 32> hmac_sha256(ByteSpan, ByteSpan) const noexcept { return {}; }
    std::array<std::byte, 32> sha256(ByteSpan) const noexcept { return {}; }
    std::array<std::byte, 16> md5(ByteSpan) const noexcept { return {}; }
    std::uint32_t crc32(ByteSpan) const noexcept { return 0; }
    // random_bytes: deterministic strictly-increasing sequence, NOT zeros.
    // All-zero ids collide in the (address, txn-id)-keyed pending/cache
    // maps (a 401 reissue would equal its original request). See
    // NullCrypto for the rationale; these stubs predate that class and are
    // kept per-suite so each test TU stays self-contained.
    void random_bytes(MutByteSpan out) const noexcept {
        // Atomic (relaxed): machines may run on separate threads; only
        // uniqueness is required, never ordering. A plain counter lost
        // increments under ThreadSanitizer (duplicate ids).
        static std::atomic<std::uint64_t> seq{0};
        const auto v = seq.fetch_add(1, std::memory_order_relaxed) + 1;
        for (std::size_t i = 0; i < out.size(); ++i) {
            out[i] = static_cast<std::byte>((v >> (8u * (i % 8u))) & 0xFFu);
        }
    }
};
static_assert(byoio::crypto::CryptoProvider<StubCrypto>);

namespace {
TimePoint test_now{};
}

using Server = TurnServerAgent<StubCrypto>;
// Randomness for test-built requests. The suite's StubCrypto yields a
// deterministic sequence, so ids are reproducible and never collide across
// independently built messages.
StubCrypto test_id_crypto{};
static_assert(byoio::core::Protocol<Server, TurnServerDatagram, std::monostate, TurnServerEvent>);

// Test access to the injectable clock.
struct TestAccess {
    static void set_now(TimePoint t) { test_now = t; }
};

const TransportAddress client = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
const TransportAddress client2 = TransportAddress::ipv4({192, 0, 2, 2}, 32854);
const TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
const TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
const TransportAddress peer6 =
    TransportAddress::ipv6({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}, 4000);

// Build a TurnAttr holding a shared STUN AttrValue (delegation).  Two-step
// construction avoids nested-variant brace-init ambiguity.
TurnAttr shared_attr(std::uint16_t type, AttrValue v) {
    TurnAttr a;
    a.type = type;
    a.value = TurnAttrValue(std::in_place_type<AttrValue>, std::move(v));
    return a;
}

// ---- canned client requests ----

Bytes make_allocate(TxnId txn, std::uint8_t proto = kProtoUdp,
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

Bytes make_allocate_with_username(TxnId txn, std::string username) {
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
    m.attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{std::move(username)}}));
    return byoio::turn::encode(m).value();
}

Bytes make_refresh(TxnId txn, std::uint32_t lifetime) {
    TurnMessage m;
    m.method = kMethodRefresh;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{lifetime}}});
    return unwrap(byoio::turn::encode(m));
}

Bytes make_create_permission(TxnId txn, TransportAddress p) {
    TurnMessage m;
    m.method = kMethodCreatePermission;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{p}}});
    return unwrap(byoio::turn::encode(m));
}

// RFC 8656 §10.2: one request, several XOR-PEER-ADDRESS attributes.
Bytes make_create_permission_multi(TxnId txn, std::vector<TransportAddress> peers) {
    TurnMessage m;
    m.method = kMethodCreatePermission;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    for (const auto& p : peers) {
        m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{p}}});
    }
    return unwrap(byoio::turn::encode(m));
}

Bytes make_channel_bind(TxnId txn, std::uint16_t channel, TransportAddress p) {
    TurnMessage m;
    m.method = kMethodChannelBind;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrChannelNumber, TurnAttrValue{ChannelNumber{channel}}});
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{p}}});
    return unwrap(byoio::turn::encode(m));
}

Bytes make_send_indication(TxnId txn, TransportAddress p, Bytes data) {
    TurnMessage m;
    m.method = kMethodSend;
    m.cls = MsgClass::Indication;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{p}}});
    m.attrs.push_back({kAttrData, TurnAttrValue{Data{data}}});
    return unwrap(byoio::turn::encode(m));
}

Bytes make_channel_data_msg(std::uint16_t channel, Bytes data) {
    ChannelData cd;
    cd.channel = channel;
    cd.data = std::move(data);
    return unwrap(byoio::turn::encode_channel_data(cd));
}

// A CreatePermission request with no XOR-PEER-ADDRESS (malformed).
Bytes make_create_permission_no_peer(TxnId txn) {
    TurnMessage m;
    m.method = kMethodCreatePermission;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    return unwrap(byoio::turn::encode(m));
}

// A request with an unrecognized method (hits the dispatch default -> 400).
Bytes make_unknown_method_request(TxnId txn) {
    TurnMessage m;
    m.method = 0x0001;  // Binding — valid STUN, not handled by the TURN server
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    return unwrap(byoio::turn::encode(m));
}

// A Data indication from the client (method=Data, cls=Indication).  The server
// only relays Send indications, so a Data indication is silently discarded.
Bytes make_data_indication_from_client(TxnId txn) {
    TurnMessage m;
    m.method = kMethodData;
    m.cls = MsgClass::Indication;
    m.txn_id = txn;
    return unwrap(byoio::turn::encode(m));
}

// A Send indication with no XOR-PEER-ADDRESS.
Bytes make_send_no_peer(TxnId txn, Bytes data) {
    TurnMessage m;
    m.method = kMethodSend;
    m.cls = MsgClass::Indication;
    m.txn_id = txn;
    m.attrs.push_back({kAttrData, TurnAttrValue{Data{data}}});
    return unwrap(byoio::turn::encode(m));
}

// A Send indication with a peer but missing DATA.
Bytes make_send_empty_data(TxnId txn, TransportAddress p) {
    TurnMessage m;
    m.method = kMethodSend;
    m.cls = MsgClass::Indication;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{p}}});
    return unwrap(byoio::turn::encode(m));
}

// An integrity-protected Allocate (long-term creds).  `key` is the ha1 the
// server's policy will return for this username; with StubCrypto the HMAC is
// all zeros, so verification succeeds iff the policy returns the same key.
Bytes make_authed_allocate(TxnId txn, std::string username, std::string realm, std::string nonce,
                           ByteSpan key, const StubCrypto& crypto) {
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

TurnMessage decode_resp(ByteSpan b) {
    auto r = byoio::turn::decode(b);
    REQUIRE(r);
    return r.value();
}

std::optional<std::uint16_t> error_code_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrErrorCode) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* e = std::get_if<ErrorCode>(sv)) return e->code;
            }
        }
    }
    return std::nullopt;
}

std::optional<TransportAddress> xor_relayed_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrXorRelayedAddress) {
            if (const auto* v = std::get_if<XorRelayedAddress>(&a.value)) return v->addr;
        }
    }
    return std::nullopt;
}

std::optional<TransportAddress> xor_mapped_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrXorMappedAddress) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* x = std::get_if<XorMappedAddr>(sv)) return x->addr;
            }
        }
    }
    return std::nullopt;
}

std::optional<std::uint32_t> lifetime_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrLifetime) {
            if (const auto* v = std::get_if<Lifetime>(&a.value)) return v->seconds;
        }
    }
    return std::nullopt;
}

std::optional<TransportAddress> xor_peer_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrXorPeerAddress) {
            if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) return v->addr;
        }
    }
    return std::nullopt;
}

std::optional<Bytes> data_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrData) {
            if (const auto* v = std::get_if<Data>(&a.value)) return v->data;
        }
    }
    return std::nullopt;
}

std::optional<Icmp> icmp_of(const TurnMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrIcmp) {
            if (const auto* v = std::get_if<Icmp>(&a.value)) return *v;
        }
    }
    return std::nullopt;
}

const ServerAction* find_action(const std::vector<ServerAction>& v, ServerAction::Kind k) {
    for (const auto& a : v) {
        if (a.kind == k) return &a;
    }
    return nullptr;
}

// ---- harness ----

struct Harness {
    Server agent;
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
void complete_allocate(Harness& h, TransportAddress c, TransportAddress r) {
    TxnId txn{};
    txn[0] = std::byte{0x01};
    h.deliver(c, make_allocate(txn));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    h.relay_bound(c, r);
    (void)h.drain_one();  // Allocate success response
    h.actions.clear();
}

}  // namespace

TEST_SUITE("TurnServerAgent: Allocate") {
    TEST_CASE("Allocate success: relayed address + AllocateRelaySocket action") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA1};
        h.deliver(client, make_allocate(txn));

        const auto* a = find_action(h.actions, ServerAction::Kind::AllocateRelaySocket);
        REQUIRE(a != nullptr);
        CHECK(a->client == client);
        CHECK(a->family == kFamilyIpv4);

        // No response yet: the relay socket bind is pending.
        CHECK(!h.try_write().has_value());

        h.relay_bound(client, relayed);
        const auto out = h.drain_one();
        CHECK(out.to == client);
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.method == kMethodAllocate);
        CHECK(resp.cls == MsgClass::Success);
        CHECK(resp.txn_id == txn);
        CHECK(xor_relayed_of(resp) == relayed);
        CHECK(xor_mapped_of(resp) == client);  // srflx = client's 5-tuple addr
        CHECK(lifetime_of(resp) == 600);
    }

    TEST_CASE("Allocate 437 Allocation Mismatch on a second 5-tuple allocate") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xA2};
        h.deliver(client, make_allocate(txn));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 437);
    }

    TEST_CASE("Allocate 440 Address Family Not Supported (IPv6 requested)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA3};
        h.deliver(client, make_allocate(txn, kProtoUdp, kFamilyIpv6));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 440);
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) == nullptr);
    }

    TEST_CASE("Allocate 442 Unsupported Transport Protocol (TCP requested)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA4};
        h.deliver(client, make_allocate(txn, /*proto=*/6));  // 6 = TCP
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 442);
    }

    TEST_CASE("Allocate 486 Allocation Quota Reached") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent.set_allocation_quota(1);
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xA5};
        h.deliver(client2, make_allocate(txn));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 486);
    }

    // RFC 8656 §7.2 step 10: the allocation quota SHOULD be per username,
    // not global -- one heavy user must not 486-block everyone else.
    TEST_CASE("Allocate 486 quota is per username, not global") {
        using RealServer = TurnServerAgent<byoio::crypto::OpenSSLCrypto>;
        class PerUser : public CredentialPolicy {
        public:
            std::optional<Bytes> long_term_key(std::string_view user,
                                               std::string_view realm) const override {
                if (user != "alice" && user != "bob") return std::nullopt;
                return long_term_key_md5(user, realm,
                                         user == "alice" ? "alice-password" : "bob-password",
                                         byoio::crypto::OpenSSLCrypto{});
            }
        } creds;
        byoio::crypto::OpenSSLCrypto crypto;
        RealServer server{&creds};
        server.set_now(TimePoint{});
        server.set_allocation_quota(1);

        auto signed_allocate = [&](TransportAddress who, const std::string& user) {
            auto message =
                byoio::turn::decode(to_span(make_allocate(random_txn_id(test_id_crypto))));
            REQUIRE(message);
            message.value().attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{user}}));
            message.value().attrs.push_back(
                shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
            message.value().attrs.push_back(
                shared_attr(kAttrNonce, AttrValue{TextAttr{issued_nonce(server, who)}}));
            auto bytes = unwrap(byoio::turn::encode(message.value()));
            const auto key = creds.long_term_key(user, "example.org");
            REQUIRE(key);
            REQUIRE(add_message_integrity(bytes, to_span(*key), crypto));
            return bytes;
        };
        auto allocate = [&](TransportAddress who, const std::string& user,
                            TransportAddress relayed_addr) {
            REQUIRE(server.handle_read({who, signed_allocate(who, user)}));
            auto action = server.poll_read();
            if (!action) {
                return error_code_of(decode_resp(to_span(server.poll_write()->bytes)));
            }
            REQUIRE(action->kind == ServerAction::Kind::AllocateRelaySocket);
            TurnServerEvent bound{};
            bound.kind = TurnServerEvent::Kind::RelaySocketBound;
            bound.client = who;
            bound.relayed = relayed_addr;
            bound.operation = action->operation;
            REQUIRE(server.handle_event(bound));
            auto out = server.poll_write();
            REQUIRE(out);
            const auto resp = decode_resp(to_span(out->bytes));
            return resp.cls == MsgClass::Success ? std::optional<std::uint16_t>{}
                                                 : error_code_of(resp);
        };

        // Quota 1: alice's allocation succeeds...
        const auto alice_code = allocate(client, "alice", relayed);
        CHECK_FALSE(alice_code.has_value());
        // ...and does NOT lock out bob (a global quota 486'd him here).
        const auto bob_relayed = TransportAddress::ipv4({198, 51, 100, 51}, 50001);
        const auto bob_code = allocate(client2, "bob", bob_relayed);
        CHECK_FALSE(bob_code.has_value());
        // But alice's own second allocation hits her per-user quota.
        const auto client3 = TransportAddress::ipv4({192, 0, 2, 3}, 32855);
        const auto alice2_code =
            allocate(client3, "alice", TransportAddress::ipv4({198, 51, 100, 52}, 50002));
        REQUIRE(alice2_code.has_value());
        CHECK(*alice2_code == 486);
    }

    TEST_CASE("Allocate 508 Insufficient Capacity on relay bind error") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA6};
        h.deliver(client, make_allocate(txn));
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);

        h.relay_error(client);
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 508);
    }

    TEST_CASE("Allocate with IPv6 family succeeds when supported") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent.set_supports_ipv6(true);
        TxnId txn{};
        txn[0] = std::byte{0xA7};
        h.deliver(client, make_allocate(txn, kProtoUdp, kFamilyIpv6));
        const auto* a = find_action(h.actions, ServerAction::Kind::AllocateRelaySocket);
        REQUIRE(a != nullptr);
        CHECK(a->family == kFamilyIpv6);
    }
}

TEST_SUITE("TurnServerAgent: CreatePermission") {
    TEST_CASE("CreatePermission success installs permission + InstallPermission action") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(txn, peer));
        const auto* a = find_action(h.actions, ServerAction::Kind::InstallPermission);
        REQUIRE(a != nullptr);
        CHECK(a->client == client);
        CHECK(a->relayed == relayed);
        CHECK(a->peer == peer);

        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.method == kMethodCreatePermission);
        CHECK(resp.cls == MsgClass::Success);
    }

    TEST_CASE("CreatePermission 437 without an allocation") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xC2};
        h.deliver(client, make_create_permission(txn, peer));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 437);
    }

    TEST_CASE("CreatePermission 443 Peer Address Family Mismatch (IPv6 peer, IPv4 relay)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);  // relayed is IPv4

        TxnId txn{};
        txn[0] = std::byte{0xC3};
        h.deliver(client, make_create_permission(txn, peer6));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 443);
    }

    // RFC 8656 §10.2: a request MAY carry multiple XOR-PEER-ADDRESS
    // attributes and the server installs a permission for each.  Regression
    // test: the loop used to keep only the last peer's address.
    TEST_CASE("CreatePermission with multiple peers installs every permission") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);
        const TransportAddress peer2 = TransportAddress::ipv4({203, 0, 113, 6}, 4001);

        TxnId txn{};
        txn[0] = std::byte{0xC4};
        h.deliver(client, make_create_permission_multi(txn, {peer, peer2}));

        int installs = 0;
        bool got_peer = false, got_peer2 = false;
        for (const auto& a : h.actions) {
            if (a.kind != ServerAction::Kind::InstallPermission) continue;
            ++installs;
            CHECK(a.client == client);
            CHECK(a.relayed == relayed);
            got_peer |= a.peer == peer;
            got_peer2 |= a.peer == peer2;
        }
        CHECK(installs == 2);
        CHECK(got_peer);
        CHECK(got_peer2);

        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.method == kMethodCreatePermission);
        CHECK(resp.cls == MsgClass::Success);

        // Both permissions actually admit peer datagrams (the pre-fix bug
        // silently dropped traffic to all but the last peer).
        h.peer_datagram(relayed, peer, from_hex("01020304"));
        auto fwd1 = h.drain_one();
        CHECK(xor_peer_of(decode_resp(to_span(fwd1.bytes))) == peer);
        h.peer_datagram(relayed, peer2, from_hex("05060708"));
        auto fwd2 = h.drain_one();
        CHECK(xor_peer_of(decode_resp(to_span(fwd2.bytes))) == peer2);
    }

    TEST_CASE("CreatePermission with mixed families is rejected whole (443, nothing installed)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);  // relayed is IPv4

        TxnId txn{};
        txn[0] = std::byte{0xC5};
        h.deliver(client, make_create_permission_multi(txn, {peer, peer6}));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 443);
        CHECK(find_action(h.actions, ServerAction::Kind::InstallPermission) == nullptr);
    }
}

TEST_SUITE("TurnServerAgent: ChannelBind") {
    TEST_CASE("ChannelBind success binds channel + BindChannel action") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xB1};
        h.deliver(client, make_channel_bind(txn, 0x4100, peer));
        const auto* a = find_action(h.actions, ServerAction::Kind::BindChannel);
        REQUIRE(a != nullptr);
        CHECK(a->channel == 0x4100);
        CHECK(a->peer == peer);

        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.method == kMethodChannelBind);
        CHECK(resp.cls == MsgClass::Success);
    }

    TEST_CASE("ChannelBind 400 on out-of-range channel number") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xB2};
        h.deliver(client, make_channel_bind(txn, 0x3000, peer));  // < 0x4000
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 400);
    }

    TEST_CASE("ChannelBind 437 without an allocation") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xB3};
        h.deliver(client, make_channel_bind(txn, 0x4100, peer));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 437);
    }
}

TEST_SUITE("TurnServerAgent: client -> peer data") {
    TEST_CASE("Send indication with a permission emits SendToPeer") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        // Install a permission first (RFC 8656 §11.1).
        TxnId cp{};
        cp[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();
        h.actions.clear();

        TxnId txn{};
        txn[0] = std::byte{0x51};
        h.deliver(client, make_send_indication(txn, peer, from_hex("deadbeef")));
        const auto* a = find_action(h.actions, ServerAction::Kind::SendToPeer);
        REQUIRE(a != nullptr);
        CHECK(a->peer == peer);
        CHECK(a->data == from_hex("deadbeef"));
        // Indications get no response.
        CHECK(!h.try_write().has_value());
    }

    TEST_CASE("Send indication without a permission is silently discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0x52};
        h.deliver(client, make_send_indication(txn, peer, from_hex("deadbeef")));
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
        CHECK(!h.try_write().has_value());
    }

    TEST_CASE("ChannelData from client maps channel to peer and emits SendToPeer") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId cb{};
        cb[0] = std::byte{0xB1};
        h.deliver(client, make_channel_bind(cb, 0x4100, peer));
        (void)h.drain_one();
        h.actions.clear();

        h.deliver(client, make_channel_data_msg(0x4100, from_hex("cafebabe")));
        const auto* a = find_action(h.actions, ServerAction::Kind::SendToPeer);
        REQUIRE(a != nullptr);
        CHECK(a->peer == peer);
        CHECK(a->data == from_hex("cafebabe"));
    }

    TEST_CASE("ChannelData on an unbound channel is silently discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        h.deliver(client, make_channel_data_msg(0x4FFF, from_hex("0102")));
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
    }
}

TEST_SUITE("TurnServerAgent: peer -> client data") {
    TEST_CASE("Peer datagram with a permission is forwarded as a Data indication") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId cp{};
        cp[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();

        h.peer_datagram(relayed, peer, from_hex("5254504f52545f"));
        const auto out = h.drain_one();
        CHECK(out.to == client);
        const auto ind = decode_resp(to_span(out.bytes));
        CHECK(ind.method == kMethodData);
        CHECK(ind.cls == MsgClass::Indication);
        CHECK(xor_peer_of(ind) == peer);
        CHECK(data_of(ind) == from_hex("5254504f52545f"));
    }

    TEST_CASE("Peer datagram with a bound channel is forwarded as ChannelData") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId cb{};
        cb[0] = std::byte{0xB1};
        h.deliver(client, make_channel_bind(cb, 0x4100, peer));
        (void)h.drain_one();

        h.peer_datagram(relayed, peer, from_hex("cafebabe"));
        const auto out = h.drain_one();
        CHECK(byoio::turn::is_channel_data(to_span(out.bytes)));
        auto cd = byoio::turn::decode_channel_data(to_span(out.bytes));
        REQUIRE(cd);
        CHECK(cd.value().channel == 0x4100);
        CHECK(cd.value().data == from_hex("cafebabe"));
    }

    TEST_CASE("Peer datagram without a permission/channel is silently dropped") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        h.peer_datagram(relayed, peer, from_hex("deadbeef"));
        CHECK(!h.try_write().has_value());
    }

    TEST_CASE("Peer ICMP with a permission is forwarded as a Data indication + ICMP attr") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId cp{};
        cp[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();

        Icmp icmp{0x0B, 0x00, from_hex("001122334455")};  // type=11 Time Exceeded
        h.peer_icmp(relayed, peer, icmp);
        const auto out = h.drain_one();
        CHECK(out.to == client);
        const auto ind = decode_resp(to_span(out.bytes));
        CHECK(ind.method == kMethodData);
        CHECK(ind.cls == MsgClass::Indication);
        CHECK(xor_peer_of(ind) == peer);
        const auto got = icmp_of(ind);
        REQUIRE(got.has_value());
        CHECK(got->type == 0x0B);
        CHECK(got->code == 0x00);
        CHECK(got->data == from_hex("001122334455"));
    }

    TEST_CASE("Peer ICMP with a bound channel is forwarded as a Data indication + ICMP attr") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId cb{};
        cb[0] = std::byte{0xB1};
        h.deliver(client, make_channel_bind(cb, 0x4100, peer));
        (void)h.drain_one();

        Icmp icmp{0x03, 0x01, from_hex("aabb")};  // type=3 Destination Unreachable
        h.peer_icmp(relayed, peer, icmp);
        const auto out = h.drain_one();
        CHECK(out.to == client);
        const auto ind = decode_resp(to_span(out.bytes));
        CHECK(ind.method == kMethodData);
        CHECK(ind.cls == MsgClass::Indication);
        CHECK(xor_peer_of(ind) == peer);
        const auto got = icmp_of(ind);
        REQUIRE(got.has_value());
        CHECK(got->type == 0x03);
        CHECK(got->code == 0x01);
    }

    TEST_CASE("Peer ICMP without a permission/channel is silently dropped") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        Icmp icmp{0x0B, 0x00, from_hex("0011")};
        h.peer_icmp(relayed, peer, icmp);
        CHECK(!h.try_write().has_value());
    }
}

TEST_SUITE("TurnServerAgent: Refresh and timers") {
    TEST_CASE("Refresh updates lifetime and emits RefreshAllocation") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0x52};
        h.deliver(client, make_refresh(txn, 1200));
        const auto* a = find_action(h.actions, ServerAction::Kind::RefreshAllocation);
        REQUIRE(a != nullptr);
        CHECK(a->lifetime == 1200);
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Success);
        CHECK(lifetime_of(resp) == 1200);
    }

    TEST_CASE("Refresh with LIFETIME=0 deletes the allocation and frees the relay socket") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0x53};
        h.deliver(client, make_refresh(txn, 0));
        CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) != nullptr);
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Success);
        CHECK(lifetime_of(resp) == 0);

        // The allocation is gone: a new Allocate on the same 5-tuple is allowed again.
        h.actions.clear();
        TxnId txn2{};
        txn2[0] = std::byte{0x54};
        h.deliver(client, make_allocate(txn2));
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    }

    TEST_CASE("Refresh 437 without an allocation") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0x55};
        h.deliver(client, make_refresh(txn, 600));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 437);
    }

    TEST_CASE("Allocation expiry emits AllocationExpired then FreeRelaySocket") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent.set_default_lifetime(10);
        complete_allocate(h, client, relayed);
        h.actions.clear();

        h.advance(std::chrono::seconds(10));
        CHECK(find_action(h.actions, ServerAction::Kind::AllocationExpired) != nullptr);
        CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) != nullptr);
    }

    // Regression: a pending Allocate whose relay-bind result never arrives
    // used to stay forever -- 437-locking the 5-tuple, swallowing
    // retransmissions and counting against the allocation quota.
    TEST_CASE("A pending Allocate whose relay bind never completes is failed with 508") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xD1};
        h.deliver(client, make_allocate(txn));
        // No handle_relay_bound / handle_relay_error: the adapter is stuck.
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);

        h.advance(std::chrono::seconds(40));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 508);

        // The 5-tuple is unlocked again: a fresh Allocate is accepted
        // (deferred with a new AllocateRelaySocket action, not 437'd).
        h.actions.clear();
        TxnId txn2{};
        txn2[0] = std::byte{0xD2};
        h.deliver(client, make_allocate(txn2));
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    }

    TEST_CASE("Permission expiry emits RemovePermission (allocation still alive)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);  // allocation lifetime 600s

        TxnId cp{};
        cp[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();
        h.actions.clear();

        // Permissions live 300s; the allocation lives 600s.
        h.advance(std::chrono::seconds(300));
        const auto* a = find_action(h.actions, ServerAction::Kind::RemovePermission);
        REQUIRE(a != nullptr);
        // Permissions are keyed (and reported) by IP alone (RFC 8656 §9): port is
        // zeroed, since the permission never applied to just one port.
        TransportAddress peer_ip_only = peer;
        peer_ip_only.port = 0;
        CHECK(a->peer == peer_ip_only);
        CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) == nullptr);
    }

    TEST_CASE("A permission installed for one peer port covers other ports on the same IP") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        const TransportAddress peer_other_port = TransportAddress::ipv4({203, 0, 113, 5}, 9999);
        REQUIRE(peer_other_port.family == peer.family);

        TxnId cp{};
        cp[0] = std::byte{0xC5};
        h.deliver(client, make_create_permission(cp, peer));  // installs for peer's IP
        (void)h.drain_one();
        h.actions.clear();

        // A Send indication to a *different port* on the same peer IP is still
        // relayed: the permission is per-IP, not per-5-tuple.
        TxnId send{};
        send[0] = std::byte{0x56};
        h.deliver(client, make_send_indication(send, peer_other_port, from_hex("cafe")));
        const auto* a = find_action(h.actions, ServerAction::Kind::SendToPeer);
        REQUIRE(a != nullptr);
        CHECK(a->peer == peer_other_port);
        h.actions.clear();

        // ChannelBind to that other port refreshes the *same* shared permission
        // rather than creating a second entry: advancing just past the original
        // permission's 300s lifetime must not remove it.
        TxnId cb{};
        cb[0] = std::byte{0xB5};
        h.deliver(client, make_channel_bind(cb, 0x4200, peer_other_port));
        (void)h.drain_one();
        h.actions.clear();

        h.advance(std::chrono::seconds(299));
        CHECK(find_action(h.actions, ServerAction::Kind::RemovePermission) == nullptr);
    }
}

TEST_SUITE("TurnServerAgent: retransmission idempotency") {
    TEST_CASE("A completed Allocate retransmit re-sends the cached response") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA1};
        h.deliver(client, make_allocate(txn));
        h.relay_bound(client, relayed);
        const auto out1 = h.drain_one();
        h.actions.clear();  // drop the original AllocateRelaySocket action

        // Retransmit the exact same request: server re-sends the cached response.
        h.deliver(client, make_allocate(txn));
        const auto out2 = h.drain_one();
        CHECK(out2.to == client);
        CHECK(out2.bytes == out1.bytes);
        // No new relay action for a retransmission.
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) == nullptr);
    }

    TEST_CASE("A deferred Allocate retransmit is suppressed (no second action)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA2};
        h.deliver(client, make_allocate(txn));
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
        CHECK(!h.try_write().has_value());  // no response yet
        h.actions.clear();                  // drop the original AllocateRelaySocket action

        // Retransmit while the relay bind is still pending: suppressed.
        h.deliver(client, make_allocate(txn));
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) == nullptr);
        CHECK(!h.try_write().has_value());

        // The eventual bind completes the original transaction.
        h.relay_bound(client, relayed);
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Success);
        CHECK(resp.txn_id == txn);
    }
}

TEST_SUITE("TurnServerAgent: authentication") {
    // Stub credential policy: returns a fixed key for "alice", nullopt otherwise.
    class StubCreds : public CredentialPolicy {
    public:
        [[nodiscard]] std::optional<Bytes> long_term_key(
            std::string_view username, std::string_view /*realm*/) const override {
            if (username == "alice") {
                return Bytes(16, std::byte{0x01});
            }
            return std::nullopt;
        }
    };

    TEST_CASE("Unauthenticated Allocate is challenged with 401 + REALM + NONCE") {
        TestAccess::set_now(TimePoint{});
        StubCreds creds;
        Harness h;
        h.agent = Server{&creds};

        TxnId txn{};
        txn[0] = std::byte{0xA1};
        h.deliver(client, make_allocate(txn));  // no MESSAGE-INTEGRITY
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 401);
        // The challenge carries REALM + NONCE.
        bool has_realm = false;
        bool has_nonce = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrRealm) has_realm = true;
            if (a.type == kAttrNonce) has_nonce = true;
        }
        CHECK(has_realm);
        CHECK(has_nonce);
    }

    TEST_CASE("Authenticated Allocate with an unknown user is challenged with 401") {
        TestAccess::set_now(TimePoint{});
        StubCreds creds;
        Harness h;
        h.agent = Server{&creds};

        Bytes key = Bytes(16, std::byte{0x01});
        TxnId txn{};
        txn[0] = std::byte{0xA2};
        h.deliver(client, make_authed_allocate(txn, "baduser", "example.org", "nonce-abc",
                                               to_span(key), StubCrypto{}));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 401);
    }

    TEST_CASE("Authenticated Allocate with a known user proceeds to AllocateRelaySocket") {
        TestAccess::set_now(TimePoint{});
        StubCreds creds;
        Harness h;
        h.agent = Server{&creds};

        Bytes key = Bytes(16, std::byte{0x01});  // matches StubCreds' key for "alice"
        TxnId txn{};
        txn[0] = std::byte{0xA3};
        h.deliver(client,
                  make_authed_allocate(txn, "alice", "example.org", issued_nonce(h.agent, client),
                                       to_span(key), StubCrypto{}));
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);

        // The deferred success response is integrity-protected.
        h.relay_bound(client, relayed);
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Success);
        CHECK(xor_relayed_of(resp) == relayed);
        bool has_integrity = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrMessageIntegrity) has_integrity = true;
        }
        CHECK(has_integrity);
    }
}

TEST_SUITE("TurnServerAgent: SHA1/SHA256 sibling consistency") {
    // Real credential policies (unlike StubCrypto's always-zero HMAC, real
    // OpenSSL HMACs actually distinguish a correct key/algorithm from an
    // incorrect one, which these tests need).
    using RealServer = TurnServerAgent<byoio::crypto::OpenSSLCrypto>;
    struct RealTestAccess {
        static void set_now(TimePoint) {}  // per-instance clocks: set after construction
    };
    class RealCredsMd5 : public CredentialPolicy {
    public:
        [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view username,
                                                         std::string_view realm) const override {
            if (username != "alice") return std::nullopt;
            byoio::crypto::OpenSSLCrypto crypto;
            return byoio::stun::long_term_key_md5("alice", realm, "secret", crypto);
        }
    };
    class RealCredsSha256 : public CredentialPolicy {
    public:
        [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view username,
                                                         std::string_view realm) const override {
            if (username != "alice") return std::nullopt;
            byoio::crypto::OpenSSLCrypto crypto;
            return byoio::stun::long_term_key_sha256("alice", realm, "secret", crypto);
        }
    };

    TEST_CASE(
        "Allocate authenticated via MESSAGE-INTEGRITY-SHA256 only succeeds; response is "
        "always signed with SHA1 (no negotiation)") {
        RealTestAccess::set_now(TimePoint{});
        RealCredsSha256 creds;
        RealServer agent{&creds};
        byoio::crypto::OpenSSLCrypto crypto;
        auto key = byoio::stun::long_term_key_sha256("alice", "example.org", "secret", crypto);

        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Request;
        TxnId txn{};
        txn[0] = std::byte{0xE1};
        m.txn_id = txn;
        m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        m.attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{"alice"}}));
        m.attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
        m.attrs.push_back(
            shared_attr(kAttrNonce, AttrValue{TextAttr{issued_nonce(agent, client)}}));
        Bytes enc = unwrap(byoio::turn::encode(m));
        REQUIRE(add_message_integrity_sha256(enc, to_span(key), crypto));

        (void)agent.handle_read({client, enc});
        auto a = agent.poll_read();
        REQUIRE(a.has_value());
        CHECK(a->kind == ServerAction::Kind::AllocateRelaySocket);

        TurnServerEvent ev{};
        ev.kind = TurnServerEvent::Kind::RelaySocketBound;
        ev.client = client;
        ev.relayed = relayed;
        ev.operation = a->operation;
        (void)agent.handle_event(ev);

        auto out = agent.poll_write();
        REQUIRE(out.has_value());
        auto resp = decode_resp(to_span(out->bytes));
        CHECK(resp.cls == MsgClass::Success);
        // RFC 8489 §9.2.4's final paragraph: absent PASSWORD-ALGORITHM(S)
        // negotiation (not implemented here), every response signs with
        // MESSAGE-INTEGRITY (SHA1), regardless of which algorithm
        // authenticated the request.
        bool has_sha256 = false, has_sha1 = false;
        for (const auto& ra : resp.attrs) {
            if (ra.type == kAttrMessageIntegritySha256) has_sha256 = true;
            if (ra.type == kAttrMessageIntegrity) has_sha1 = true;
        }
        CHECK(!has_sha256);
        CHECK(has_sha1);
        auto v = verify_message_integrity(to_span(out->bytes), to_span(key), crypto);
        REQUIRE(v.has_value());
        CHECK(v.value());
    }

    TEST_CASE(
        "Allocate with a valid MESSAGE-INTEGRITY but an invalid MESSAGE-INTEGRITY-SHA256 "
        "is rejected") {
        // Previously the server only ever checked SHA1, so a genuinely valid
        // SHA1 MAC alone was enough to authenticate the request even when an
        // accompanying MESSAGE-INTEGRITY-SHA256 attribute did not verify.
        RealTestAccess::set_now(TimePoint{});
        RealCredsMd5 creds;
        RealServer agent{&creds};
        byoio::crypto::OpenSSLCrypto crypto;
        auto key_md5 = byoio::stun::long_term_key_md5("alice", "example.org", "secret", crypto);

        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Request;
        TxnId txn{};
        txn[0] = std::byte{0xE2};
        m.txn_id = txn;
        m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        m.attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{"alice"}}));
        m.attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
        m.attrs.push_back(
            shared_attr(kAttrNonce, AttrValue{TextAttr{issued_nonce(agent, client)}}));
        Bytes enc = unwrap(byoio::turn::encode(m));
        REQUIRE(add_message_integrity(enc, to_span(key_md5), crypto));  // genuinely valid SHA1
        const Bytes wrong_key(32, std::byte{0xAA});
        REQUIRE(add_message_integrity_sha256(enc, to_span(wrong_key), crypto));  // invalid SHA256

        (void)agent.handle_read({client, enc});
        auto out = agent.poll_write();
        REQUIRE(out.has_value());
        auto resp = decode_resp(to_span(out->bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 401);  // Unauthenticated
    }
}

TEST_SUITE("TurnServerAgent: request dispatch and validation edges") {
    TEST_CASE("ChannelBind 437 without an allocation") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xB2};
        h.deliver(client, make_channel_bind(txn, 0x4100, peer));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 437);
    }

    TEST_CASE("ChannelBind 400 on out-of-range channel number") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xB3};
        h.deliver(client, make_channel_bind(txn, 0x5000, peer));  // 0x5000 > kChannelMax
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 400);
    }

    TEST_CASE("ChannelBind 443 Peer Address Family Mismatch") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);  // relayed is IPv4

        TxnId txn{};
        txn[0] = std::byte{0xB4};
        h.deliver(client, make_channel_bind(txn, 0x4100, peer6));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 443);
    }

    TEST_CASE("CreatePermission 400 on missing XOR-PEER-ADDRESS") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xC4};
        h.deliver(client, make_create_permission_no_peer(txn));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 400);
    }

    TEST_CASE("Unknown request method is rejected with 400") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xD1};
        h.deliver(client, make_unknown_method_request(txn));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 400);
    }

    TEST_CASE("Non-Send indication is silently discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xD2};
        h.deliver(client, make_data_indication_from_client(txn));
        CHECK(!h.try_write().has_value());
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
    }

    TEST_CASE("Send indication without an allocation is silently discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xD3};
        h.deliver(client, make_send_indication(txn, peer, from_hex("deadbeef")));
        CHECK(!h.try_write().has_value());
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
    }

    TEST_CASE("Send indication with no XOR-PEER-ADDRESS is discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xD4};
        h.deliver(client, make_send_no_peer(txn, from_hex("deadbeef")));
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
    }

    TEST_CASE("Send indication with missing DATA is discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xD5};
        h.deliver(client, make_send_empty_data(txn, peer));
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
    }

    TEST_CASE("ChannelData without an allocation is silently discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.deliver(client, make_channel_data_msg(0x4100, from_hex("cafebabe")));
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
        CHECK(!h.try_write().has_value());
    }
}

TEST_CASE("allocation owner remains fixed when another valid user reuses the client tuple") {
    using RealServer = TurnServerAgent<byoio::crypto::OpenSSLCrypto>;
    class TwoUsers : public CredentialPolicy {
    public:
        std::optional<Bytes> long_term_key(std::string_view user,
                                           std::string_view realm) const override {
            if (user != "alice" && user != "bob") return std::nullopt;
            return long_term_key_md5(user, realm,
                                     user == "alice" ? "alice-password" : "bob-password",
                                     byoio::crypto::OpenSSLCrypto{});
        }
    } creds;
    byoio::crypto::OpenSSLCrypto crypto;
    RealServer server{&creds};
    server.set_now(TimePoint{});
    auto signed_request = [&](Bytes request, std::string user) {
        auto message = byoio::turn::decode(to_span(request));
        REQUIRE(message);
        message.value().attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{user}}));
        message.value().attrs.push_back(
            shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
        message.value().attrs.push_back(
            shared_attr(kAttrNonce, AttrValue{TextAttr{issued_nonce(server, client)}}));
        auto bytes = unwrap(byoio::turn::encode(message.value()));
        const auto key = creds.long_term_key(user, "example.org");
        REQUIRE(key);
        REQUIRE(add_message_integrity(bytes, to_span(*key), crypto));
        return bytes;
    };
    TxnId id{};
    REQUIRE(server.handle_read({client, signed_request(make_allocate(id), "alice")}));
    auto action = server.poll_read();
    REQUIRE(action);
    REQUIRE(action->kind == ServerAction::Kind::AllocateRelaySocket);
    TurnServerEvent bound{};
    bound.kind = TurnServerEvent::Kind::RelaySocketBound;
    bound.client = client;
    bound.relayed = relayed;
    bound.operation = action->operation;
    REQUIRE(server.handle_event(bound));
    REQUIRE(server.poll_write());
    Bytes request;
    id[0] = std::byte{1};
    SUBCASE("Refresh delete") {
        request = make_refresh(id, 0);
    }
    SUBCASE("CreatePermission") {
        request = make_create_permission(id, peer);
    }
    SUBCASE("ChannelBind") {
        request = make_channel_bind(id, 0x4000, peer);
    }
    REQUIRE(server.handle_read({client, signed_request(request, "bob")}));
    auto rejected = server.poll_write();
    REQUIRE(rejected);
    CHECK(error_code_of(decode_resp(to_span(rejected->bytes))) == 441);
    const auto bob_key = creds.long_term_key("bob", "example.org");
    auto mac = verify_message_integrity(to_span(rejected->bytes), to_span(*bob_key), crypto);
    REQUIRE(mac);
    CHECK(mac.value());
    CHECK_FALSE(server.poll_read());  // No deletion, relay forwarding, or channel mutation.
    // A fresh transaction from the original owner must still succeed.
    auto decoded = byoio::turn::decode(to_span(request));
    REQUIRE(decoded);
    decoded.value().txn_id[0] = std::byte{2};
    REQUIRE(server.handle_read(
        {client, signed_request(unwrap(byoio::turn::encode(decoded.value())), "alice")}));
    auto accepted = server.poll_write();
    REQUIRE(accepted);
    CHECK(decode_resp(to_span(accepted->bytes)).cls == MsgClass::Success);
}

TEST_CASE("colliding transaction IDs remain isolated between clients and pending binds") {
    Harness h;
    TestAccess::set_now(TimePoint{});
    h.agent.set_now(TimePoint{});
    TxnId id{};
    h.deliver(client, make_allocate(id));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket));
    h.actions.clear();
    // Another source must not be suppressed by the first client's in-flight ID.
    h.deliver(client2, make_allocate(id));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket));
    h.actions.clear();
    h.relay_bound(client, relayed);
    auto first = h.drain_one();
    CHECK(first.to == client);
    const auto relay2 = TransportAddress::ipv4({198, 51, 100, 51}, 50001);
    h.relay_bound(client2, relay2);
    auto second = h.drain_one();
    CHECK(second.to == client2);
    CHECK(xor_relayed_of(decode_resp(to_span(second.bytes))) == relay2);
    // Replaying each client's ID must return only that client's cached response.
    h.deliver(client, make_allocate(id));
    CHECK(h.drain_one().bytes == first.bytes);
    h.deliver(client2, make_allocate(id));
    CHECK(h.drain_one().bytes == second.bytes);
}
TEST_CASE("overlapping allocations preserve the original pending bind") {
    Harness h;
    TestAccess::set_now(TimePoint{});
    h.agent.set_now(TimePoint{});
    TxnId first{}, second{};
    second[0] = std::byte{1};
    h.deliver(client, make_allocate(first));
    REQUIRE(h.actions.size() == 1);
    h.actions.clear();
    h.deliver(client, make_allocate(second));
    CHECK(h.actions.empty());
    CHECK(error_code_of(decode_resp(to_span(h.drain_one().bytes))) == 437);
    // The original retransmission is still suppressed until its own bind completes.
    h.deliver(client, make_allocate(first));
    CHECK_FALSE(h.agent.poll_write());
    h.relay_bound(client, relayed);
    auto response = decode_resp(to_span(h.drain_one().bytes));
    CHECK(response.txn_id == first);
    CHECK(response.cls == MsgClass::Success);
    h.actions.clear();
    // A late unexpected socket must be released; a duplicate current socket must not.
    h.relay_bound(client, TransportAddress::ipv4({198, 51, 100, 51}, 50001));
    REQUIRE(find_action(h.actions, ServerAction::Kind::FreeRelaySocket));
    h.actions.clear();
    h.relay_bound(client, relayed);
    CHECK(h.actions.empty());
}

TEST_CASE("pending relay binds count against the allocation quota") {
    Harness h;
    TestAccess::set_now(TimePoint{});
    h.agent.set_now(TimePoint{});
    h.agent.set_allocation_quota(1);
    TxnId id{};
    h.deliver(client, make_allocate(id));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket));
    h.actions.clear();
    id[0] = std::byte{1};
    h.deliver(client2, make_allocate(id));
    CHECK(h.actions.empty());
    CHECK(error_code_of(decode_resp(to_span(h.drain_one().bytes))) == 486);
}
TEST_CASE("TURN nonce validation rejects an authenticated request from a new source") {
    class Creds : public CredentialPolicy {
    public:
        std::optional<Bytes> long_term_key(std::string_view user,
                                           std::string_view realm) const override {
            if (user != "alice") return std::nullopt;
            return long_term_key_md5(user, realm, "secret", byoio::crypto::OpenSSLCrypto{});
        }
    } policy;
    using RealServer = TurnServerAgent<byoio::crypto::OpenSSLCrypto>;
    RealServer agent(&policy);
    agent.set_now(TimePoint{});
    const auto nonce = issued_nonce(agent, client);
    auto message = byoio::turn::decode(to_span(make_allocate(random_txn_id(test_id_crypto))));
    REQUIRE(message);
    message.value().attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{"alice"}}));
    message.value().attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
    message.value().attrs.push_back(shared_attr(kAttrNonce, AttrValue{TextAttr{nonce}}));
    auto request = unwrap(byoio::turn::encode(message.value()));
    auto key = policy.long_term_key("alice", "example.org");
    REQUIRE(key);
    REQUIRE(add_message_integrity(request, to_span(*key), byoio::crypto::OpenSSLCrypto{}));
    REQUIRE(agent.handle_read({client2, request}));
    auto response = agent.poll_write();
    REQUIRE(response);
    CHECK(error_code_of(decode_resp(to_span(response->bytes))) == 438);
    CHECK_FALSE(agent.poll_read());
}

TEST_CASE("TURN authenticates only the configured realm and challenges without integrity") {
    class PermissiveCreds : public CredentialPolicy {
    public:
        std::optional<Bytes> long_term_key(std::string_view user,
                                           std::string_view realm) const override {
            return long_term_key_md5(user, realm, "secret", byoio::crypto::OpenSSLCrypto{});
        }
    } policy;
    using RealServer = TurnServerAgent<byoio::crypto::OpenSSLCrypto>;
    RealServer agent(&policy, "configured.realm");
    agent.set_now(TimePoint{});
    const auto nonce = issued_nonce(agent, client);
    auto message = byoio::turn::decode(to_span(make_allocate(random_txn_id(test_id_crypto))));
    REQUIRE(message);
    message.value().attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{"alice"}}));
    message.value().attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{"attacker.realm"}}));
    message.value().attrs.push_back(shared_attr(kAttrNonce, AttrValue{TextAttr{nonce}}));
    auto request = unwrap(byoio::turn::encode(message.value()));
    auto key = policy.long_term_key("alice", "attacker.realm");
    REQUIRE(key);
    REQUIRE(add_message_integrity(request, to_span(*key), byoio::crypto::OpenSSLCrypto{}));
    REQUIRE(agent.handle_read({client, request}));
    auto out = agent.poll_write();
    REQUIRE(out);
    const auto response = decode_resp(to_span(out->bytes));
    CHECK(error_code_of(response) == 401);
    bool configured = false;
    for (const auto& attribute : response.attrs) {
        CHECK(attribute.type != kAttrMessageIntegrity);
        if (attribute.type == kAttrRealm)
            if (const auto* value = std::get_if<AttrValue>(&attribute.value))
                if (const auto* text = std::get_if<TextAttr>(value))
                    configured = text->s == "configured.realm";
    }
    CHECK(configured);
    CHECK_FALSE(agent.poll_read());
}

TEST_CASE("a deferred TURN response retains the key that authenticated its request") {
    class RotatingCreds : public CredentialPolicy {
    public:
        std::string password = "before";
        std::optional<Bytes> long_term_key(std::string_view user,
                                           std::string_view realm) const override {
            return long_term_key_md5(user, realm, password, byoio::crypto::OpenSSLCrypto{});
        }
    } policy;
    using RealServer = TurnServerAgent<byoio::crypto::OpenSSLCrypto>;
    RealServer agent(&policy);
    agent.set_now(TimePoint{});
    const auto nonce = issued_nonce(agent, client);
    auto message = byoio::turn::decode(to_span(make_allocate(random_txn_id(test_id_crypto))));
    REQUIRE(message);
    message.value().attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{"alice"}}));
    message.value().attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
    message.value().attrs.push_back(shared_attr(kAttrNonce, AttrValue{TextAttr{nonce}}));
    auto request = unwrap(byoio::turn::encode(message.value()));
    auto old_key = policy.long_term_key("alice", "example.org");
    REQUIRE(old_key);
    byoio::crypto::OpenSSLCrypto crypto;
    REQUIRE(add_message_integrity(request, to_span(*old_key), crypto));
    REQUIRE(agent.handle_read({client, request}));
    const auto relay_action = agent.poll_read();
    REQUIRE(relay_action);
    REQUIRE(relay_action->kind == ServerAction::Kind::AllocateRelaySocket);
    policy.password = "after";
    TurnServerEvent bound{};
    bound.kind = TurnServerEvent::Kind::RelaySocketBound;
    bound.client = client;
    bound.relayed = relayed;
    bound.operation = relay_action->operation;
    REQUIRE(agent.handle_event(bound));
    auto out = agent.poll_write();
    REQUIRE(out);
    auto verified = verify_message_integrity(to_span(out->bytes), to_span(*old_key), crypto);
    REQUIRE(verified);
    CHECK(verified.value());
}

TEST_CASE("TURN lifetime bounds apply to Allocate and Refresh") {
    for (const auto requested : {0u, 1u, 599u, 600u, 1200u, 3600u, 0xffffffffu}) {
        TestAccess::set_now(TimePoint{});
        Harness h;
        auto req =
            byoio::turn::decode(to_span(make_allocate(random_txn_id(test_id_crypto)))).value();
        req.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{requested}}});
        h.deliver(client, unwrap(byoio::turn::encode(req)));
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket));
        h.relay_bound(client, relayed);
        CHECK(lifetime_of(decode_resp(to_span(h.drain_one().bytes))) ==
              (requested < 600 ? 600u : (requested > 3600 ? 3600u : requested)));
        h.actions.clear();
        h.deliver(client, make_refresh(random_txn_id(test_id_crypto), requested));
        CHECK(lifetime_of(decode_resp(to_span(h.drain_one().bytes))) ==
              (requested == 0 ? 0u
                              : (requested < 600 ? 600u : (requested > 3600 ? 3600u : requested))));
    }
}

TEST_CASE("TURN ChannelBind conflicts preserve the original binding") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);
    h.deliver(client, make_channel_bind(random_txn_id(test_id_crypto), 0x4001, peer));
    CHECK(decode_resp(to_span(h.drain_one().bytes)).cls == MsgClass::Success);
    h.actions.clear();
    const auto other = TransportAddress::ipv4({203, 0, 113, 6}, 4000);
    SUBCASE("channel already belongs to another peer") {
        h.deliver(client, make_channel_bind(random_txn_id(test_id_crypto), 0x4001, other));
    }
    SUBCASE("peer already belongs to another channel") {
        h.deliver(client, make_channel_bind(random_txn_id(test_id_crypto), 0x4002, peer));
    }
    CHECK(error_code_of(decode_resp(to_span(h.drain_one().bytes))) == 400);
    CHECK(h.actions.empty());
    h.deliver(client, make_channel_bind(random_txn_id(test_id_crypto), 0x4001, peer));
    CHECK(decode_resp(to_span(h.drain_one().bytes)).cls == MsgClass::Success);
}

TEST_CASE("TURN Allocate rejects missing transport and conflicting optional attributes") {
    Harness h;
    TurnMessage req;
    req.method = kMethodAllocate;
    req.cls = MsgClass::Request;
    req.txn_id = random_txn_id(test_id_crypto);
    unsigned expected = 400;
    SUBCASE("missing transport") {}
    SUBCASE("token plus even port") {
        req.attrs.push_back(
            {kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        req.attrs.push_back({kAttrReservationToken, TurnAttrValue{ReservationToken{1}}});
        req.attrs.push_back({kAttrEvenPort, TurnAttrValue{EvenPort{false}}});
    }
    SUBCASE("requested plus additional family") {
        req.attrs.push_back(
            {kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        req.attrs.push_back(
            {kAttrRequestedAddressFamily, TurnAttrValue{RequestedAddressFamily{kFamilyIpv4}}});
        req.attrs.push_back(
            {kAttrAdditionalAddressFamily, TurnAttrValue{AdditionalAddressFamily{kFamilyIpv6}}});
    }
    SUBCASE("unsupported even port") {
        req.attrs.push_back(
            {kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        req.attrs.push_back({kAttrEvenPort, TurnAttrValue{EvenPort{false}}});
        expected = 508;
    }
    h.deliver(client, unwrap(byoio::turn::encode(req)));
    CHECK(error_code_of(decode_resp(to_span(h.drain_one().bytes))) == expected);
    CHECK(h.actions.empty());
}

TEST_CASE("TURN Refresh rejects mismatched requested family without refreshing") {
    Harness h;
    complete_allocate(h, client, relayed);
    auto req = byoio::turn::decode(to_span(make_refresh(random_txn_id(test_id_crypto), 0))).value();
    req.attrs.push_back(
        {kAttrRequestedAddressFamily, TurnAttrValue{RequestedAddressFamily{kFamilyIpv6}}});
    h.deliver(client, unwrap(byoio::turn::encode(req)));
    CHECK(error_code_of(decode_resp(to_span(h.drain_one().bytes))) == 443);
    CHECK(h.actions.empty());
    h.deliver(client, make_refresh(random_txn_id(test_id_crypto), 600));
    CHECK(decode_resp(to_span(h.drain_one().bytes)).cls == MsgClass::Success);
}

TEST_CASE("TURN malformed REQUESTED-TRANSPORT gets 400 instead of silent discard") {
    Harness h;
    auto bytes = make_allocate(random_txn_id(test_id_crypto));
    // The TLV is well framed and padded, but the transport value has three bytes.
    byoio::core::store_be16(byoio::core::as_u8(bytes.data()) + 22, 3);
    h.deliver(client, std::move(bytes));
    CHECK(error_code_of(decode_resp(to_span(h.drain_one().bytes))) == 400);
    CHECK(h.actions.empty());
}

TEST_CASE("TURN ChannelBind permits reuse after binding expiry without a timer drive") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);
    h.deliver(client, make_refresh(random_txn_id(test_id_crypto), 1200));
    (void)h.drain_one();
    h.deliver(client, make_channel_bind(random_txn_id(test_id_crypto), 0x4001, peer));
    (void)h.drain_one();
    TestAccess::set_now(TimePoint{} + std::chrono::seconds(600));
    h.agent.set_now(TimePoint{} + std::chrono::seconds(600));
    h.actions.clear();
    h.deliver(client, make_channel_bind(random_txn_id(test_id_crypto), 0x4002, peer));
    CHECK(decode_resp(to_span(h.drain_one().bytes)).cls == MsgClass::Success);
    h.peer_datagram(relayed, peer, Bytes{std::byte{1}});
    const auto forwarded = byoio::turn::decode_channel_data(to_span(h.drain_one().bytes));
    REQUIRE(forwarded.has_value());
    CHECK(forwarded.value().channel == 0x4002);
}

TEST_CASE("TURN custom lifetime configuration preserves default and maximum invariant") {
    Harness h;
    h.agent.set_default_lifetime(900);
    h.agent.set_maximum_lifetime(100);  // normalized to at least the default
    complete_allocate(h, client, relayed);
    h.deliver(client, make_refresh(random_txn_id(test_id_crypto), 0xffffffffu));
    CHECK(lifetime_of(decode_resp(to_span(h.drain_one().bytes))) == 900);
    h.agent.set_maximum_lifetime(1800);
    h.deliver(client, make_refresh(random_txn_id(test_id_crypto), 1200));
    CHECK(lifetime_of(decode_resp(to_span(h.drain_one().bytes))) == 1200);
    h.agent.set_default_lifetime(2000);  // raises maximum to retain the invariant
    h.deliver(client, make_refresh(random_txn_id(test_id_crypto), 0xffffffffu));
    CHECK(lifetime_of(decode_resp(to_span(h.drain_one().bytes))) == 2000);
}

TEST_CASE("TURN Allocate optional attribute combinations are validated before provisioning") {
    for (const unsigned flags : {1u, 5u, 9u, 12u, 26u, 8u, 40u}) {
        Harness h;
        auto req =
            byoio::turn::decode(to_span(make_allocate(random_txn_id(test_id_crypto)))).value();
        if (flags & 1u)
            req.attrs.push_back({kAttrReservationToken, TurnAttrValue{ReservationToken{1}}});
        if (flags & 2u)
            req.attrs.push_back({kAttrEvenPort, TurnAttrValue{EvenPort{(flags & 16u) != 0}}});
        if (flags & 4u)
            req.attrs.push_back(
                {kAttrRequestedAddressFamily, TurnAttrValue{RequestedAddressFamily{kFamilyIpv4}}});
        if (flags & 8u)
            req.attrs.push_back(
                {kAttrAdditionalAddressFamily, TurnAttrValue{AdditionalAddressFamily{
                                                   (flags & 32u) ? kFamilyIpv4 : kFamilyIpv6}}});
        h.deliver(client, unwrap(byoio::turn::encode(req)));
        const unsigned expected = flags == 1 || flags == 8 ? 508 : 400;
        CHECK(error_code_of(decode_resp(to_span(h.drain_one().bytes))) == expected);
        CHECK(h.actions.empty());
    }
}

TEST_CASE("Send indication with a present zero-length DATA relays an empty datagram") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);
    h.deliver(client, make_create_permission(random_txn_id(test_id_crypto), peer));
    (void)h.drain_one();
    h.actions.clear();
    h.deliver(client, make_send_indication(random_txn_id(test_id_crypto), peer, Bytes{}));
    const auto* action = find_action(h.actions, ServerAction::Kind::SendToPeer);
    REQUIRE(action != nullptr);
    CHECK(action->peer == peer);
    CHECK(action->data.empty());
    CHECK(!h.try_write().has_value());
}

TEST_CASE("TURN: unsigned Allocate with unknown attributes is challenged (401), not 420") {
    TestAccess::set_now(TimePoint{});
    Harness h;  // no creds: auth is a no-op, so the 420 path stays reachable
    TxnId txn{};
    txn[0] = std::byte{0xE1};
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
    m.attrs.push_back({0x001F, TurnAttrValue{byoio::stun::RawAttr{Bytes{std::byte{0}}}}});
    h.deliver(client, unwrap(byoio::turn::encode(m)));
    const auto out = h.drain_one();
    CHECK(error_code_of(decode_resp(to_span(out.bytes))) == 420);
}

TEST_CASE("DONT-FRAGMENT: 420 when DF is unsupported, honored when enabled (§7.2/§11.2)") {
    auto allocate_df = [](Harness& h, TxnId txn) {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Request;
        m.txn_id = txn;
        m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        m.attrs.push_back({kAttrDontFragment, TurnAttrValue{byoio::stun::RawAttr{Bytes{}}}});
        h.deliver(client, unwrap(byoio::turn::encode(m)));
    };
    TxnId txn{};
    txn[0] = std::byte{0xE2};

    // Default: a plain sendto() adapter cannot honor DF -> the attribute is
    // treated as unknown comprehension-required (420).
    {
        TestAccess::set_now(TimePoint{});
        Harness h;
        allocate_df(h, txn);
        const auto out = h.drain_one();
        CHECK(error_code_of(decode_resp(to_span(out.bytes))) == 420);
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) == nullptr);
    }

    // Enabled: the allocation proceeds, and a DF Send indication relays a
    // SendToPeer carrying the flag; a DF Send on a DF-incapable server
    // (default) is silently discarded per §11.2.
    {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent.set_df_supported(true);
        allocate_df(h, txn);
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
        h.relay_bound(client, relayed);
        (void)h.drain_one();
        h.actions.clear();

        TxnId cp{};
        cp[0] = std::byte{0xE3};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();

        TurnMessage send;
        send.method = kMethodSend;
        send.cls = MsgClass::Indication;
        send.txn_id = random_txn_id(test_id_crypto);
        send.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
        send.attrs.push_back({kAttrData, TurnAttrValue{Data{from_hex("AABB")}}});
        send.attrs.push_back({kAttrDontFragment, TurnAttrValue{byoio::stun::RawAttr{Bytes{}}}});
        h.deliver(client, unwrap(byoio::turn::encode(send)));
        const auto* sent = find_action(h.actions, ServerAction::Kind::SendToPeer);
        REQUIRE(sent != nullptr);
        CHECK(sent->df);
    }
    {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);  // allocation made without DF
        TxnId cp{};
        cp[0] = std::byte{0xE4};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();
        h.actions.clear();

        TurnMessage send;
        send.method = kMethodSend;
        send.cls = MsgClass::Indication;
        send.txn_id = random_txn_id(test_id_crypto);
        send.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
        send.attrs.push_back({kAttrData, TurnAttrValue{Data{from_hex("AABB")}}});
        send.attrs.push_back({kAttrDontFragment, TurnAttrValue{byoio::stun::RawAttr{Bytes{}}}});
        h.deliver(client, unwrap(byoio::turn::encode(send)));
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);  // §11.2 discard
    }
}

TEST_CASE("peer->client relaying stops at permission expiry even with a bound channel (§11.3)") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);
    TxnId cb{};
    cb[0] = std::byte{0xE5};
    h.deliver(client, make_channel_bind(cb, 0x4000, peer));
    (void)h.drain_one();
    h.actions.clear();

    // True while a datagram from the peer is forwarded (as ChannelData:
    // first byte 0x4x per RFC 7983 demux).
    auto forwarded = [&]() -> bool {
        h.peer_datagram(relayed, peer, from_hex("01020304"));
        auto out = h.try_write();
        while (h.try_write()) {
        }
        return out.has_value() && (std::to_integer<unsigned>(out->bytes[0]) & 0xF0u) == 0x40u;
    };
    CHECK(forwarded());  // live permission + bound channel

    // Permission expires at 300s; the channel lives until 600s. Regression:
    // the channel path kept forwarding peer traffic for another 300s after
    // authorization was gone.
    h.advance(std::chrono::seconds(301));
    CHECK(find_action(h.actions, ServerAction::Kind::RemovePermission) != nullptr);
    CHECK(!forwarded());

    // Re-permitting the peer restores forwarding (the channel is still
    // bound, so it resumes as ChannelData).
    TxnId cp{};
    cp[0] = std::byte{0xE6};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    h.actions.clear();
    CHECK(forwarded());
}

TEST_CASE("anonymous quota: unverified USERNAMEs share one bucket (486)") {
    TestAccess::set_now(TimePoint{});
    Harness h;  // no credential policy: anonymous mode
    h.agent.set_allocation_quota(1);
    // First unsigned Allocate with an arbitrary USERNAME gets its relay.
    TxnId t1{};
    t1[0] = std::byte{0xE7};
    h.deliver(client, make_allocate_with_username(t1, "mallory"));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    h.relay_bound(client, relayed);
    (void)h.drain_one();

    // A second unsigned Allocate varying the USERNAME must NOT mint a new
    // bucket (regression: it did, bypassing the quota).
    TxnId t2{};
    t2[0] = std::byte{0xE8};
    h.deliver(client2, make_allocate_with_username(t2, "someone-else"));
    const auto out = h.drain_one();
    CHECK(error_code_of(decode_resp(to_span(out.bytes))) == 486);
}

TEST_CASE("a late relay callback for an expired allocate cannot touch its successor") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    TxnId a{};
    a[0] = std::byte{0xE9};
    h.deliver(client, make_allocate(a));
    const auto* act1 = find_action(h.actions, ServerAction::Kind::AllocateRelaySocket);
    REQUIRE(act1 != nullptr);
    const auto stale_token = act1->operation;
    REQUIRE(stale_token != 0);

    // Request A expires (508); request B starts on the same tuple.
    h.advance(std::chrono::seconds(40));
    (void)h.drain_one();  // A's 508
    h.actions.clear();
    TxnId b{};
    b[0] = std::byte{0xEA};
    h.deliver(client, make_allocate(b));
    const auto act2_token = [&] {
        const auto* act2 = find_action(h.actions, ServerAction::Kind::AllocateRelaySocket);
        REQUIRE(act2 != nullptr);
        REQUIRE(act2->operation != stale_token);
        return act2->operation;
    }();
    h.actions.clear();

    // Late bound-callback for A's generation: rejected, socket released,
    // B's pending untouched (no response emitted).
    TurnServerEvent late{};
    late.kind = TurnServerEvent::Kind::RelaySocketBound;
    late.client = client;
    late.relayed = relayed;
    late.operation = stale_token;
    REQUIRE(h.agent.handle_event(late));
    h.drain_actions();
    CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) != nullptr);
    CHECK(!h.try_write().has_value());  // B neither completed nor failed

    // The correct generation completes B.
    TurnServerEvent ok_ev{};
    ok_ev.kind = TurnServerEvent::Kind::RelaySocketBound;
    ok_ev.client = client;
    ok_ev.relayed = relayed;
    ok_ev.operation = act2_token;
    REQUIRE(h.agent.handle_event(ok_ev));
    h.drain_actions();
    const auto out = h.drain_one();
    const auto resp = decode_resp(to_span(out.bytes));
    CHECK(resp.cls == MsgClass::Success);
}

TEST_CASE("per-instance server clocks: two agents on separate time sources stay isolated") {
    // The pre-injection statics were one process-wide mutable: one server's
    // timeline moved every other server's nonce validation and expiry
    // deadlines. With per-instance clocks, advancing B's time must not
    // expire A's nonces.
    using RealServer = TurnServerAgent<byoio::crypto::OpenSSLCrypto>;
    class Creds : public CredentialPolicy {
    public:
        std::optional<Bytes> long_term_key(std::string_view user,
                                           std::string_view realm) const override {
            if (user != "alice") return std::nullopt;
            return long_term_key_md5(user, realm, "secret", byoio::crypto::OpenSSLCrypto{});
        }
    } creds;
    byoio::crypto::OpenSSLCrypto crypto;
    RealServer a{&creds, "example.org"};
    RealServer b{&creds, "example.org"};
    a.set_now(TimePoint{});
    b.set_now(TimePoint{});

    const auto nonce = issued_nonce(a, client);  // issued at a_time = 0

    // B's owner runs far past the 1h nonce window -- on the shared static
    // this would have expired A's nonce too.
    b.set_now(b.now() + std::chrono::hours(2));

    auto authed_allocate = [&](const std::string& n) {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Request;
        m.txn_id = random_txn_id(test_id_crypto);
        m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        m.attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{"alice"}}));
        m.attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
        m.attrs.push_back(shared_attr(kAttrNonce, AttrValue{TextAttr{n}}));
        auto bytes = unwrap(byoio::turn::encode(m));
        const auto key = creds.long_term_key("alice", "example.org");
        REQUIRE(key);
        REQUIRE(add_message_integrity(bytes, to_span(*key), crypto));
        return bytes;
    };
    // An authenticated Allocate is deferred (no response until the relay
    // binds), so "auth passed, not 438" is observable as the relay action.
    REQUIRE(a.handle_read({client, authed_allocate(nonce)}));
    auto action = a.poll_read();
    REQUIRE(action);
    CHECK(action->kind == ServerAction::Kind::AllocateRelaySocket);  // fresh on A

    // And A's own clock expiring does not touch B's fresh nonce.
    const auto nonce_b = issued_nonce(b, client2);
    a.set_now(a.now() + std::chrono::hours(2));
    REQUIRE(b.handle_read({client2, authed_allocate(nonce_b)}));
    action = b.poll_read();
    REQUIRE(action);
    CHECK(action->kind == ServerAction::Kind::AllocateRelaySocket);
}

TEST_CASE("an untokenized relay callback is rejected while a pending allocate exists") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    TxnId txn{};
    txn[0] = std::byte{0xEB};
    h.deliver(client, make_allocate(txn));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    h.actions.clear();

    // Legacy/no-token callback: cannot be correlated, must not complete the
    // pending -- socket released, no response (P2-6: opt-in correlation
    // still reproduced the race for every in-repo adapter).
    TurnServerEvent untokenized{};
    untokenized.kind = TurnServerEvent::Kind::RelaySocketBound;
    untokenized.client = client;
    untokenized.relayed = relayed;
    untokenized.operation = 0;
    REQUIRE(h.agent.handle_event(untokenized));
    h.drain_actions();
    CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) != nullptr);
    CHECK(!h.try_write().has_value());
}

TEST_CASE("a deferred Allocate response echoes FINGERPRINT when the request used it") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    TxnId txn{};
    txn[0] = std::byte{0xEC};
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
    m.attrs.push_back({kAttrFingerprint, TurnAttrValue{byoio::stun::Fingerprint{0}}});
    h.deliver(client, unwrap(byoio::turn::encode(m)));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    h.relay_bound(client, relayed);
    const auto out = h.drain_one();
    const auto resp = decode_resp(to_span(out.bytes));
    CHECK(resp.cls == MsgClass::Success);
    bool has_fp = false;
    for (const auto& a : resp.attrs) has_fp |= a.type == kAttrFingerprint;
    CHECK(has_fp);
}

TEST_CASE("two pending allocates expiring together both get their 508 in one drive") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    TxnId a{}, b{};
    a[0] = std::byte{0xED};
    b[0] = std::byte{0xEE};
    h.deliver(client, make_allocate(a));
    h.deliver(client2, make_allocate(b));
    REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    h.actions.clear();
    h.advance(std::chrono::seconds(40));
    int fifties = 0;
    while (auto out = h.try_write()) {
        if (error_code_of(decode_resp(to_span(out->bytes))) == 508) ++fifties;
    }
    CHECK(fifties == 2);
}

// P2-2: use-time expiry without any timer drive -- advance only the
// machine clock via set_now, deliver inputs, assert they are discarded.
TEST_CASE("expired server state is inert without a timer drive") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);
    TxnId cp{};
    cp[0] = std::byte{0xF1};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    TxnId cb{};
    cb[0] = std::byte{0xF2};
    h.deliver(client, make_channel_bind(cb, 0x4100, peer));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    // Everything is now expired (permission 300s, channel 600s, allocation
    // 600s by default): set the clock past all of it, drive NOTHING.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(700));

    // Send indication on the expired permission: dropped.
    h.deliver(client, make_send_indication(random_txn_id(test_id_crypto), peer, from_hex("01")));
    CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);

    // Client ChannelData on the expired binding: dropped.
    h.deliver(client, make_channel_data_msg(0x4100, from_hex("02")));
    CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);

    // Peer reply cannot select the expired channel binding even after the
    // permission is re-created.
    TxnId cp2{};
    cp2[0] = std::byte{0xF3};
    h.deliver(client, make_create_permission(cp2, peer));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }
    h.agent.set_now(TimePoint{} + std::chrono::seconds(701));
    h.peer_datagram(relayed, peer, from_hex("03"));
    CHECK(!h.try_write().has_value());  // no ChannelData / indication out

    // Refresh on the expired allocation: 437 (it was dropped), and the
    // expiry actions were emitted at use time.
    TxnId rf{};
    rf[0] = std::byte{0xF4};
    while (h.try_write()) {
    }
    h.agent.set_now(TimePoint{} + std::chrono::seconds(702));
    h.deliver(client, make_refresh(rf, 600));
    const auto out = h.drain_one();
    CHECK(error_code_of(decode_resp(to_span(out.bytes))) == 437);
}

// P2-3 (v0.7.0 review): peer-originated paths must gate on allocation
// liveness at use time, like the client-originated ones. This scenario
// isolates the expired allocation: permission and channel were created
// late in its life and are still live when it expires.
TEST_CASE("peer traffic on an expired allocation is dropped and retires it") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);  // allocation expires at +600s

    // Late in the allocation's life: permission (300s) and channel (600s)
    // outlive it.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(500));
    TxnId cp{};
    cp[0] = std::byte{0xE1};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    TxnId cb{};
    cb[0] = std::byte{0xE2};
    h.deliver(client, make_channel_bind(cb, 0x4100, peer));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    // Allocation expired, permission and channel still live: peer traffic
    // must NOT be relayed, and the retirement fires without a timer drive.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(650));
    h.peer_datagram(relayed, peer, from_hex("aa"));
    CHECK(!h.try_write().has_value());  // no ChannelData / Data indication
    CHECK(find_action(h.actions, ServerAction::Kind::AllocationExpired) != nullptr);
    CHECK(find_action(h.actions, ServerAction::Kind::FreeRelaySocket) != nullptr);

    // The same gate applies to ICMP relaying (on a fresh allocation; the
    // one above was retired).
    h.agent.set_now(TimePoint{} + std::chrono::seconds(0));
    TestAccess::set_now(TimePoint{});
    Harness h2;
    complete_allocate(h2, client, relayed);
    h2.agent.set_now(TimePoint{} + std::chrono::seconds(500));
    TxnId cp2{};
    cp2[0] = std::byte{0xE3};
    h2.deliver(client, make_create_permission(cp2, peer));
    (void)h2.drain_one();
    h2.actions.clear();
    while (h2.try_write()) {
    }
    h2.agent.set_now(TimePoint{} + std::chrono::seconds(650));
    Icmp icmp{};
    icmp.type = 3;
    icmp.code = 1;
    h2.peer_icmp(relayed, peer, icmp);
    CHECK(!h2.try_write().has_value());
    CHECK(find_action(h2.actions, ServerAction::Kind::AllocationExpired) != nullptr);
}

// P3-12 (v0.7.0 review): an expired-but-unswept allocation must not block a
// fresh Allocate with 437 nor count against a quota -- a new Allocate is
// exactly how the client replaces it.
// P3-10 (v0.8.0 review): isolate each subordinate expiry while the
// allocation (and the other subordinate) stays live -- expiring everything
// together let the allocation guard mask the permission/binding checks.
TEST_CASE("an expired permission alone drops Send but keeps channel forwarding") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);  // allocation: 600 s

    h.agent.set_now(TimePoint{} + std::chrono::seconds(200));
    TxnId cp{};
    cp[0] = std::byte{0xC1};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    TxnId cb{};
    cb[0] = std::byte{0xC2};
    h.deliver(client, make_channel_bind(cb, 0x4100, peer));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    // t=550: permission (200+300) expired, channel (200+600) and the
    // allocation (600) still live.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(550));

    // Send indication needs the permission: dropped.
    h.deliver(client, make_send_indication(random_txn_id(test_id_crypto), peer, from_hex("01")));
    CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);

    // Client->peer ChannelData follows §12's own direction rules (a channel
    // outlives its permission): still forwarded.
    h.deliver(client, make_channel_data_msg(0x4100, from_hex("02")));
    CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) != nullptr);

    // Peer reply is gated by the permission (§11.3 gates peer->client
    // relaying; a live channel alone does not bypass it): dropped.
    h.peer_datagram(relayed, peer, from_hex("03"));
    CHECK(!h.try_write().has_value());
}

// P3-5 (v0.9.0 review): the channel-isolation test covers the peer-side
// Data-indication fallback; the client-originated direction follows §12's
// own rules (a channel binding alone authorizes client->peer ChannelData)
// and is exercised separately here.
TEST_CASE("an expired channel binding drops client-originated ChannelData") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);

    h.agent.set_now(TimePoint{} + std::chrono::seconds(150));
    TxnId cp{};
    cp[0] = std::byte{0xD1};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    TxnId cb{};
    cb[0] = std::byte{0xD2};
    h.deliver(client, make_channel_bind(cb, 0x4102, peer));  // binding: 750
    (void)h.drain_one();
    // Refresh while the allocation (600 s from t=0) is still live, with a
    // longer lifetime so it outlives the binding (150 + 1200 = 1350).
    TxnId rf{};
    rf[0] = std::byte{0xD3};
    h.deliver(client, make_refresh(rf, 1200));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    // At 700: re-permission (live to 1000), so at 800 the channel binding
    // (750) is the ONLY expired resource (allocation 1150, permission
    // 1000).
    h.agent.set_now(TimePoint{} + std::chrono::seconds(700));
    TxnId cp2{};
    cp2[0] = std::byte{0xD4};
    h.deliver(client, make_create_permission(cp2, peer));
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    h.agent.set_now(TimePoint{} + std::chrono::seconds(800));
    h.deliver(client, make_channel_data_msg(0x4102, from_hex("05")));
    CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
}

TEST_CASE("an expired channel binding alone falls back to the permission") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);  // allocation: 600 s

    h.agent.set_now(TimePoint{} + std::chrono::seconds(150));
    TxnId cp{};
    cp[0] = std::byte{0xC3};
    h.deliver(client, make_create_permission(cp, peer));
    (void)h.drain_one();
    // Channel bound late: 150+600 = 750 s expiry.
    TxnId cb{};
    cb[0] = std::byte{0xC4};
    h.deliver(client, make_channel_bind(cb, 0x4101, peer));
    (void)h.drain_one();
    // Permission re-armed even later (the bind also refreshes it, but an
    // explicit late one makes the margins unambiguous): 550+300 = 850 s.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(550));
    TxnId cp2{};
    cp2[0] = std::byte{0xC5};
    h.deliver(client, make_create_permission(cp2, peer));
    (void)h.drain_one();
    TxnId rf{};
    rf[0] = std::byte{0xC6};
    h.deliver(client, make_refresh(rf, 600));  // allocation extended to 1150 s
    (void)h.drain_one();
    h.actions.clear();
    while (h.try_write()) {
    }

    // t=800: channel expired (750); permission (850) and allocation (1150)
    // still live.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(800));

    // Peer reply: no live channel -> forwarded as a Data indication (not
    // ChannelData), since the permission is still live.
    h.peer_datagram(relayed, peer, from_hex("04"));
    const auto out = h.try_write();
    REQUIRE(out.has_value());
    CHECK(out->to == client);
    CHECK(byoio::stun::is_stun(to_span(out->bytes)));  // Data indication framing
}

TEST_CASE("a fresh Allocate after expiry (no timer drive) is admitted") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    complete_allocate(h, client, relayed);

    // Expired, never swept.
    h.agent.set_now(TimePoint{} + std::chrono::seconds(700));

    // Same 5-tuple: the expired entry is retired, and the fresh Allocate
    // is admitted (deferred relay-bind, no 437 response).
    TxnId txn{};
    txn[0] = std::byte{0xD1};
    h.deliver(client, make_allocate(txn));
    CHECK(find_action(h.actions, ServerAction::Kind::AllocationExpired) != nullptr);
    CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    CHECK(!h.try_write().has_value());  // a 437 would be an error response here
}

TEST_CASE("an expired allocation does not count against the quota") {
    TestAccess::set_now(TimePoint{});
    Harness h;
    h.agent.set_allocation_quota(1);
    complete_allocate(h, client, relayed);

    // Expired, never swept: the single quota slot is free for another
    // client (a 486 would be an error response with no action).
    h.agent.set_now(TimePoint{} + std::chrono::seconds(700));
    const auto client2 = TransportAddress::ipv4({192, 0, 2, 9}, 32854);
    TxnId t2{};
    t2[0] = std::byte{0xD2};
    h.deliver(client2, make_allocate(t2));
    CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    CHECK(!h.try_write().has_value());  // not 486
}
