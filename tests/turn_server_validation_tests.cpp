#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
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
#include "turn_server_support.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;

using namespace byoio::test;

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
    // The R bit asks for a reserved pair of ports and a token back, which a
    // relay action cannot carry: refused before the adapter is asked (RFC
    // 8656 §7.2, step 8). An even port alone was refused here too, until the
    // adapter was asked for one; it is turn_server_even_port_tests.cpp's now.
    SUBCASE("a reserved even port") {
        req.attrs.push_back(
            {kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        req.attrs.push_back({kAttrEvenPort, TurnAttrValue{EvenPort{true}}});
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

// Without a credential policy nothing can be authenticated, so this is the
// one configuration in which an unsigned request reaches the 420 scan at
// all (RFC 8489 §6.3 runs it "once the authentication checks are done").
// With credentials the same request is answered 401 first: that is
// turn_server_auth_tests.cpp, `with credentials, an unsigned Allocate with
// unknown attributes is challenged (401), not 420`.
TEST_CASE("TURN: no credential policy, Allocate with unknown attributes gets 420") {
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

// RFC 8489 §6.3.1: "If the request contains one or more unknown
// comprehension-required attributes, the server replies with an error
// response with an error code of 420 (Unknown Attribute) and includes an
// UNKNOWN-ATTRIBUTES attribute in the response that lists the unknown
// comprehension-required attributes." RFC 8656 §7.4 has the client read
// that list. The test above checked the error code only; this one checks
// the list: every unknown comprehension-required type, in the request's
// order, and nothing else -- not a known attribute, not an unknown
// comprehension-optional one, which RFC 8489 §6.3 says the agent ignores.
TEST_CASE("TURN: a 420 lists the unknown comprehension-required attributes (RFC 8489 §6.3.1)") {
    TestAccess::set_now(TimePoint{});
    Harness h;  // no creds: auth is a no-op, so the 420 path stays reachable
    TxnId txn{};
    txn[0] = std::byte{0xE5};
    TurnMessage m;
    m.method = kMethodAllocate;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
    m.attrs.push_back({0x80FF, TurnAttrValue{byoio::stun::RawAttr{Bytes{}}}});  // unknown, optional
    m.attrs.push_back({0x001F, TurnAttrValue{byoio::stun::RawAttr{Bytes{}}}});  // unknown, required
    m.attrs.push_back({0x7FF0, TurnAttrValue{byoio::stun::RawAttr{Bytes{}}}});  // unknown, required
    h.deliver(client, unwrap(byoio::turn::encode(m)));
    const auto out = h.drain_one();
    const auto resp = decode_resp(to_span(out.bytes));
    REQUIRE(error_code_of(resp) == 420);
    CHECK(resp.method == kMethodAllocate);
    CHECK(resp.txn_id == txn);
    const auto listed = unknown_attributes_of(resp);
    REQUIRE(listed.has_value());
    CHECK(*listed == std::vector<std::uint16_t>{0x001F, 0x7FF0});
    CHECK(!h.try_write().has_value());  // the 420 is the only response
    CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) == nullptr);
}
