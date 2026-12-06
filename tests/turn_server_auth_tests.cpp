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

    TEST_CASE(
        "with credentials, an unsigned Allocate with unknown attributes is challenged (401), not "
        "420") {
        // RFC 8489 §6.3: "Once the authentication checks are done, the STUN
        // agent checks for unknown attributes", and §9.2.4 answers a request
        // without MESSAGE-INTEGRITY with 401. The challenge comes first, so
        // an unsigned request never reaches the 420 scan.
        TestAccess::set_now(TimePoint{});
        StubCreds creds;
        Harness h;
        h.agent = Server{&creds};

        TxnId txn{};
        txn[0] = std::byte{0xA3};
        auto message = byoio::turn::decode(to_span(make_allocate(txn)));
        REQUIRE(message);
        // 0x001F: comprehension-required, and not an attribute the server knows.
        message.value().attrs.push_back(
            shared_attr(0x001F, AttrValue{byoio::stun::RawAttr{Bytes{std::byte{0}}}}));
        h.deliver(client, unwrap(byoio::turn::encode(message.value())));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 401);
        // A challenge, not a bare refusal: REALM and NONCE are there.
        bool has_realm = false;
        bool has_nonce = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrRealm) has_realm = true;
            if (a.type == kAttrNonce) has_nonce = true;
        }
        CHECK(has_realm);
        CHECK(has_nonce);
        CHECK(h.actions.empty());  // and no allocation was started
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
                                               to_span(key), byoio::crypto::NullCrypto{}));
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
                                       to_span(key), byoio::crypto::NullCrypto{}));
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

    // ---- A response that cannot take its security attributes is not sent ----
    //
    // A challenge is the one response whose size an operator sets, through the
    // realm. MESSAGE-INTEGRITY adds 24 bytes to a message's body, FINGERPRINT
    // 8 more after it, and the body is capped at 65535. With the 438 for a
    // stale nonce at U bytes before either attribute (the encoder takes U up
    // to 65555):
    //   U <= 65523      both attributes fit
    //   65524..65531    integrity fits, FINGERPRINT does not
    //   65532..65555    MESSAGE-INTEGRITY does not fit
    // The two results used to be discarded: the 438 went out unsigned, or
    // without the fingerprint the client asked for, and was cached as the
    // answer to that request.

    // Integrity-protected Allocate for "alice" carrying a nonce the server
    // never issued: authenticates, and is answered with a signed 438.
    static Bytes stale_nonce_allocate(const std::string& realm, bool fingerprint) {
        const Bytes key = Bytes(16, std::byte{0x01});  // StubCreds' key for "alice"
        TxnId txn{};
        txn[0] = std::byte{0xB1};
        auto req = make_authed_allocate(txn, "alice", realm, "nonce-the-server-never-issued",
                                        to_span(key), byoio::crypto::NullCrypto{});
        if (fingerprint) REQUIRE(add_fingerprint(req, byoio::crypto::NullCrypto{}));
        return req;
    }

    // Encoded size of the signed 438 the server writes for a 12-byte realm.
    static std::size_t signed_438_size(StubCreds & creds) {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent = Server{&creds};
        h.deliver(client, stale_nonce_allocate("example.org", false));
        const auto out = h.drain_one();
        REQUIRE(error_code_of(decode_resp(to_span(out.bytes))) == 438);
        return out.bytes.size();
    }

    // A realm whose 438 is `u` bytes before MESSAGE-INTEGRITY. `signed_base`
    // is the signed size for a 12-byte realm; attribute padding moves both in
    // steps of 4, so `u` is a multiple of 4 away from it.
    static std::string realm_for(std::size_t signed_base, std::size_t u) {
        const std::size_t base_u = signed_base - 24;
        REQUIRE(u % 4 == base_u % 4);
        return std::string(u - base_u + 12, 'r');
    }

    TEST_CASE("A 438 too long for MESSAGE-INTEGRITY is neither sent nor cached") {
        StubCreds creds;
        const auto base = signed_438_size(creds);
        // One of 65532..65535, the only one padding can reach from `base`.
        const std::size_t u = 65532 + base % 4;
        REQUIRE(u <= 65535);

        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent = Server{&creds, realm_for(base, u)};
        const auto req = stale_nonce_allocate(realm_for(base, u), false);
        auto r = h.agent.handle_read({client, req});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message ==
              std::optional<std::string>{"security attribute would exceed message length"});
        CHECK(h.try_write() == std::nullopt);
        // Not cached either: a retransmission gets no answer from a cache.
        r = h.agent.handle_read({client, req});
        REQUIRE_FALSE(r.has_value());
        CHECK(h.try_write() == std::nullopt);
    }

    TEST_CASE("A 438 too long for the FINGERPRINT the client asked for is not sent") {
        StubCreds creds;
        const auto base = signed_438_size(creds);
        // One of 65524..65531, the only one padding can reach from `base`.
        const std::size_t u = 65524 + base % 4;
        REQUIRE(u <= 65531);

        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent = Server{&creds, realm_for(base, u)};
        const auto r =
            h.agent.handle_read({client, stale_nonce_allocate(realm_for(base, u), true)});
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error().message ==
              std::optional<std::string>{"security attribute would exceed message length"});
        CHECK(h.try_write() == std::nullopt);
    }

    TEST_CASE("A 438 eight bytes shorter takes both attributes and is sent") {
        StubCreds creds;
        const auto base = signed_438_size(creds);
        const std::size_t u = 65516 + base % 4;  // at most 65519: everything fits
        REQUIRE(u <= 65523);

        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent = Server{&creds, realm_for(base, u)};
        const auto req = stale_nonce_allocate(realm_for(base, u), true);
        REQUIRE(h.agent.handle_read({client, req}).has_value());
        const auto out = h.drain_one();
        // Also confirms the realm arithmetic the two cases above rely on.
        CHECK(out.bytes.size() == u + 24 + 8);
        const auto resp = decode_resp(to_span(out.bytes));
        REQUIRE(error_code_of(resp) == 438);
        bool signed_response = false;
        bool fingerprinted = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrMessageIntegrity) signed_response = true;
            if (a.type == kAttrFingerprint) fingerprinted = true;
        }
        CHECK(signed_response);
        CHECK(fingerprinted);
    }
}

TEST_SUITE("TurnServerAgent: SHA1/SHA256 sibling consistency") {
    // Real credential policies (unlike byoio::crypto::NullCrypto's always-zero HMAC, real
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
    TEST_CASE("ChannelBind 400 on a channel number above 0x4FFF") {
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
