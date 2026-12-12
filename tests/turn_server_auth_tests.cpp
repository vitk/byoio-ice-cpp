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
#include "byoio/turn/client.hpp"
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
        // RFC 8489 §9.2.4's final paragraph: a request that names neither
        // PASSWORD-ALGORITHMS nor PASSWORD-ALGORITHM is processed as MD5, and
        // its response is signed with MESSAGE-INTEGRITY, whichever attribute
        // authenticated it.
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

TEST_SUITE("TurnServerAgent: password algorithms (RFC 8489 §9.2.4)") {
    // Real HMACs throughout: NullCrypto's cannot tell one key from another.
    // The rules are the STUN server's, pinned in stun_auth_tests.cpp -- both
    // servers go through byoio::stun::authenticate_long_term_request(). What
    // is this server's own is the Allocate whose response waits for the relay,
    // and the signing of the requests that follow an allocation.
    using RealServer = TurnServerAgent<byoio::crypto::OpenSSLCrypto>;
    using byoio::crypto::OpenSSLCrypto;

    // A policy that keeps passwords: it has a key under both algorithms.
    class PasswordPolicy : public CredentialPolicy {
    public:
        std::vector<std::uint16_t> algorithms{kPwdAlgSha256, kPwdAlgMd5};
        [[nodiscard]] std::vector<std::uint16_t> password_algorithms() const override {
            return algorithms;
        }
        [[nodiscard]] std::optional<std::string> long_term_password(
            std::string_view username, std::string_view /*realm*/) const override {
            if (username == "alice") return "secret";
            return std::nullopt;
        }
    };
    // A policy that keeps H(A1) alone: an MD5 key, and nothing to derive another.
    class Ha1Policy : public CredentialPolicy {
    public:
        [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view username,
                                                         std::string_view realm) const override {
            if (username != "alice") return std::nullopt;
            return long_term_key_md5(username, realm, "secret", OpenSSLCrypto{});
        }
    };
    // A policy that keeps derived keys and has no password: one per
    // algorithm, as a server that stores them has (RFC 8489 §18.5.1). The
    // two older hooks hold nothing and count their calls.
    class StoredKeysPolicy : public CredentialPolicy {
    public:
        mutable int key_calls = 0;
        mutable int password_calls = 0;
        [[nodiscard]] std::vector<std::uint16_t> password_algorithms() const override {
            return {kPwdAlgSha256, kPwdAlgMd5};
        }
        [[nodiscard]] std::optional<Bytes> stored_long_term_key(
            std::string_view username, std::string_view /*realm*/,
            std::uint16_t algorithm) const override {
            if (username != "alice") return std::nullopt;
            if (algorithm == kPwdAlgSha256) {
                return long_term_key_sha256(username, "example.org", "secret", OpenSSLCrypto{});
            }
            if (algorithm == kPwdAlgMd5) {
                return long_term_key_md5(username, "example.org", "secret", OpenSSLCrypto{});
            }
            return std::nullopt;
        }
        [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view,
                                                         std::string_view) const override {
            ++key_calls;
            return std::nullopt;
        }
        [[nodiscard]] std::optional<std::string> long_term_password(
            std::string_view, std::string_view) const override {
            ++password_calls;
            return std::nullopt;
        }
    };

    enum class Integrity { Sha1, Sha256 };

    // "alice"'s key under `algorithm`; the MD5 one where none can be derived.
    Bytes key_of(std::uint16_t algorithm) {
        const auto key =
            long_term_key_for("alice", "example.org", "secret", algorithm, OpenSSLCrypto{});
        if (key) return *key;
        return long_term_key_md5("alice", "example.org", "secret", OpenSSLCrypto{});
    }

    bool verifies(ByteSpan raw, const Bytes& key, Integrity kind) {
        OpenSSLCrypto crypto;
        const auto verdict = kind == Integrity::Sha1
                                 ? verify_message_integrity(raw, to_span(key), crypto)
                                 : verify_message_integrity_sha256(raw, to_span(key), crypto);
        return verdict && verdict.value();
    }

    struct Challenge {
        std::string nonce;
        std::optional<std::vector<std::uint16_t>> algorithms;
        bool realm_is_default = false;
        bool signed_response = false;
        std::uint16_t code = 0;
    };

    Challenge challenge_of(RealServer & agent) {
        REQUIRE(agent.handle_read({client, make_allocate(random_txn_id(test_id_crypto))}));
        auto out = agent.poll_write();
        REQUIRE(out);
        const auto response = decode_resp(to_span(out->bytes));
        Challenge challenge;
        challenge.code = error_code_of(response).value_or(0);
        challenge.nonce = text_of_attr(response, kAttrNonce).value_or("");
        challenge.realm_is_default =
            text_of_attr(response, kAttrRealm) == std::optional<std::string>{"example.org"};
        if (const auto list = password_algorithms_of(response)) {
            challenge.algorithms = algorithms_of(*list);
        }
        challenge.signed_response = has_stun_attr(response, kAttrMessageIntegrity) ||
                                    has_stun_attr(response, kAttrMessageIntegritySha256);
        return challenge;
    }
    template <class Policy>
    Challenge challenge_from(Policy & policy) {
        RealServer agent{&policy};
        return challenge_of(agent);
    }

    // USERNAME, REALM, NONCE and whatever `pair` names, on a request.
    void add_long_term(TurnMessage & m, std::string nonce, const AlgorithmPair& pair) {
        m.attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{"alice"}}));
        m.attrs.push_back(shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
        m.attrs.push_back(shared_attr(kAttrNonce, AttrValue{TextAttr{std::move(nonce)}}));
        add_algorithm_pair(m, pair);
    }

    Bytes sign_request(TurnMessage m, Integrity kind, const Bytes& key) {
        Bytes enc = unwrap(byoio::turn::encode(m));
        OpenSSLCrypto crypto;
        const auto ok = kind == Integrity::Sha1
                            ? add_message_integrity(enc, to_span(key), crypto)
                            : add_message_integrity_sha256(enc, to_span(key), crypto);
        REQUIRE(ok);
        return enc;
    }

    // An Allocate under `nonce` carrying `pair`, signed under the key of
    // `signed_as` -- by default the algorithm it names, or MD5.
    Bytes allocate_naming(TxnId txn, std::string nonce, const AlgorithmPair& pair, Integrity kind,
                          std::optional<std::uint16_t> signed_as = std::nullopt) {
        TurnMessage m;
        m.method = kMethodAllocate;
        m.txn_id = txn;
        m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
        add_long_term(m, std::move(nonce), pair);
        return sign_request(std::move(m), kind,
                            key_of(signed_as.value_or(pair.algorithm.value_or(kPwdAlgMd5))));
    }

    // A Refresh under `nonce` carrying `pair`, signed under the key of the
    // algorithm it names, or MD5's.
    Bytes refresh_naming(TxnId txn, std::uint32_t lifetime, std::string nonce,
                         const AlgorithmPair& pair, Integrity kind) {
        TurnMessage m;
        m.method = kMethodRefresh;
        m.txn_id = txn;
        m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{lifetime}}});
        add_long_term(m, std::move(nonce), pair);
        return sign_request(std::move(m), kind, key_of(pair.algorithm.value_or(kPwdAlgMd5)));
    }

    TEST_CASE(
        "a challenge lists the policy's algorithms under a nonce cookie that announces them") {
        Challenge challenge;
        SUBCASE("a policy that keeps H(A1) alone lists MD5") {
            Ha1Policy policy;
            challenge = challenge_from(policy);
            CHECK(challenge.algorithms == std::vector<std::uint16_t>{kPwdAlgMd5});
        }
        SUBCASE("a policy that keeps passwords lists both, most preferred first") {
            PasswordPolicy policy;
            challenge = challenge_from(policy);
            CHECK(challenge.algorithms == std::vector<std::uint16_t>{kPwdAlgSha256, kPwdAlgMd5});
        }
        CHECK(challenge.code == 401);
        CHECK(challenge.realm_is_default);
        // §9.2.4: "The response SHOULD NOT contain a USERNAME, USERHASH,
        // MESSAGE-INTEGRITY, or MESSAGE-INTEGRITY-SHA256 attribute."
        CHECK_FALSE(challenge.signed_response);
        CHECK(challenge.nonce.size() < 128);
        CHECK(challenge.nonce.starts_with("obMatJos2gAAA"));
        CHECK(nonce_announces_password_algorithms(challenge.nonce));
    }

    TEST_CASE(
        "a policy that offers nothing challenges with no list and a nonce that announces "
        "nothing") {
        PasswordPolicy policy;
        policy.algorithms.clear();
        const auto challenge = challenge_from(policy);
        CHECK(challenge.code == 401);
        CHECK_FALSE(challenge.algorithms.has_value());
        CHECK(challenge.nonce.starts_with("obMatJos2AAAA"));
        CHECK_FALSE(nonce_announces_password_algorithms(challenge.nonce));
    }

    TEST_CASE(
        "an Allocate naming an algorithm is authenticated with that algorithm's key, and the "
        "success that waits for its relay is signed with MESSAGE-INTEGRITY-SHA256") {
        PasswordPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        const auto challenge = challenge_of(h.agent);
        REQUIRE(challenge.algorithms);
        std::uint16_t named = kPwdAlgSha256;
        Bytes key = key_of(kPwdAlgSha256);
        Bytes other = key_of(kPwdAlgMd5);
        SUBCASE("SHA-256, the first on the list") {}
        SUBCASE("MD5, the second") {
            named = kPwdAlgMd5;
            key = key_of(kPwdAlgMd5);
            other = key_of(kPwdAlgSha256);
        }
        h.deliver(client,
                  allocate_naming(random_txn_id(test_id_crypto), challenge.nonce,
                                  {pwd_list(*challenge.algorithms), named}, Integrity::Sha256));
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
        h.relay_bound(client, relayed);
        const auto out = h.drain_one();
        const auto response = decode_resp(to_span(out.bytes));
        CHECK(response.cls == MsgClass::Success);
        // §9.2.4: "Any response generated by the server MUST include the MESSAGE-
        // INTEGRITY-SHA256 attribute, computed using the username and password
        // utilized to authenticate the request".
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == 1);
        CHECK(count_attr(response, kAttrMessageIntegrity) == 0);
        CHECK(verifies(to_span(out.bytes), key, Integrity::Sha256));
        CHECK_FALSE(verifies(to_span(out.bytes), other, Integrity::Sha256));
    }

    TEST_CASE(
        "against a policy that keeps derived keys alone, an Allocate naming either algorithm is "
        "served, and its success is signed under the key it keeps") {
        StoredKeysPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        const auto challenge = challenge_of(h.agent);
        REQUIRE(challenge.algorithms);
        CHECK((challenge.algorithms == std::vector<std::uint16_t>{kPwdAlgSha256, kPwdAlgMd5}));
        std::uint16_t named = kPwdAlgSha256;
        Bytes key = key_of(kPwdAlgSha256);
        Bytes other = key_of(kPwdAlgMd5);
        SUBCASE("SHA-256, the first on the list") {}
        SUBCASE("MD5, the second") {
            named = kPwdAlgMd5;
            key = key_of(kPwdAlgMd5);
            other = key_of(kPwdAlgSha256);
        }
        h.deliver(client,
                  allocate_naming(random_txn_id(test_id_crypto), challenge.nonce,
                                  {pwd_list(*challenge.algorithms), named}, Integrity::Sha256));
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
        h.relay_bound(client, relayed);
        const auto out = h.drain_one();
        const auto response = decode_resp(to_span(out.bytes));
        CHECK(response.cls == MsgClass::Success);
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == 1);
        CHECK(count_attr(response, kAttrMessageIntegrity) == 0);
        CHECK(verifies(to_span(out.bytes), key, Integrity::Sha256));
        CHECK_FALSE(verifies(to_span(out.bytes), other, Integrity::Sha256));
        // Neither the older key nor a password was asked for.
        CHECK(policy.key_calls == 0);
        CHECK(policy.password_calls == 0);
    }

    TEST_CASE(
        "against a policy that keeps derived keys alone, a Refresh after the Allocate is signed "
        "as it asks") {
        StoredKeysPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        const auto challenge = challenge_of(h.agent);
        REQUIRE(challenge.algorithms);
        h.deliver(client, allocate_naming(random_txn_id(test_id_crypto), challenge.nonce,
                                          {pwd_list(*challenge.algorithms), kPwdAlgSha256},
                                          Integrity::Sha256));
        h.relay_bound(client, relayed);
        REQUIRE(decode_resp(to_span(h.drain_one().bytes)).cls == MsgClass::Success);

        std::uint16_t named = kPwdAlgSha256;
        Integrity integrity = Integrity::Sha256;
        SUBCASE("a Refresh naming SHA-256 again") {}
        SUBCASE("a Refresh naming MD5, the second") {
            named = kPwdAlgMd5;
        }
        SUBCASE("a Refresh naming neither attribute, as an earlier client sends it") {
            named = 0;
            integrity = Integrity::Sha1;
        }
        const AlgorithmPair pair =
            named ? AlgorithmPair{pwd_list(*challenge.algorithms), named} : AlgorithmPair{};
        h.deliver(client, refresh_naming(random_txn_id(test_id_crypto), 300, challenge.nonce, pair,
                                         integrity));
        const auto out = h.drain_one();
        const auto response = decode_resp(to_span(out.bytes));
        CHECK(response.cls == MsgClass::Success);
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == (named ? 1u : 0u));
        CHECK(count_attr(response, kAttrMessageIntegrity) == (named ? 0u : 1u));
        CHECK(verifies(to_span(out.bytes), key_of(named ? named : kPwdAlgMd5), integrity));
        CHECK(policy.key_calls == 0);
        CHECK(policy.password_calls == 0);
    }

    TEST_CASE("the requests after a negotiated Allocate are signed as each of them asks") {
        PasswordPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        const auto challenge = challenge_of(h.agent);
        REQUIRE(challenge.algorithms);
        h.deliver(client, allocate_naming(random_txn_id(test_id_crypto), challenge.nonce,
                                          {pwd_list(*challenge.algorithms), kPwdAlgSha256},
                                          Integrity::Sha256));
        h.relay_bound(client, relayed);
        REQUIRE(decode_resp(to_span(h.drain_one().bytes)).cls == MsgClass::Success);

        std::uint16_t named = kPwdAlgSha256;
        Integrity integrity = Integrity::Sha256;
        SUBCASE("a Refresh naming SHA-256 again") {}
        SUBCASE("a Refresh naming neither attribute, as an earlier client sends it") {
            named = 0;
            integrity = Integrity::Sha1;
        }
        const AlgorithmPair pair =
            named ? AlgorithmPair{pwd_list(*challenge.algorithms), named} : AlgorithmPair{};
        h.deliver(client, refresh_naming(random_txn_id(test_id_crypto), 300, challenge.nonce, pair,
                                         integrity));
        const auto out = h.drain_one();
        const auto response = decode_resp(to_span(out.bytes));
        CHECK(response.cls == MsgClass::Success);
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == (named ? 1u : 0u));
        CHECK(count_attr(response, kAttrMessageIntegrity) == (named ? 0u : 1u));
        CHECK(verifies(to_span(out.bytes), key_of(named ? named : kPwdAlgMd5), integrity));
    }

    TEST_CASE(
        "an Allocate naming neither attribute is processed as MD5 and answered with "
        "MESSAGE-INTEGRITY") {
        PasswordPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        const auto challenge = challenge_of(h.agent);
        h.deliver(client, allocate_naming(random_txn_id(test_id_crypto), challenge.nonce, {},
                                          Integrity::Sha1));
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
        h.relay_bound(client, relayed);
        const auto out = h.drain_one();
        const auto response = decode_resp(to_span(out.bytes));
        CHECK(response.cls == MsgClass::Success);
        CHECK(count_attr(response, kAttrMessageIntegrity) == 1);
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == 0);
        CHECK(verifies(to_span(out.bytes), key_of(kPwdAlgMd5), Integrity::Sha1));
    }

    TEST_CASE(
        "under a nonce that announces algorithms, a request naming them has to echo its "
        "list and pick from it") {
        PasswordPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        const auto challenge = challenge_of(h.agent);
        REQUIRE(challenge.algorithms);
        const auto issued = pwd_list(*challenge.algorithms);
        AlgorithmPair pair{issued, kPwdAlgSha256};
        SUBCASE("the list in another order") {
            pair.list = pwd_list({kPwdAlgMd5, kPwdAlgSha256});
        }
        SUBCASE("an algorithm outside the list") {
            pair.algorithm = 0x7fff;
        }
        SUBCASE("PASSWORD-ALGORITHM without PASSWORD-ALGORITHMS") {
            pair.list = std::nullopt;
        }
        SUBCASE("PASSWORD-ALGORITHMS without PASSWORD-ALGORITHM") {
            pair.algorithm = std::nullopt;
        }
        SUBCASE("a list with an entry more than the nonce's") {
            pair.list = pwd_list({kPwdAlgSha256, kPwdAlgMd5, 0x7fff});
        }
        h.deliver(client, allocate_naming(random_txn_id(test_id_crypto), challenge.nonce, pair,
                                          Integrity::Sha256));
        const auto response = decode_resp(to_span(h.drain_one().bytes));
        CHECK(response.cls == MsgClass::Error);
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{400});
        CHECK_FALSE(text_of_attr(response, kAttrNonce).has_value());
        // No allocation was started for it.
        CHECK(h.actions.empty());
    }

    TEST_CASE("a wrong key under a named algorithm is a 401 that carries the algorithms") {
        PasswordPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        const auto challenge = challenge_of(h.agent);
        REQUIRE(challenge.algorithms);
        // Names SHA-256; signed with the MD5 key.
        h.deliver(client, allocate_naming(random_txn_id(test_id_crypto), challenge.nonce,
                                          {pwd_list(*challenge.algorithms), kPwdAlgSha256},
                                          Integrity::Sha256, kPwdAlgMd5));
        const auto response = decode_resp(to_span(h.drain_one().bytes));
        CHECK(response.cls == MsgClass::Error);
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{401});
        // §9.2.4: "The response MUST include a PASSWORD-ALGORITHMS attribute."
        CHECK(password_algorithms_of(response) == pwd_list(*challenge.algorithms));
        CHECK(h.actions.empty());
    }

    TEST_CASE("a nonce that is not the server's is stale, not a 400") {
        PasswordPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        RealServer other{&policy};
        // The same policy, so the list is the one this server offers too.
        const auto foreign = challenge_of(other);
        REQUIRE(foreign.algorithms);
        h.deliver(client, allocate_naming(random_txn_id(test_id_crypto), foreign.nonce,
                                          {pwd_list(*foreign.algorithms), kPwdAlgSha256},
                                          Integrity::Sha256));
        const auto response = decode_resp(to_span(h.drain_one().bytes));
        CHECK(response.cls == MsgClass::Error);
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{438});
        CHECK(h.actions.empty());
    }

    TEST_CASE(
        "the 438 of a stale nonce lists the algorithms and is signed with the request's key") {
        PasswordPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        h.agent.set_now(TimePoint{});
        const auto challenge = challenge_of(h.agent);
        REQUIRE(challenge.algorithms);
        h.agent.set_now(TimePoint{} + std::chrono::hours(1));
        h.deliver(client, allocate_naming(random_txn_id(test_id_crypto), challenge.nonce,
                                          {pwd_list(*challenge.algorithms), kPwdAlgSha256},
                                          Integrity::Sha256));
        const auto out = h.drain_one();
        const auto response = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{438});
        // §9.2.4: "This response MUST include NONCE, REALM, and PASSWORD-
        // ALGORITHMS attributes".
        CHECK(text_of_attr(response, kAttrRealm) == std::optional<std::string>{"example.org"});
        CHECK(password_algorithms_of(response) == pwd_list(*challenge.algorithms));
        const auto renewed = text_of_attr(response, kAttrNonce);
        REQUIRE(renewed);
        CHECK(*renewed != challenge.nonce);
        CHECK(renewed->starts_with("obMatJos2gAAA"));
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == 1);
        CHECK(count_attr(response, kAttrMessageIntegrity) == 0);
        CHECK(verifies(to_span(out.bytes), key_of(kPwdAlgSha256), Integrity::Sha256));
        CHECK_FALSE(verifies(to_span(out.bytes), key_of(kPwdAlgMd5), Integrity::Sha256));

        // The renewed nonce admits the same request.
        h.deliver(client, allocate_naming(random_txn_id(test_id_crypto), *renewed,
                                          {pwd_list(*challenge.algorithms), kPwdAlgSha256},
                                          Integrity::Sha256));
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
    }

    TEST_CASE("an Allocate that ends without its relay is refused with a 508 signed as it asked") {
        PasswordPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        h.agent.set_now(test_now);  // the clock the harness advances
        const auto challenge = challenge_of(h.agent);
        REQUIRE(challenge.algorithms);
        h.deliver(client, allocate_naming(random_txn_id(test_id_crypto), challenge.nonce,
                                          {pwd_list(*challenge.algorithms), kPwdAlgSha256},
                                          Integrity::Sha256));
        SUBCASE("the relay cannot be bound") {
            h.relay_error(client);
        }
        SUBCASE("the relay is never reported") {
            h.advance(std::chrono::seconds(41));
        }
        const auto out = h.drain_one();
        const auto response = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{508});
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == 1);
        CHECK(count_attr(response, kAttrMessageIntegrity) == 0);
        CHECK(verifies(to_span(out.bytes), key_of(kPwdAlgSha256), Integrity::Sha256));
    }

    TEST_CASE(
        "a client and a server that keeps passwords end on SHA-256, and the request after "
        "the Allocate keeps naming it") {
        PasswordPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        const auto endpoint = TransportAddress::ipv4({198, 51, 100, 1}, 3478);
        TurnClient<OpenSSLCrypto> tc{
            endpoint, TurnClient<OpenSSLCrypto>::Credentials{"alice", "example.org", "secret", ""}};
        tc.set_now(TimePoint{});

        TurnClientCmd allocate{};
        allocate.kind = TurnClientCmd::Kind::Allocate;
        REQUIRE(tc.handle_write(allocate));
        auto probe = tc.poll_write();
        REQUIRE(probe);
        h.deliver(client, probe->bytes);
        auto challenge = h.drain_one();
        REQUIRE(tc.handle_read({endpoint, challenge.bytes}));
        auto authenticated = tc.poll_write();
        REQUIRE(authenticated);
        auto request = decode_resp(to_span(authenticated->bytes));
        // The first algorithm both have, with the list as it came.
        CHECK(password_algorithms_of(request) == pwd_list({kPwdAlgSha256, kPwdAlgMd5}));
        CHECK(password_algorithm_of(request) == kPwdAlgSha256);
        CHECK(count_attr(request, kAttrMessageIntegritySha256) == 1);
        CHECK(count_attr(request, kAttrMessageIntegrity) == 0);
        CHECK(verifies(to_span(authenticated->bytes), key_of(kPwdAlgSha256), Integrity::Sha256));

        h.deliver(client, authenticated->bytes);
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
        h.relay_bound(client, relayed);
        auto success = h.drain_one();
        CHECK(verifies(to_span(success.bytes), key_of(kPwdAlgSha256), Integrity::Sha256));
        REQUIRE(tc.handle_read({endpoint, success.bytes}));
        auto allocated = tc.poll_read();
        REQUIRE(allocated);
        CHECK(allocated->kind == TurnClientEvent::Kind::Allocated);

        // The Refresh after it names SHA-256 again, and is answered the same way.
        TurnClientCmd refresh{};
        refresh.kind = TurnClientCmd::Kind::Refresh;
        refresh.lifetime = 300;
        REQUIRE(tc.handle_write(refresh));
        auto refresh_bytes = tc.poll_write();
        REQUIRE(refresh_bytes);
        request = decode_resp(to_span(refresh_bytes->bytes));
        CHECK(password_algorithm_of(request) == kPwdAlgSha256);
        CHECK(count_attr(request, kAttrMessageIntegritySha256) == 1);
        CHECK(count_attr(request, kAttrMessageIntegrity) == 0);
        CHECK(verifies(to_span(refresh_bytes->bytes), key_of(kPwdAlgSha256), Integrity::Sha256));
        h.deliver(client, refresh_bytes->bytes);
        auto refreshed = h.drain_one();
        CHECK(verifies(to_span(refreshed.bytes), key_of(kPwdAlgSha256), Integrity::Sha256));
        REQUIRE(tc.handle_read({endpoint, refreshed.bytes}));
        auto event = tc.poll_read();
        REQUIRE(event);
        CHECK(event->kind == TurnClientEvent::Kind::AllocationRefreshed);
    }

    TEST_CASE(
        "a client that has the password and a server that keeps derived keys alone allocate, "
        "create a permission and refresh, all under SHA-256") {
        StoredKeysPolicy policy;
        Harness<OpenSSLCrypto> h;
        h.agent = RealServer{&policy};
        const auto endpoint = TransportAddress::ipv4({198, 51, 100, 1}, 3478);
        TurnClient<OpenSSLCrypto> tc{
            endpoint, TurnClient<OpenSSLCrypto>::Credentials{"alice", "example.org", "secret", ""}};
        tc.set_now(TimePoint{});
        // Every request the client sends after the challenge: the list as it
        // came, SHA-256 named, signed with MESSAGE-INTEGRITY-SHA256 under the
        // key it derives from the password, and nothing else.
        const auto negotiated = [&](const Bytes& raw) {
            const auto request = decode_resp(to_span(raw));
            CHECK(password_algorithms_of(request) == pwd_list({kPwdAlgSha256, kPwdAlgMd5}));
            CHECK(password_algorithm_of(request) == kPwdAlgSha256);
            CHECK(count_attr(request, kAttrMessageIntegritySha256) == 1);
            CHECK(count_attr(request, kAttrMessageIntegrity) == 0);
            CHECK(verifies(to_span(raw), key_of(kPwdAlgSha256), Integrity::Sha256));
        };
        // What the server answers such a request: signed the same way, under
        // the key it keeps.
        const auto signed_success = [&](const Bytes& raw) {
            const auto response = decode_resp(to_span(raw));
            CHECK(response.cls == MsgClass::Success);
            CHECK(count_attr(response, kAttrMessageIntegritySha256) == 1);
            CHECK(count_attr(response, kAttrMessageIntegrity) == 0);
            CHECK(verifies(to_span(raw), key_of(kPwdAlgSha256), Integrity::Sha256));
            CHECK_FALSE(verifies(to_span(raw), key_of(kPwdAlgMd5), Integrity::Sha256));
        };

        TurnClientCmd allocate{};
        allocate.kind = TurnClientCmd::Kind::Allocate;
        REQUIRE(tc.handle_write(allocate));
        auto probe = tc.poll_write();
        REQUIRE(probe);
        h.deliver(client, probe->bytes);
        auto challenge = h.drain_one();
        REQUIRE(tc.handle_read({endpoint, challenge.bytes}));
        auto authenticated = tc.poll_write();
        REQUIRE(authenticated);
        negotiated(authenticated->bytes);
        h.deliver(client, authenticated->bytes);
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);
        h.relay_bound(client, relayed);
        auto success = h.drain_one();
        signed_success(success.bytes);
        REQUIRE(tc.handle_read({endpoint, success.bytes}));
        auto allocated = tc.poll_read();
        REQUIRE(allocated);
        CHECK(allocated->kind == TurnClientEvent::Kind::Allocated);

        TurnClientCmd permission{};
        permission.kind = TurnClientCmd::Kind::CreatePermission;
        permission.peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        REQUIRE(tc.handle_write(permission));
        auto create = tc.poll_write();
        REQUIRE(create);
        negotiated(create->bytes);
        CHECK(decode_resp(to_span(create->bytes)).method == kMethodCreatePermission);
        h.deliver(client, create->bytes);
        auto created = h.drain_one();
        signed_success(created.bytes);
        REQUIRE(tc.handle_read({endpoint, created.bytes}));
        auto permitted = tc.poll_read();
        REQUIRE(permitted);
        CHECK(permitted->kind == TurnClientEvent::Kind::PermissionOk);
        CHECK(permitted->peer == permission.peer);

        TurnClientCmd refresh{};
        refresh.kind = TurnClientCmd::Kind::Refresh;
        refresh.lifetime = 300;
        REQUIRE(tc.handle_write(refresh));
        auto refreshing = tc.poll_write();
        REQUIRE(refreshing);
        negotiated(refreshing->bytes);
        h.deliver(client, refreshing->bytes);
        auto refreshed = h.drain_one();
        signed_success(refreshed.bytes);
        REQUIRE(tc.handle_read({endpoint, refreshed.bytes}));
        auto event = tc.poll_read();
        REQUIRE(event);
        CHECK(event->kind == TurnClientEvent::Kind::AllocationRefreshed);

        // The server had the keys, and was never asked for the older key or
        // for a password.
        CHECK(policy.key_calls == 0);
        CHECK(policy.password_calls == 0);
    }
}
