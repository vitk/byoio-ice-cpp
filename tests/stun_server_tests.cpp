#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <cstddef>
#include <cstdint>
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
#include "byoio/stun/retx.hpp"
#include "byoio/stun/server.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::stun;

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

// Deterministic crypto stub.
class StubCrypto {
public:
    std::array<std::byte, 20> hmac_sha1(ByteSpan, ByteSpan) const noexcept { return {}; }
    std::array<std::byte, 32> hmac_sha256(ByteSpan, ByteSpan) const noexcept { return {}; }
    std::array<std::byte, 32> sha256(ByteSpan) const noexcept { return {}; }
    std::array<std::byte, 16> md5(ByteSpan) const noexcept { return {}; }
    std::uint32_t crc32(ByteSpan) const noexcept { return 0; }
};
static_assert(byoio::crypto::CryptoProvider<StubCrypto>);

using Server = StunServerAgent<StubCrypto>;

// Injectable clock.
struct TestAccess {
    static void set_now(TimePoint t) { Server::now() = t; }
};

const TransportAddress client = TransportAddress::ipv4({192, 0, 2, 1}, 32853);

// Drive the sans-IO server: deliver a canned request, drain responses,
// advance the fake clock for cache expiry.
struct Harness {
    Server agent;
    Harness() : agent() {}

    void deliver(TransportAddress from, Bytes bytes) {
        ServerDatagram dg{from, std::move(bytes)};
        (void)agent.handle_read(std::move(dg));
    }

    std::optional<ServerOutbound> drain_one() {
        auto o = agent.poll_write();
        REQUIRE(o.has_value());
        return o;  // return the optional directly (NRVO); avoid *o value->optional roundtrip
    }

    void advance(Duration d) {
        Server::now() += d;
        (void)agent.handle_timeout(Server::now());
    }
};

// Build a canned Binding request with the given transaction id.
Bytes make_binding_request(TxnId txn) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    return encode(m);
}

// Build a canned Binding request with an unknown comprehension-required attr.
Bytes make_binding_request_unknown_attr(TxnId txn, std::uint16_t attr_type) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    Bytes val{std::byte{0x01}};
    RawAttr ra{std::move(val)};
    m.attrs.push_back({attr_type, std::move(ra)});
    return encode(m);
}

// Decode an outbound response to verify its shape.
[[maybe_unused]] StunMessage decode_response(ByteSpan bytes) {
    auto r = decode(bytes);
    REQUIRE(r);
    return r.value();
}

// ---- Long-term auth / MESSAGE-INTEGRITY mirroring (real OpenSSLCrypto) ----

using RealServer = StunServerAgent<byoio::crypto::OpenSSLCrypto>;

struct RealTestAccess {
    static void set_now(TimePoint t) { RealServer::now() = t; }
};

// Credential policy: returns ha1 = MD5("alice:example.org:secret") for alice.
class TestCreds : public CredentialPolicy {
public:
    [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view username,
                                                     std::string_view realm) const override {
        if (username == "alice:example.org") {
            byoio::crypto::OpenSSLCrypto crypto;
            return long_term_key_md5("alice", realm, "secret", crypto);
        }
        return std::nullopt;
    }
};

// Build an integrity-protected Binding request (long-term creds).
Bytes make_authed_binding_request(TxnId txn, std::string_view username, std::string_view realm,
                                  std::string_view password, std::string_view nonce) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrUsername, TextAttr{std::string{username} + ":" + std::string{realm}}});
    m.attrs.push_back({kAttrRealm, TextAttr{std::string{realm}}});
    m.attrs.push_back({kAttrNonce, TextAttr{std::string{nonce}}});
    Bytes enc = encode(m);
    byoio::crypto::OpenSSLCrypto crypto;
    auto key = long_term_key_md5(username, realm, password, crypto);
    (void)add_message_integrity(enc, to_span(key), crypto);
    return enc;
}

bool has_integrity(const StunMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrMessageIntegrity) return true;
    }
    return false;
}

bool has_integrity_sha256(const StunMessage& m) {
    for (const auto& a : m.attrs) {
        if (a.type == kAttrMessageIntegritySha256) return true;
    }
    return false;
}

// Credential policy using the SHA256 long-term key (RFC 8489 §9.2.2), for
// SHA256-only / dual-integrity authentication tests.
class TestCredsSha256 : public CredentialPolicy {
public:
    [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view username,
                                                     std::string_view realm) const override {
        if (username == "alice:example.org") {
            byoio::crypto::OpenSSLCrypto crypto;
            return long_term_key_sha256("alice", realm, "secret", crypto);
        }
        return std::nullopt;
    }
};

// Build an integrity-protected Binding request signed with
// MESSAGE-INTEGRITY-SHA256 only (no MESSAGE-INTEGRITY).
Bytes make_sha256_authed_binding_request(TxnId txn, std::string_view username,
                                         std::string_view realm, std::string_view password,
                                         std::string_view nonce) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrUsername, TextAttr{std::string{username} + ":" + std::string{realm}}});
    m.attrs.push_back({kAttrRealm, TextAttr{std::string{realm}}});
    m.attrs.push_back({kAttrNonce, TextAttr{std::string{nonce}}});
    Bytes enc = encode(m);
    byoio::crypto::OpenSSLCrypto crypto;
    auto key = long_term_key_sha256(username, realm, password, crypto);
    (void)add_message_integrity_sha256(enc, to_span(key), crypto);
    return enc;
}

// Build a request signed with *both* MESSAGE-INTEGRITY and
// MESSAGE-INTEGRITY-SHA256 (MI first, then MI-SHA256 -- the order the
// add_* helpers naturally produce), each with its own correctly-derived key.
Bytes make_dual_integrity_binding_request(TxnId txn, std::string_view username,
                                          std::string_view realm, std::string_view password,
                                          std::string_view nonce) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    m.attrs.push_back({kAttrUsername, TextAttr{std::string{username} + ":" + std::string{realm}}});
    m.attrs.push_back({kAttrRealm, TextAttr{std::string{realm}}});
    m.attrs.push_back({kAttrNonce, TextAttr{std::string{nonce}}});
    Bytes enc = encode(m);
    byoio::crypto::OpenSSLCrypto crypto;
    const auto key_md5 = long_term_key_md5(username, realm, password, crypto);
    (void)add_message_integrity(enc, to_span(key_md5), crypto);
    const auto key_sha256 = long_term_key_sha256(username, realm, password, crypto);
    (void)add_message_integrity_sha256(enc, to_span(key_sha256), crypto);
    return enc;
}

}  // namespace

TEST_SUITE("StunServerAgent: Binding") {
    TEST_CASE("Binding request -> success response with XOR-MAPPED-ADDRESS") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xAB};
        h.deliver(client, make_binding_request(txn));

        const auto out = h.drain_one();
        CHECK(out->to == client);
        const auto resp = decode_response(to_span(out->bytes));
        CHECK(resp.method == kMethodBinding);
        CHECK(resp.cls == MsgClass::Success);
        CHECK(resp.txn_id == txn);
        bool found = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrXorMappedAddress) {
                if (const auto* x = std::get_if<XorMappedAddr>(&a.value)) {
                    found = true;
                    CHECK(x->addr == client);
                }
            }
        }
        CHECK(found);
    }

    TEST_CASE("Retransmitted request gets the cached response") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xCD};
        h.deliver(client, make_binding_request(txn));
        const auto out1 = h.drain_one();

        // Retransmit the same request: server should re-send cached response.
        h.deliver(client, make_binding_request(txn));
        const auto out2 = h.drain_one();
        CHECK(out2->to == client);
        CHECK(out2->bytes == out1->bytes);
    }

    TEST_CASE("Unknown comprehension-required attr -> 420 Unknown Attribute") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xEF};
        h.deliver(client, make_binding_request_unknown_attr(txn, 0x001F));

        const auto out = h.drain_one();
        const auto resp = decode_response(to_span(out->bytes));
        CHECK(resp.cls == MsgClass::Error);
        bool found = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrErrorCode) {
                if (const auto* e = std::get_if<ErrorCode>(&a.value)) {
                    CHECK(e->code == 420);
                    found = true;
                }
            }
        }
        CHECK(found);
        bool found_ua = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrUnknownAttributes) {
                if (const auto* ua = std::get_if<UnknownAttrs>(&a.value)) {
                    found_ua = true;
                    REQUIRE(ua->types.size() == 1);
                    CHECK(ua->types[0] == 0x001F);
                }
            }
        }
        CHECK(found_ua);
    }

    TEST_CASE("Unknown method -> 400 Bad Request") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0x12};
        StunMessage m;
        m.method = 0x005;
        m.cls = MsgClass::Request;
        m.txn_id = txn;
        h.deliver(client, encode(m));

        const auto out = h.drain_one();
        const auto resp = decode_response(to_span(out->bytes));
        CHECK(resp.cls == MsgClass::Error);
        bool found = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrErrorCode) {
                if (const auto* e = std::get_if<ErrorCode>(&a.value)) {
                    CHECK(e->code == 400);
                    found = true;
                }
            }
        }
        CHECK(found);
    }

    TEST_CASE("Malformed datagram is silently discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.deliver(client, from_hex("deadbeef"));
        CHECK(!h.agent.poll_write().has_value());
    }
}

TEST_SUITE("StunServerAgent: transaction cache expiry") {
    TEST_CASE("Two different sources colliding on the same txn id get their own response") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0x77};
        const TransportAddress other_client = TransportAddress::ipv4({192, 0, 2, 9}, 9999);

        h.deliver(client, make_binding_request(txn));
        const auto out1 = h.drain_one();
        const auto resp1 = decode_response(to_span(out1->bytes));
        TransportAddress mapped1;
        for (const auto& a : resp1.attrs) {
            if (a.type == kAttrXorMappedAddress) {
                if (const auto* x = std::get_if<XorMappedAddr>(&a.value)) mapped1 = x->addr;
            }
        }
        CHECK(mapped1 == client);

        // A different source using the *same* transaction id must get its own,
        // correctly-addressed response -- not client's cached bytes.
        h.deliver(other_client, make_binding_request(txn));
        const auto out2 = h.drain_one();
        CHECK(out2->to == other_client);
        CHECK(out2->bytes != out1->bytes);
        const auto resp2 = decode_response(to_span(out2->bytes));
        TransportAddress mapped2;
        for (const auto& a : resp2.attrs) {
            if (a.type == kAttrXorMappedAddress) {
                if (const auto* x = std::get_if<XorMappedAddr>(&a.value)) mapped2 = x->addr;
            }
        }
        CHECK(mapped2 == other_client);

        // The original client retransmitting still gets its own cached response.
        h.deliver(client, make_binding_request(txn));
        const auto out3 = h.drain_one();
        CHECK(out3->bytes == out1->bytes);
    }

    TEST_CASE("Cached response expires after 40s") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0x99};
        h.deliver(client, make_binding_request(txn));
        (void)h.drain_one();

        // Advance 40s: cache entry should expire.
        h.advance(std::chrono::seconds(40));
        // Same request again: fresh response (not cached).
        h.deliver(client, make_binding_request(txn));
        const auto out = h.drain_one();
        const auto resp = decode_response(to_span(out->bytes));
        CHECK(resp.cls == MsgClass::Success);
    }
}

TEST_SUITE("StunServerAgent: long-term auth / integrity mirroring") {
    TEST_CASE("Authed request + creds set -> response carries MESSAGE-INTEGRITY") {
        RealTestAccess::set_now(TimePoint{});
        TestCreds creds;
        RealServer agent{&creds};
        TxnId txn{};
        txn[0] = std::byte{0x01};
        const auto req =
            make_authed_binding_request(txn, "alice", "example.org", "secret", "nonce-abc");
        (void)agent.handle_read({client, req});

        auto o = agent.poll_write();
        REQUIRE(o.has_value());
        const auto resp = decode_response(to_span(o->bytes));
        CHECK(resp.cls == MsgClass::Success);
        CHECK(has_integrity(resp));
        // Verify the mirrored integrity with the same ha1 key.
        byoio::crypto::OpenSSLCrypto crypto;
        auto key = long_term_key_md5("alice", "example.org", "secret", crypto);
        auto v = verify_message_integrity(to_span(o->bytes), to_span(key), crypto);
        REQUIRE(v.has_value());
        CHECK(v.value());
    }

    TEST_CASE("Authed request + no creds -> response has no MESSAGE-INTEGRITY") {
        RealTestAccess::set_now(TimePoint{});
        RealServer agent;  // no credential policy
        TxnId txn{};
        txn[0] = std::byte{0x02};
        const auto req =
            make_authed_binding_request(txn, "alice", "example.org", "secret", "nonce-abc");
        (void)agent.handle_read({client, req});

        auto o = agent.poll_write();
        REQUIRE(o.has_value());
        const auto resp = decode_response(to_span(o->bytes));
        CHECK(resp.cls == MsgClass::Success);
        CHECK(!has_integrity(resp));
    }

    TEST_CASE("Unauthed request + creds set -> 401 Unauthenticated with REALM + NONCE") {
        RealTestAccess::set_now(TimePoint{});
        TestCreds creds;
        RealServer agent{&creds};
        TxnId txn{};
        txn[0] = std::byte{0x03};
        (void)agent.handle_read({client, make_binding_request(txn)});

        auto o = agent.poll_write();
        REQUIRE(o.has_value());
        const auto resp = decode_response(to_span(o->bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(!has_integrity(resp));  // no key could be determined -> response can't be signed
        bool found_401 = false, has_realm = false, has_nonce = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrErrorCode) {
                if (const auto* e = std::get_if<ErrorCode>(&a.value)) {
                    CHECK(e->code == 401);
                    found_401 = true;
                }
            } else if (a.type == kAttrRealm) {
                has_realm = true;
            } else if (a.type == kAttrNonce) {
                has_nonce = true;
            }
        }
        CHECK(found_401);
        CHECK(has_realm);
        CHECK(has_nonce);
    }

    TEST_CASE("Authed request with unknown user -> 401 Unauthenticated") {
        RealTestAccess::set_now(TimePoint{});
        TestCreds creds;
        RealServer agent{&creds};
        TxnId txn{};
        txn[0] = std::byte{0x04};
        const auto req =
            make_authed_binding_request(txn, "bob", "example.org", "secret", "nonce-abc");
        (void)agent.handle_read({client, req});

        auto o = agent.poll_write();
        REQUIRE(o.has_value());
        const auto resp = decode_response(to_span(o->bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(!has_integrity(resp));
        bool found_401 = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrErrorCode) {
                if (const auto* e = std::get_if<ErrorCode>(&a.value)) {
                    CHECK(e->code == 401);
                    found_401 = true;
                }
            }
        }
        CHECK(found_401);
    }

    TEST_CASE("Authed request with wrong MESSAGE-INTEGRITY -> 401 Unauthenticated") {
        RealTestAccess::set_now(TimePoint{});
        TestCreds creds;
        RealServer agent{&creds};
        TxnId txn{};
        txn[0] = std::byte{0x05};
        // Signed with the wrong password -> verify_message_integrity fails even
        // though username/realm/nonce are all well-formed and known.
        const auto req =
            make_authed_binding_request(txn, "alice", "example.org", "not-secret", "nonce-abc");
        (void)agent.handle_read({client, req});

        auto o = agent.poll_write();
        REQUIRE(o.has_value());
        const auto resp = decode_response(to_span(o->bytes));
        CHECK(resp.cls == MsgClass::Error);
        bool found_401 = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrErrorCode) {
                if (const auto* e = std::get_if<ErrorCode>(&a.value)) {
                    CHECK(e->code == 401);
                    found_401 = true;
                }
            }
        }
        CHECK(found_401);
    }

    TEST_CASE(
        "SHA256-only authed request -> accepted; response always signed with SHA1 (no "
        "negotiation)") {
        RealTestAccess::set_now(TimePoint{});
        TestCredsSha256 creds;
        RealServer agent{&creds};
        TxnId txn{};
        txn[0] = std::byte{0x07};
        const auto req =
            make_sha256_authed_binding_request(txn, "alice", "example.org", "secret", "nonce-abc");
        (void)agent.handle_read({client, req});

        auto o = agent.poll_write();
        REQUIRE(o.has_value());
        const auto resp = decode_response(to_span(o->bytes));
        CHECK(resp.cls == MsgClass::Success);
        // RFC 8489 §9.2.4's final paragraph: absent PASSWORD-ALGORITHM(S)
        // negotiation (not implemented here), every response signs with
        // MESSAGE-INTEGRITY (SHA1), regardless of which algorithm
        // authenticated the request.
        CHECK(has_integrity(resp));
        CHECK(!has_integrity_sha256(resp));
        byoio::crypto::OpenSSLCrypto crypto;
        auto key = long_term_key_sha256("alice", "example.org", "secret", crypto);
        auto v = verify_message_integrity(to_span(o->bytes), to_span(key), crypto);
        REQUIRE(v.has_value());
        CHECK(v.value());
    }

    TEST_CASE("Dual-integrity (SHA1 + SHA256) authed request -> verified via SHA256, signed SHA1") {
        RealTestAccess::set_now(TimePoint{});
        TestCredsSha256 creds;
        RealServer agent{&creds};
        TxnId txn{};
        txn[0] = std::byte{0x08};
        const auto req =
            make_dual_integrity_binding_request(txn, "alice", "example.org", "secret", "nonce-abc");
        (void)agent.handle_read({client, req});

        auto o = agent.poll_write();
        REQUIRE(o.has_value());
        const auto resp = decode_response(to_span(o->bytes));
        // Accepted (not 401): proves the server actually verified via SHA256
        // rather than failing on a SHA1 check against a SHA256-keyed policy.
        // The response's own algorithm is a separate, unnegotiated decision
        // and is always SHA1 (RFC 8489 §9.2.4's final paragraph).
        CHECK(resp.cls == MsgClass::Success);
        CHECK(has_integrity(resp));
        CHECK(!has_integrity_sha256(resp));
    }

    TEST_CASE("Request with MESSAGE-INTEGRITY but missing REALM/NONCE -> 400 Bad Request") {
        RealTestAccess::set_now(TimePoint{});
        TestCreds creds;
        RealServer agent{&creds};
        TxnId txn{};
        txn[0] = std::byte{0x06};

        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Request;
        m.txn_id = txn;
        m.attrs.push_back({kAttrUsername, TextAttr{"alice:example.org"}});
        // Deliberately no REALM/NONCE.
        Bytes enc = encode(m);
        byoio::crypto::OpenSSLCrypto crypto;
        auto key = long_term_key_md5("alice", "example.org", "secret", crypto);
        (void)add_message_integrity(enc, to_span(key), crypto);
        (void)agent.handle_read({client, enc});

        auto o = agent.poll_write();
        REQUIRE(o.has_value());
        const auto resp = decode_response(to_span(o->bytes));
        CHECK(resp.cls == MsgClass::Error);
        bool found_400 = false;
        for (const auto& a : resp.attrs) {
            if (a.type == kAttrErrorCode) {
                if (const auto* e = std::get_if<ErrorCode>(&a.value)) {
                    CHECK(e->code == 400);
                    found_400 = true;
                }
            }
        }
        CHECK(found_400);
    }
}
