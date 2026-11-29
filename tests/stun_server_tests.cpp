#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <atomic>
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
#include "byoio/stun/client.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/stun/server.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::stun;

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

// Deterministic crypto stub.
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

using Server = StunServerAgent<StubCrypto>;
// Randomness for test-built requests. The suite's StubCrypto yields a
// deterministic sequence, so ids are reproducible and never collide across
// independently built messages.
StubCrypto test_id_crypto{};

// Injectable clock: file-scope time; Harness seeds each instance.
namespace {
TimePoint test_now{};
}
struct TestAccess {
    static void set_now(TimePoint t) { test_now = t; }
};

const TransportAddress client = TransportAddress::ipv4({192, 0, 2, 1}, 32853);

// Drive the sans-IO server: deliver a canned request, drain responses,
// advance the fake clock for cache expiry.
struct Harness {
    Server agent;
    Harness() : agent() { agent.set_now(test_now); }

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
        test_now += d;
        (void)agent.handle_timeout(test_now);
    }
};

// Build a canned Binding request with the given transaction id.
Bytes make_binding_request(TxnId txn) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    m.txn_id = txn;
    return unwrap(encode(m));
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
    return unwrap(encode(m));
}

// Decode an outbound response to verify its shape.
[[maybe_unused]] StunMessage decode_response(ByteSpan bytes) {
    auto r = decode(bytes);
    REQUIRE(r);
    return r.value();
}

template <class Agent>
std::string issued_nonce(Agent& agent, TransportAddress source) {
    const auto id = random_txn_id(test_id_crypto);
    REQUIRE(agent.handle_read({source, make_binding_request(id)}));
    auto out = agent.poll_write();
    REQUIRE(out);
    auto message = decode(to_span(out->bytes));
    REQUIRE(message);
    for (const auto& attribute : message.value().attrs)
        if (attribute.type == kAttrNonce)
            if (const auto* text = std::get_if<TextAttr>(&attribute.value)) return text->s;
    FAIL("server did not issue a nonce");
    return {};
}

// ---- Long-term auth / MESSAGE-INTEGRITY mirroring (real OpenSSLCrypto) ----

using RealServer = StunServerAgent<byoio::crypto::OpenSSLCrypto>;

struct RealTestAccess {
    // Servers have per-instance clocks; construct then set_now(t). Kept for
    // call-shape compatibility: a no-op that documents the migration.
    static void set_now(TimePoint) {}
};

// Credential policy: returns ha1 = MD5("alice:example.org:secret") for alice.
class TestCreds : public CredentialPolicy {
public:
    [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view username,
                                                     std::string_view realm) const override {
        if (username == "alice") {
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
    m.attrs.push_back({kAttrUsername, TextAttr{std::string{username}}});
    m.attrs.push_back({kAttrRealm, TextAttr{std::string{realm}}});
    m.attrs.push_back({kAttrNonce, TextAttr{std::string{nonce}}});
    Bytes enc = unwrap(encode(m));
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
        if (username == "alice") {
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
    m.attrs.push_back({kAttrUsername, TextAttr{std::string{username}}});
    m.attrs.push_back({kAttrRealm, TextAttr{std::string{realm}}});
    m.attrs.push_back({kAttrNonce, TextAttr{std::string{nonce}}});
    Bytes enc = unwrap(encode(m));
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
    m.attrs.push_back({kAttrUsername, TextAttr{std::string{username}}});
    m.attrs.push_back({kAttrRealm, TextAttr{std::string{realm}}});
    m.attrs.push_back({kAttrNonce, TextAttr{std::string{nonce}}});
    Bytes enc = unwrap(encode(m));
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
        h.deliver(client, unwrap(encode(m)));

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
        TestCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        TxnId txn{};
        txn[0] = std::byte{0x01};
        const auto req = make_authed_binding_request(txn, "alice", "example.org", "secret",
                                                     issued_nonce(agent, client));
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
        RealServer agent;  // no credential policy
        agent.set_now(TimePoint{});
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
        TestCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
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
        TestCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        TxnId txn{};
        txn[0] = std::byte{0x04};
        const auto req = make_authed_binding_request(txn, "bob", "example.org", "secret",
                                                     issued_nonce(agent, client));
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
        TestCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        TxnId txn{};
        txn[0] = std::byte{0x05};
        // Signed with the wrong password -> verify_message_integrity fails even
        // though username/realm/nonce are all well-formed and known.
        const auto req = make_authed_binding_request(txn, "alice", "example.org", "not-secret",
                                                     issued_nonce(agent, client));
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
        TestCredsSha256 creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        TxnId txn{};
        txn[0] = std::byte{0x07};
        const auto req = make_sha256_authed_binding_request(txn, "alice", "example.org", "secret",
                                                            issued_nonce(agent, client));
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
        TestCredsSha256 creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        TxnId txn{};
        txn[0] = std::byte{0x08};
        const auto req = make_dual_integrity_binding_request(txn, "alice", "example.org", "secret",
                                                             issued_nonce(agent, client));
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
        TestCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        TxnId txn{};
        txn[0] = std::byte{0x06};

        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Request;
        m.txn_id = txn;
        m.attrs.push_back({kAttrUsername, TextAttr{"alice"}});
        // Deliberately no REALM/NONCE.
        Bytes enc = unwrap(encode(m));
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

TEST_CASE("issued nonces fit the RFC 8489 §14.10 length budget and round-trip") {
    TestCreds creds;
    RealServer agent{&creds};
    agent.set_now(TimePoint{});
    const auto nonce = issued_nonce(agent, client);
    // §14.10: "The NONCE attribute MUST be fewer than 128 characters."
    // Regression: the hex encoding produced 149.
    CHECK(nonce.size() < 128);
    CHECK(nonce.starts_with("byoio1:"));
}

TEST_CASE("long-term server rejects expired, tampered and cross-source nonces") {
    TestCreds creds;
    RealServer agent{&creds};
    agent.set_now(TimePoint{});
    auto nonce = issued_nonce(agent, client);
    TransportAddress source = client;
    SUBCASE("source address changes") {
        source = TransportAddress::ipv4({192, 0, 2, 99}, client.port);
    }
    SUBCASE("source port changes") {
        ++source.port;
    }
    SUBCASE("nonce expires") {
        agent.set_now(TimePoint{} + std::chrono::hours(1));
    }
    SUBCASE("nonce MAC tampered") {
        // Corrupt a mid-nonce character: with base64url the *last* character
        // of a 71-byte body (2-char final group) carries bits the decoder
        // drops, so flipping it is sometimes a no-op -- i.e. flaky. Any
        // character in a full 4-char group always changes real bytes.
        nonce[nonce.size() / 2] = nonce[nonce.size() / 2] == 'A' ? 'B' : 'A';
    }
    SUBCASE("nonce issued by another server") {
        RealServer other{&creds};
        nonce = issued_nonce(other, client);
    }
    auto request = make_authed_binding_request(random_txn_id(test_id_crypto), "alice",
                                               "example.org", "secret", nonce);
    REQUIRE(agent.handle_read({source, request}));
    auto out = agent.poll_write();
    REQUIRE(out);
    const auto response = decode_response(to_span(out->bytes));
    bool stale = false;
    std::string renewed;
    for (const auto& attribute : response.attrs) {
        if (const auto* error = std::get_if<ErrorCode>(&attribute.value))
            stale |= error->code == 438;
        if (attribute.type == kAttrNonce)
            if (const auto* text = std::get_if<TextAttr>(&attribute.value)) renewed = text->s;
    }
    REQUIRE(stale);
    REQUIRE_FALSE(renewed.empty());
    REQUIRE(agent.handle_read(
        {source, make_authed_binding_request(random_txn_id(test_id_crypto), "alice", "example.org",
                                             "secret", renewed)}));
    auto accepted = agent.poll_write();
    REQUIRE(accepted);
    CHECK(decode_response(to_span(accepted->bytes)).cls == MsgClass::Success);
}

TEST_CASE("nonce lifetime also works with a negative injected clock epoch") {
    byoio::crypto::OpenSSLCrypto crypto;
    ServerNonces<byoio::crypto::OpenSSLCrypto> nonces{crypto};  // secret from the provider
    const auto now = TimePoint{} - std::chrono::milliseconds(125);
    const auto token = nonces.issue(client, now, crypto);
    CHECK(nonces.valid(token, client, now, crypto));
    CHECK(nonces.valid(token, client, now + std::chrono::minutes(59), crypto));
    CHECK_FALSE(nonces.valid(token, client, now + std::chrono::hours(1), crypto));
}

TEST_CASE("STUN challenge and key selection use the configured realm") {
    class PermissiveCreds : public CredentialPolicy {
    public:
        std::optional<Bytes> long_term_key(std::string_view user,
                                           std::string_view realm) const override {
            return long_term_key_md5(user, realm, "secret", byoio::crypto::OpenSSLCrypto{});
        }
    } policy;
    RealServer agent(&policy, "configured.realm");
    agent.set_now(TimePoint{});
    auto nonce = issued_nonce(agent, client);
    REQUIRE(agent.handle_read(
        {client, make_authed_binding_request(random_txn_id(test_id_crypto), "alice",
                                             "attacker.realm", "secret", nonce)}));
    auto out = agent.poll_write();
    REQUIRE(out);
    auto response = decode_response(to_span(out->bytes));
    bool challenged = false, configured = false;
    for (const auto& attribute : response.attrs) {
        if (const auto* error = std::get_if<ErrorCode>(&attribute.value))
            challenged |= error->code == 401;
        if (attribute.type == kAttrRealm)
            if (const auto* text = std::get_if<TextAttr>(&attribute.value))
                configured = text->s == "configured.realm";
        CHECK(attribute.type != kAttrMessageIntegrity);
    }
    CHECK(challenged);
    CHECK(configured);
    REQUIRE(agent.handle_read(
        {client, make_authed_binding_request(random_txn_id(test_id_crypto), "alice",
                                             "configured.realm", "secret", nonce)}));
    out = agent.poll_write();
    REQUIRE(out);
    CHECK(decode_response(to_span(out->bytes)).cls == MsgClass::Success);
}

TEST_CASE("long-term Binding performs a real anonymous challenge then authenticates") {
    TestCreds credentials;
    RealServer binding(&credentials);
    using Transaction = StunClientTransaction<byoio::crypto::OpenSSLCrypto>;
    Transaction transaction;

    const auto endpoint = TransportAddress::ipv4({198, 51, 100, 1}, 3478);
    StunClientCmd command;
    command.server = endpoint;
    command.username = "alice";
    command.password = "secret";
    SUBCASE("explicit long-term mode discovers an unknown realm") {
        command.long_term = true;
    }
    SUBCASE("a configured realm also selects long-term mode") {
        command.realm = "example.org";
    }
    REQUIRE(transaction.handle_write(command));
    auto probe = transaction.poll_write();
    REQUIRE(probe);
    auto decoded = decode(to_span(probe->bytes));
    REQUIRE(decoded);
    for (const auto& attribute : decoded.value().attrs) {
        CHECK(attribute.type != kAttrUsername);
        CHECK(attribute.type != kAttrMessageIntegrity);
        CHECK(attribute.type != kAttrRealm);
    }
    // Supplying credentials must not silently accept an unauthenticated success.
    StunMessage unprotected;
    unprotected.method = kMethodBinding;
    unprotected.cls = MsgClass::Success;
    unprotected.txn_id = decoded.value().txn_id;
    unprotected.attrs.push_back({kAttrXorMappedAddress, XorMappedAddr{client}});
    REQUIRE(transaction.handle_read({endpoint, unwrap(encode(unprotected))}));
    CHECK_FALSE(transaction.poll_read());
    REQUIRE(binding.handle_read({client, probe->bytes}));
    auto challenge = binding.poll_write();
    REQUIRE(challenge);
    REQUIRE(transaction.handle_read({endpoint, challenge->bytes}));
    auto authenticated = transaction.poll_write();
    REQUIRE(authenticated);
    REQUIRE(binding.handle_read({client, authenticated->bytes}));
    auto success = binding.poll_write();
    REQUIRE(success);
    REQUIRE(transaction.handle_read({endpoint, success->bytes}));
    auto result = transaction.poll_read();
    REQUIRE(result);
    CHECK(result->kind == StunClientEvent::Kind::Success);
    CHECK(result->srflx == client);
}

TEST_CASE(
    "with credentials, an unsigned request with unknown attributes is challenged (401), not 420") {
    // RFC 8489 §6.3: "Once the authentication checks are done, the STUN
    // agent checks for unknown attributes" -- the 420 scan runs after auth.
    // Regression: the old order handed a free 420 oracle to unsigned
    // requests.
    TestCreds creds;
    RealServer agent{&creds};
    agent.set_now(TimePoint{});
    TxnId txn{};
    txn[0] = std::byte{0xEE};
    REQUIRE(agent.handle_read({client, make_binding_request_unknown_attr(txn, 0x001F)}));
    auto out = agent.poll_write();
    REQUIRE(out);
    auto resp = decode_response(to_span(out->bytes));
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
