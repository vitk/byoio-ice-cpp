#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/null_crypto.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/stun/retx.hpp"
#include "common_support.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::test;

namespace {

// Deterministic crypto stub.
static_assert(byoio::crypto::CryptoProvider<byoio::crypto::NullCrypto>);

using Client = StunClientTransaction<byoio::crypto::NullCrypto>;
static_assert(Protocol<Client, RawDatagram, StunClientCmd, std::monostate>);

// Injectable clock: a file-scope time the Harness seeds each instance
// from (per-instance value clocks since v0.6; no process-wide static).
namespace {
TimePoint test_now{};
}
struct TestAccess {
    static void set_now(TimePoint t) { test_now = t; }
};

const TransportAddress server = TransportAddress::ipv4({198, 51, 100, 1}, 3478);

// Drive the sans-IO client: push a command, drain outbound, deliver a canned
// response, advance the fake clock, drain events.
struct Harness {
    Client tc;
    explicit Harness(StunClientCmd cmd = {}, RetxPolicy rp = kDefaultRetxPolicy)
        : tc(StunClientCmd{}, rp) {
        tc.set_now(test_now);
        // Move `cmd` exactly once: the ctor only stores an (empty) cmd; handle_write
        // sets the real command and sends.  (Moving cmd into the ctor AND into
        // handle_write was a use-after-move, previously masked because
        // TransportAddress's move is trivial.)
        (void)tc.handle_write(std::move(cmd));
    }

    void deliver(Bytes bytes) {
        RawDatagram dg{server, std::move(bytes)};
        (void)tc.handle_read(std::move(dg));
    }

    Outbound drain_one() {
        auto o = tc.poll_write();
        REQUIRE(o.has_value());
        return *o;
    }

    std::optional<StunClientEvent> poll_event() { return tc.poll_event(); }

    void advance(Duration d) {
        test_now += d;
        (void)tc.handle_timeout(test_now);
    }
};

// Build a canned Binding success response with XOR-MAPPED-ADDRESS.
Bytes make_binding_success(TxnId txn, TransportAddress srflx) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorMappedAddress, XorMappedAddr{srflx}});
    return unwrap(encode(m));
}

// Build a canned error response.
Bytes make_error(TxnId txn, std::uint16_t code, std::string reason, std::string realm = {},
                 std::string nonce = {}) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Error;
    m.txn_id = txn;
    m.attrs.push_back({kAttrErrorCode, ErrorCode{code, std::move(reason)}});
    if (!realm.empty()) m.attrs.push_back({kAttrRealm, TextAttr{std::move(realm)}});
    if (!nonce.empty()) m.attrs.push_back({kAttrNonce, TextAttr{std::move(nonce)}});
    return unwrap(encode(m));
}

// Build a canned 300 Try Alternate response.
Bytes make_alternate(TxnId txn, TransportAddress alt) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Error;
    m.txn_id = txn;
    m.attrs.push_back({kAttrErrorCode, ErrorCode{300, "Try Alternate"}});
    m.attrs.push_back({kAttrAlternateServer, MappedAddr{alt}});
    return unwrap(encode(m));
}

StunClientCmd make_cmd(std::optional<std::string> username = {},
                       std::optional<std::string> password = {}, std::string realm = {},
                       bool fingerprint = false) {
    StunClientCmd cmd;
    cmd.server = server;
    cmd.username = std::move(username);
    cmd.password = std::move(password);
    cmd.realm = std::move(realm);
    cmd.fingerprint = fingerprint;
    return cmd;
}

}  // namespace

TEST_SUITE("StunClientTransaction: Binding flow") {
    TEST_CASE("Binding success emits Success with server-reflexive address") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(make_binding_success(txn, srflx));

        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(ev->srflx == srflx);
        CHECK(h.tc.done());
    }

    // RFC 8489 §6.3.3: "For the Binding method, the client checks that the
    // XOR-MAPPED-ADDRESS attribute is present in the response." A success
    // response without one used to be reported as Success with a default
    // address (0.0.0.0:0), which the ICE gatherer then emitted as a
    // server-reflexive candidate.
    TEST_CASE("A Binding success without XOR-MAPPED-ADDRESS fails the transaction") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto out = h.drain_one();
        StunMessage response;
        response.method = kMethodBinding;
        response.cls = MsgClass::Success;
        response.txn_id = stun_txn_of(to_span(out.bytes));
        h.deliver(unwrap(encode(response)));

        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Error);
        CHECK(ev->error.message ==
              std::optional<std::string>{"Binding success without XOR-MAPPED-ADDRESS"});
        CHECK(h.tc.done());
    }

    TEST_CASE("Binding 401 then re-auth success") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd("alice", "secret")};
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        h.deliver(make_error(txn, 401, "Unauthenticated", "example.org", "nonce123"));
        CHECK(!h.poll_event().has_value());  // client re-issues

        const auto out2 = h.drain_one();
        const auto txn2 = stun_txn_of(to_span(out2.bytes));
        CHECK(txn2 != txn);

        // The re-issued request must carry bare USERNAME (RFC 8489 §9.2.2),
        // not `alice:example.org` — the realm is carried separately in REALM.
        {
            auto r = decode(to_span(out2.bytes));
            REQUIRE(r);
            const auto& m = r.value();
            const TextAttr* uname = nullptr;
            bool has_realm = false, has_nonce = false, has_integrity = false;
            for (const auto& a : m.attrs) {
                if (a.type == kAttrUsername) {
                    if (const auto* t = std::get_if<TextAttr>(&a.value)) uname = t;
                } else if (a.type == kAttrRealm) {
                    has_realm = true;
                } else if (a.type == kAttrNonce) {
                    has_nonce = true;
                } else if (a.type == kAttrMessageIntegrity) {
                    has_integrity = true;
                }
            }
            REQUIRE(uname != nullptr);
            CHECK(uname->s == "alice");  // bare, not "alice:example.org"
            CHECK(has_realm);
            CHECK(has_nonce);
            CHECK(has_integrity);
        }

        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(sign(make_binding_success(txn2, srflx)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(ev->srflx == srflx);
    }

    TEST_CASE("Binding 300 Try Alternate surfaces AlternateServer") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        TransportAddress alt = TransportAddress::ipv4({203, 0, 113, 9}, 3478);
        h.deliver(make_alternate(txn, alt));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::AlternateServer);
        CHECK(ev->alternate == alt);
        CHECK(h.tc.done());
    }

    TEST_CASE("Binding error emits Error with code") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        h.deliver(make_error(txn, 500, "Server Error"));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Error);
        CHECK(ev->error_code == 500);
        CHECK(h.tc.done());
    }

    TEST_CASE("Binding timeout gives up and emits Timeout") {
        TestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{make_cmd(), rp};
        h.drain_one();
        h.advance(std::chrono::seconds(11));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Timeout);
        CHECK(h.tc.done());
    }

    // RFC 8489 §9.2.5: "If all the responses received are discarded, then
    // instead of signaling a timeout ... the layer MUST signal that the
    // integrity protection was violated." Regression: this outcome existed
    // only in TurnClient before the shared validator.
    TEST_CASE("a transaction whose every response fails integrity reports the violation") {
        TestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{make_cmd("alice", "secret"), rp};  // short-term: signed request
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));
        // A success response signed with the wrong password.
        auto forged = make_binding_success(txn, TransportAddress::ipv4({192, 0, 2, 1}, 32853));
        byoio::crypto::OpenSSLCrypto crypto;
        REQUIRE(add_message_integrity(forged, to_span(short_term_key("attacker")), crypto));
        h.deliver(std::move(forged));
        CHECK(!h.poll_event().has_value());  // discarded, retransmission continues
        h.advance(std::chrono::seconds(11));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Timeout);
        CHECK(ev->error.category == byoio::core::ErrorCategory::Auth);
        CHECK(ev->error.message.value_or("").find("integrity") != std::string::npos);
    }
}

TEST_SUITE("StunClientTransaction: long-term vs short-term SHA256 responses") {
    TEST_CASE("long-term: a response signed with MESSAGE-INTEGRITY-SHA256 is accepted") {
        // RFC 8489 §9.2.5: for long-term credentials, the response may carry
        // either MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 regardless of
        // which algorithm the request used.
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd("alice", "secret")};
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        h.deliver(make_error(txn, 401, "Unauthenticated", "example.org", "nonce123"));
        CHECK(!h.poll_event().has_value());  // client re-issues

        const auto out2 = h.drain_one();
        const auto txn2 = stun_txn_of(to_span(out2.bytes));

        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(sign_sha256(make_binding_success(txn2, srflx)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(ev->srflx == srflx);
        CHECK(h.tc.done());
    }

    TEST_CASE("short-term: a response switching to MESSAGE-INTEGRITY-SHA256 is discarded") {
        // RFC 8489 §9.1.4: short-term requires the response's algorithm to
        // match what the request used (always MESSAGE-INTEGRITY here);
        // switching algorithms must be discarded, not accepted.
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd("alice", "secret")};  // no realm -> short-term
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(sign_sha256(make_binding_success(txn, srflx)));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.done());

        // A correctly-signed (MESSAGE-INTEGRITY) response still completes it.
        h.deliver(sign(make_binding_success(txn, srflx)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(h.tc.done());
    }
}

TEST_SUITE("StunClientTransaction: SHA256 HMAC uses the MD5-derived key (no negotiation)") {
    // byoio::crypto::NullCrypto's HMAC ignores its key entirely, so the suite above can't
    // distinguish a correctly- from an incorrectly-keyed SHA256 response.
    // These tests use real OpenSSL HMACs to actually exercise key reuse.
    using RealClient = StunClientTransaction<byoio::crypto::OpenSSLCrypto>;

    TEST_CASE("a response signed with HMAC-SHA256 over the MD5 ha1 is accepted") {
        RealClient tc;
        tc.set_now(TimePoint{});
        (void)tc.handle_write(make_cmd("alice", "secret"));
        auto out = tc.poll_write();
        REQUIRE(out.has_value());
        const auto txn = stun_txn_of(to_span(out->bytes));

        tc.handle_read(
            {server, make_error(txn, 401, "Unauthenticated", "example.org", "nonce123")});
        auto out2 = tc.poll_write();
        REQUIRE(out2.has_value());
        const auto txn2 = stun_txn_of(to_span(out2->bytes));

        // RFC 8489 §9.2.2: this challenge lists no password algorithm (its
        // nonce carries no cookie), so none is named and the key is the
        // MD5-derived ha1, whichever integrity attribute carries the MAC -- a
        // real server would sign this response exactly this way.
        byoio::crypto::OpenSSLCrypto crypto;
        auto key = long_term_key_md5("alice", "example.org", "secret", crypto);
        auto resp = make_binding_success(txn2, TransportAddress::ipv4({192, 0, 2, 1}, 32853));
        REQUIRE(add_message_integrity_sha256(resp, to_span(key), crypto));
        tc.handle_read({server, resp});

        auto ev = tc.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(tc.done());
    }

    TEST_CASE("a response signed with HMAC-SHA256 over the wrong key is rejected") {
        RealClient tc;
        tc.set_now(TimePoint{});
        (void)tc.handle_write(make_cmd("alice", "secret"));
        auto out = tc.poll_write();
        REQUIRE(out.has_value());
        const auto txn = stun_txn_of(to_span(out->bytes));

        tc.handle_read(
            {server, make_error(txn, 401, "Unauthenticated", "example.org", "nonce123")});
        auto out2 = tc.poll_write();
        REQUIRE(out2.has_value());
        const auto txn2 = stun_txn_of(to_span(out2->bytes));

        byoio::crypto::OpenSSLCrypto crypto;
        const Bytes wrong_key(16, std::byte{0xAA});
        auto resp = make_binding_success(txn2, TransportAddress::ipv4({192, 0, 2, 1}, 32853));
        REQUIRE(add_message_integrity_sha256(resp, to_span(wrong_key), crypto));
        tc.handle_read({server, resp});

        CHECK(!tc.poll_event().has_value());
        CHECK(!tc.done());
    }
}

TEST_SUITE("StunClientTransaction: retransmission") {
    TEST_CASE("Retransmits the same request at RTO") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto out1 = h.drain_one();
        h.advance(std::chrono::milliseconds(500));
        const auto out2 = h.drain_one();
        CHECK(out1.bytes == out2.bytes);
    }
}

TEST_SUITE("StunClientTransaction: fingerprint") {
    TEST_CASE("FINGERPRINT is added when requested") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd({}, {}, {}, true)};
        const auto out = h.drain_one();
        auto r = decode(to_span(out.bytes));
        REQUIRE(r);
        bool found = false;
        for (const auto& a : r.value().attrs) {
            if (a.type == kAttrFingerprint) found = true;
        }
        CHECK(found);
    }

    // RFC 8489 §6.3: when the extension is used, a response without a valid
    // FINGERPRINT is silently discarded (transaction stays pending).
    // Regression: the client used to never check FINGERPRINT at all.
    TEST_CASE("a response without FINGERPRINT is discarded when the request used it") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd({}, {}, {}, true)};
        const auto out = h.drain_one();
        auto r = decode(to_span(out.bytes));
        REQUIRE(r);
        const auto txn = r.value().txn_id;
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(make_binding_success(txn, srflx));
        CHECK(!h.poll_event().has_value());  // discarded

        auto good = make_binding_success(txn, srflx);
        REQUIRE(add_fingerprint(good, byoio::crypto::NullCrypto{}));
        h.deliver(std::move(good));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(ev->srflx == srflx);
    }

    TEST_CASE("a response with a corrupt FINGERPRINT is discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd({}, {}, {}, true)};
        const auto out = h.drain_one();
        auto r = decode(to_span(out.bytes));
        REQUIRE(r);
        const auto txn = r.value().txn_id;
        auto bad = make_binding_success(txn, TransportAddress::ipv4({192, 0, 2, 1}, 32853));
        REQUIRE(add_fingerprint(bad, byoio::crypto::NullCrypto{}));
        bad[bad.size() - 1] ^= std::byte{0xFF};
        h.deliver(std::move(bad));
        CHECK(!h.poll_event().has_value());
    }
}

TEST_SUITE("StunClientTransaction: short-term credentials") {
    TEST_CASE("Short-term creds add USERNAME + MESSAGE-INTEGRITY (key = password bytes)") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd("alice", "secret")};  // no realm -> short-term
        const auto out = h.drain_one();

        auto r = decode(to_span(out.bytes));
        REQUIRE(r);
        const auto& msg = r.value();

        // USERNAME is the bare name (no ":realm" suffix).
        const TextAttr* uname = nullptr;
        bool has_integrity = false;
        bool has_realm = false;
        for (const auto& a : msg.attrs) {
            if (a.type == kAttrUsername) {
                if (const auto* t = std::get_if<TextAttr>(&a.value)) uname = t;
            } else if (a.type == kAttrMessageIntegrity) {
                has_integrity = true;
            } else if (a.type == kAttrRealm) {
                has_realm = true;
            }
        }
        REQUIRE(uname != nullptr);
        CHECK(uname->s == "alice");
        CHECK(has_integrity);
        CHECK(!has_realm);  // short-term carries no REALM

        // A success response resolves the transaction with the reflexive address.
        const auto txn = msg.txn_id;
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(sign(make_binding_success(txn, srflx)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(ev->srflx == srflx);
        CHECK(h.tc.done());
    }
}

TEST_SUITE("StunClientTransaction: response validation") {
    TEST_CASE("an unsigned success response is discarded once the request was keyed") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd("alice", "secret")};  // short-term: request carries integrity
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        // Deliberately unsigned, unlike the real server's response would be.
        h.deliver(make_binding_success(txn, srflx));

        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.done());

        // The transaction is still alive: a correctly signed response later
        // still completes it normally.
        h.deliver(sign(make_binding_success(txn, srflx)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(h.tc.done());
    }

    // RFC 8489 §9.2.5: "If the response is an error response with an error
    // code of 400 (Bad Request) and does not contain either the
    // MESSAGE-INTEGRITY or MESSAGE-INTEGRITY-SHA256 attribute, then the
    // response MUST be discarded, as if it were never received." The
    // section's note: the 400 "will never reach the application, resulting
    // in a timeout". Taken as a response that failed its integrity check,
    // it was reported as that failure when the transaction gave up.
    TEST_CASE("long-term: an unsigned 400 is discarded, and the transaction ends in a timeout") {
        TestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{make_cmd("alice", "secret"), rp};
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));
        // The challenge is what makes the transaction long-term: the request
        // goes out again, signed.
        h.deliver(make_error(txn, 401, "Unauthenticated", "example.org", "nonce123"));
        CHECK(!h.poll_event().has_value());
        const auto out2 = h.drain_one();
        const auto txn2 = stun_txn_of(to_span(out2.bytes));

        h.deliver(make_error(txn2, 400, "Bad Request"));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.done());
        // As if never received: the request is retransmitted at its RTO.
        h.advance(std::chrono::milliseconds(500));
        const auto again = h.drain_one();
        CHECK(again.bytes == out2.bytes);

        h.advance(std::chrono::seconds(10));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Timeout);
        CHECK(ev->error.category == byoio::core::ErrorCategory::Transaction);
        CHECK(ev->error.message == std::optional<std::string>{"timeout"});
        CHECK(!h.poll_event().has_value());
        CHECK(h.tc.done());
    }

    // A 400 that carries an integrity attribute is judged by that: signed
    // with the request's key, it is the server's own answer and is reported;
    // signed with another key, it fails verification, and a transaction whose
    // every response does so reports the violation (§9.2.5).
    TEST_CASE("long-term: a 400 that carries MESSAGE-INTEGRITY is judged by it") {
        bool own = true;
        SUBCASE("signed with the request's key: Error 400") {}
        SUBCASE("signed with another key: the violation is reported") {
            own = false;
        }
        TestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{make_cmd("alice", "secret"), rp};
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));
        h.deliver(make_error(txn, 401, "Unauthenticated", "example.org", "nonce123"));
        CHECK(!h.poll_event().has_value());
        const auto out2 = h.drain_one();
        const auto txn2 = stun_txn_of(to_span(out2.bytes));

        if (own) {
            h.deliver(sign(make_error(txn2, 400, "Bad Request")));
            const auto ev = h.poll_event();
            REQUIRE(ev.has_value());
            CHECK(ev->kind == StunClientEvent::Kind::Error);
            CHECK(ev->error_code == 400);
            CHECK(!h.poll_event().has_value());
            CHECK(h.tc.done());
        } else {
            auto forged = make_error(txn2, 400, "Bad Request");
            byoio::crypto::OpenSSLCrypto crypto;
            REQUIRE(add_message_integrity(forged, to_span(short_term_key("attacker")), crypto));
            h.deliver(std::move(forged));
            CHECK(!h.poll_event().has_value());
            CHECK(!h.tc.done());
            h.advance(std::chrono::seconds(11));
            const auto ev = h.poll_event();
            REQUIRE(ev.has_value());
            CHECK(ev->kind == StunClientEvent::Kind::Timeout);
            CHECK(ev->error.category == byoio::core::ErrorCategory::Auth);
            CHECK(ev->error.message == std::optional<std::string>{"response integrity violated"});
            CHECK(h.tc.done());
        }
    }

    TEST_CASE("a Request-class datagram echoing our transaction id does not cancel it") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        StunMessage forged;
        forged.method = kMethodBinding;
        forged.cls = MsgClass::Request;
        forged.txn_id = txn;
        h.deliver(unwrap(encode(forged)));

        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.done());

        // Retransmission is unaffected, and a real response still completes it.
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(make_binding_success(txn, srflx));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(h.tc.done());
    }

    TEST_CASE("a wrong-method success response is not accepted for a Binding transaction") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        // Same transaction id, Success class, but method = Allocate (0x3) --
        // must not be mistaken for the Binding transaction's own response.
        StunMessage wrong_method;
        wrong_method.method = kMethodAllocate;
        wrong_method.cls = MsgClass::Success;
        wrong_method.txn_id = txn;
        h.deliver(unwrap(encode(wrong_method)));

        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.done());

        // The transaction is still alive: the real Binding response completes it.
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(make_binding_success(txn, srflx));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(h.tc.done());
    }

    TEST_CASE("a wrong-method error response is not accepted for a Binding transaction") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto out = h.drain_one();
        const auto txn = stun_txn_of(to_span(out.bytes));

        StunMessage wrong_method;
        wrong_method.method = kMethodAllocate;
        wrong_method.cls = MsgClass::Error;
        wrong_method.txn_id = txn;
        wrong_method.attrs.push_back({kAttrErrorCode, ErrorCode{500, "Server Error"}});
        h.deliver(unwrap(encode(wrong_method)));

        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.done());
    }
}

TEST_CASE("default Binding transaction fails at the RFC UDP deadline") {
    TestAccess::set_now(TimePoint{});
    StunClientCmd cmd;
    cmd.server = server;
    Harness h(cmd);
    REQUIRE(h.tc.poll_write());
    for (const int milliseconds : {500, 1500, 3500, 7500, 15500, 31500}) {
        const auto now = TimePoint{} + std::chrono::milliseconds(milliseconds);
        TestAccess::set_now(now);
        h.tc.set_now(now);
        REQUIRE(h.tc.handle_timeout(now));
        CHECK(h.tc.poll_write().has_value());
        CHECK_FALSE(h.poll_event());
    }
    const auto deadline = TimePoint{} + std::chrono::milliseconds(39500);
    REQUIRE(h.tc.poll_timeout());
    CHECK(*h.tc.poll_timeout() == deadline);
    REQUIRE(h.tc.handle_timeout(deadline));
    auto event = h.poll_event();
    REQUIRE(event);
    CHECK(event->kind == StunClientEvent::Kind::Timeout);
    CHECK_FALSE(h.tc.poll_write());
}

TEST_CASE("unchanged credentials on 401 stop retries; fresh 438 challenges are bounded") {
    TestAccess::set_now(TimePoint{});
    Harness h(make_cmd("alice", "secret"));
    auto packet = h.drain_one();
    h.deliver(make_error(stun_txn_of(to_span(packet.bytes)), 401, "Unauthenticated", "example.org",
                         "nonce0"));
    packet = h.drain_one();
    SUBCASE("another 401 changing only nonce fails") {
        h.deliver(make_error(stun_txn_of(to_span(packet.bytes)), 401, "Unauthenticated",
                             "example.org", "nonce1"));
    }
    SUBCASE("438 renewal is allowed but cannot reset retries forever") {
        for (int i = 1; i <= 2; ++i) {
            h.deliver(make_error(stun_txn_of(to_span(packet.bytes)), 438, "Stale Nonce",
                                 "example.org", "nonce" + std::to_string(i)));
            packet = h.drain_one();
        }
        h.deliver(make_error(stun_txn_of(to_span(packet.bytes)), 438, "Stale Nonce", "example.org",
                             "nonce3"));
    }
    CHECK_FALSE(h.tc.poll_write());
    CHECK_FALSE(h.tc.poll_timeout());
    auto error = h.poll_event();
    REQUIRE(error);
    CHECK(error->kind == StunClientEvent::Kind::Error);
    CHECK(error->error.category == ErrorCategory::Auth);
}

// RFC 8489 §9.2.5: "If the response is an error response with an error code
// of 438 (Stale Nonce), the client MUST retry the request, using the new
// NONCE attribute supplied in the 438 (Stale Nonce) response." Section 9.2.4
// has the 438 carry REALM, and nothing has it be the realm the request had: a
// server whose realm changed answers under the new one. The client refused
// that as a repeated challenge, a 438 being retried only with the realm it
// had signed with. It is retried now under the realm the 438 carries, and
// signed under a key derived from that realm -- which NullCrypto's HMAC
// cannot tell from another, so the client here is the real one.
TEST_CASE("a 438 carrying another realm is retried under it, key included") {
    using RealClient = StunClientTransaction<byoio::crypto::OpenSSLCrypto>;
    RealClient tc;
    tc.set_now(TimePoint{});
    (void)tc.handle_write(make_cmd("alice", "secret"));
    auto out = tc.poll_write();
    REQUIRE(out.has_value());
    tc.handle_read({server, make_error(stun_txn_of(to_span(out->bytes)), 401, "Unauthenticated",
                                       "example.org", "nonce123")});
    auto out2 = tc.poll_write();
    REQUIRE(out2.has_value());

    tc.handle_read({server, make_error(stun_txn_of(to_span(out2->bytes)), 438, "Stale Nonce",
                                       "other.example", "nonce456")});
    auto out3 = tc.poll_write();
    REQUIRE(out3.has_value());
    CHECK(!tc.poll_event().has_value());

    // The retry carries the 438's realm and nonce, the username, and an
    // integrity attribute that is the key derived under that realm, and not
    // the one derived under the first realm.
    auto decoded = decode(to_span(out3->bytes));
    REQUIRE(decoded);
    const auto& m = decoded.value();
    CHECK(m.method == kMethodBinding);
    const TextAttr* realm = nullptr;
    const TextAttr* nonce = nullptr;
    const TextAttr* username = nullptr;
    bool has_integrity = false;
    for (const auto& a : m.attrs) {
        if (a.type == kAttrRealm) realm = std::get_if<TextAttr>(&a.value);
        if (a.type == kAttrNonce) nonce = std::get_if<TextAttr>(&a.value);
        if (a.type == kAttrUsername) username = std::get_if<TextAttr>(&a.value);
        if (a.type == kAttrMessageIntegrity) has_integrity = true;
    }
    REQUIRE(realm);
    REQUIRE(nonce);
    REQUIRE(username);
    CHECK(realm->s == "other.example");
    CHECK(nonce->s == "nonce456");
    CHECK(username->s == "alice");
    CHECK(has_integrity);
    byoio::crypto::OpenSSLCrypto crypto;
    auto key_new = long_term_key_md5("alice", "other.example", "secret", crypto);
    auto key_old = long_term_key_md5("alice", "example.org", "secret", crypto);
    auto under_new = verify_message_integrity(to_span(out3->bytes), to_span(key_new), crypto);
    REQUIRE(under_new);
    CHECK(under_new.value());
    auto under_old = verify_message_integrity(to_span(out3->bytes), to_span(key_old), crypto);
    REQUIRE(under_old);
    CHECK(!under_old.value());

    // And the transaction goes on under that key: a response signed with the
    // first realm's is not accepted, and one signed with the new realm's
    // completes it.
    const auto srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
    auto stale = make_binding_success(m.txn_id, srflx);
    REQUIRE(add_message_integrity(stale, to_span(key_old), crypto));
    tc.handle_read({server, stale});
    CHECK(!tc.poll_event().has_value());
    CHECK(!tc.done());
    auto resp = make_binding_success(m.txn_id, srflx);
    REQUIRE(add_message_integrity(resp, to_span(key_new), crypto));
    tc.handle_read({server, resp});
    auto ev = tc.poll_event();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == StunClientEvent::Kind::Success);
    CHECK(ev->srflx == srflx);
    CHECK(tc.done());
}

TEST_CASE("a completed transaction ignores duplicate terminal responses and timers") {
    TestAccess::set_now(TimePoint{});
    Harness h(make_cmd("alice", "secret"));
    auto request = h.drain_one();
    h.deliver(make_error(stun_txn_of(to_span(request.bytes)), 401, "Unauthenticated", "example.org",
                         "nonce0"));
    request = h.drain_one();
    const auto error = make_error(stun_txn_of(to_span(request.bytes)), 401, "Unauthenticated",
                                  "example.org", "nonce1");
    h.deliver(error);
    REQUIRE(h.poll_event());
    h.deliver(error);
    REQUIRE(h.tc.handle_timeout(TimePoint{} + std::chrono::hours(1)));
    CHECK_FALSE(h.poll_event());
    CHECK_FALSE(h.tc.poll_write());
    // An explicit new command starts a fresh operation and budget.
    REQUIRE(h.tc.handle_write(make_cmd("alice", "secret")));
    CHECK(h.tc.poll_write().has_value());
}

TEST_CASE("signed nonce challenges are verified while unsigned renewal remains supported") {
    using RealClient = StunClientTransaction<byoio::crypto::OpenSSLCrypto>;
    RealClient client;
    client.set_now(TimePoint{});
    REQUIRE(client.handle_write(make_cmd("alice", "secret")));
    auto first = client.poll_write();
    REQUIRE(first);
    REQUIRE(client.handle_read({server, make_error(stun_txn_of(to_span(first->bytes)), 401,
                                                   "Unauthenticated", "example.org", "nonce0")}));
    auto signed_request = client.poll_write();
    REQUIRE(signed_request);
    auto response = make_error(stun_txn_of(to_span(signed_request->bytes)), 438, "Stale Nonce",
                               "example.org", "nonce1");
    byoio::crypto::OpenSSLCrypto crypto;
    auto key = long_term_key_md5("alice", "example.org", "secret", crypto);
    bool valid = true;
    SUBCASE("valid integrity on a 438 permits renewal") {}
    SUBCASE("bad integrity on a 438 is discarded") {
        key[0] ^= std::byte{1};
        valid = false;
    }
    REQUIRE(add_message_integrity(response, to_span(key), crypto));
    REQUIRE(client.handle_read({server, response}));
    CHECK(client.poll_write().has_value() == valid);
    CHECK_FALSE(client.poll_event());
    CHECK(client.poll_timeout().has_value());
}

TEST_CASE("438 may retry an opaque nonce value again but remains bounded") {
    TestAccess::set_now(TimePoint{});
    Harness h(make_cmd("alice", "secret"));
    auto packet = h.drain_one();
    h.deliver(make_error(stun_txn_of(to_span(packet.bytes)), 401, "Unauthenticated", "example.org",
                         "same-nonce"));
    packet = h.drain_one();
    for (int i = 0; i < 2; ++i) {
        h.deliver(make_error(stun_txn_of(to_span(packet.bytes)), 438, "Stale Nonce", "example.org",
                             "same-nonce"));
        packet = h.drain_one();
    }
    h.deliver(make_error(stun_txn_of(to_span(packet.bytes)), 438, "Stale Nonce", "example.org",
                         "same-nonce"));
    auto result = h.poll_event();
    REQUIRE(result);
    CHECK(result->error.category == ErrorCategory::Auth);
    CHECK_FALSE(h.tc.poll_write());
}

namespace {

// An unknown comprehension-required attribute: 0x7FFE is in the range every
// reader has to understand, and nothing defines it.
constexpr std::uint16_t kUnknownRequired = 0x7FFE;

// The message again, with that attribute added.
Bytes with_unknown_required(Bytes bytes) {
    auto msg = decode(to_span(bytes));
    REQUIRE(msg);
    msg.value().attrs.push_back({kUnknownRequired, AttrValue{RawAttr{Bytes{std::byte{0x01}}}}});
    return unwrap(encode(msg.value()));
}

}  // namespace

// RFC 8489 §6.3.3 has a success response with an unknown comprehension-required
// attribute discarded, "and the transaction is considered to have failed";
// §6.3.4 an error response with one. Both used to be taken as what they said.
TEST_SUITE("StunClientTransaction: a response with an unknown comprehension-required attribute") {
    TEST_CASE(
        "A success carrying one is discarded, and the transaction goes on to a good response") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto txn = stun_txn_of(to_span(h.drain_one().bytes));
        const auto srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);

        h.deliver(with_unknown_required(make_binding_success(txn, srflx)));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.done());

        // Nothing usable came, so at RTO the request is sent again.
        h.advance(std::chrono::milliseconds(500));
        CHECK(h.tc.poll_write().has_value());

        h.deliver(make_binding_success(txn, srflx));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(ev->srflx == srflx);
        CHECK(h.tc.done());
    }

    TEST_CASE("An error response carrying one is discarded the same way") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto txn = stun_txn_of(to_span(h.drain_one().bytes));
        const auto srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);

        h.deliver(with_unknown_required(make_error(txn, 400, "Bad Request")));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.done());

        h.advance(std::chrono::milliseconds(500));
        CHECK(h.tc.poll_write().has_value());

        h.deliver(make_binding_success(txn, srflx));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(ev->srflx == srflx);
    }

    // With nothing better, the transaction fails where one with no usable
    // response fails: at give-up, by a plain timeout. Not by the integrity
    // violation of §9.2.5, which is for a response that failed its check.
    TEST_CASE("With every response carrying one, the transaction fails at give-up by a timeout") {
        TestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{make_cmd(), rp};
        const auto txn = stun_txn_of(to_span(h.drain_one().bytes));
        const auto srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        const auto bad = with_unknown_required(make_binding_success(txn, srflx));

        h.deliver(bad);
        int answered = 0;
        // Each retransmission (at 0.5, 1.5, 3.5 and 7.5 s) is answered the same
        // way, and nothing is said of any of them.
        for (int i = 0; i < 20 && !h.tc.done(); ++i) {
            h.advance(std::chrono::milliseconds(500));
            if (h.tc.done()) break;  // the give-up: its event is looked at below
            CHECK(!h.poll_event().has_value());
            if (h.tc.poll_write().has_value()) {
                h.deliver(bad);
                ++answered;
            }
        }
        CHECK(answered == 4);
        REQUIRE(h.tc.done());
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Timeout);
        CHECK(ev->error.category == ErrorCategory::Transaction);
        CHECK(ev->error.message == std::optional<std::string>{"timeout"});
    }
}

// RFC 8489 §6.3.3 has the client check the family of the mapped address, and
// an unsupported one is to be ignored: the decoder leaves it out of the
// response. So it is a success without a mapped address, and the transaction
// fails at once, said by its cause. Until it was so, the message did not
// decode, was dropped as unreadable, and a transaction answered so went on
// retransmitting to a timeout.
TEST_SUITE("StunClientTransaction: a mapped address of an unsupported family") {
    TEST_CASE("A success carrying one fails the transaction at once, and says so") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto txn = stun_txn_of(to_span(h.drain_one().bytes));
        const auto srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        const auto good = make_binding_success(txn, srflx);
        // 0x04 is defined by no RFC.
        constexpr std::uint8_t kNoFamily = 0x04;

        // What the message is: a success with no attribute a decoder reads as
        // an address. The control: as the fixture built it, it decodes with its
        // mapped address.
        const auto odd = with_address_family(good, kAttrXorMappedAddress, kNoFamily);
        const auto decoded = decode(to_span(odd));
        REQUIRE(decoded);
        CHECK(decoded.value().cls == MsgClass::Success);
        CHECK(decoded.value().attrs.empty());
        const auto plain = decode(to_span(good));
        REQUIRE(plain);
        CHECK(plain.value().attrs.size() == 1);

        h.deliver(odd);
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Error);
        CHECK(ev->error.category == ErrorCategory::Parse);
        CHECK(ev->error.code == 0);
        CHECK(ev->error.message ==
              std::optional<std::string>{"Binding success whose XOR-MAPPED-ADDRESS names an "
                                         "unsupported address family"});
        // At once, and nothing waited for since: no request is sent again, no
        // wake-up is armed, nothing more is said.
        CHECK(h.tc.done());
        CHECK(!h.tc.poll_timeout().has_value());
        h.advance(std::chrono::milliseconds(500));
        h.advance(std::chrono::seconds(40));
        CHECK(!h.tc.poll_write().has_value());
        CHECK(!h.tc.poll_timeout().has_value());
        CHECK(!h.poll_event().has_value());
    }

    // RFC 8489 §6.3.4 has a client look to an alternate server of a 300; one
    // of a family no reader reads is ignored, and the 300 is reported as one
    // that names none.
    TEST_CASE("A 300 whose ALTERNATE-SERVER names one is reported with no alternate") {
        const auto alt = TransportAddress::ipv4({192, 0, 2, 1}, 3478);

        // The control: as the fixture built it, the 300 names the alternate.
        TestAccess::set_now(TimePoint{});
        Harness plain{make_cmd()};
        const auto first = stun_txn_of(to_span(plain.drain_one().bytes));
        plain.deliver(make_alternate(first, alt));
        const auto with = plain.poll_event();
        REQUIRE(with.has_value());
        CHECK(with->kind == StunClientEvent::Kind::AlternateServer);
        CHECK(with->alternate == alt);

        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto txn = stun_txn_of(to_span(h.drain_one().bytes));
        h.deliver(with_address_family(make_alternate(txn, alt), kAttrAlternateServer, 0x04));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Error);
        CHECK(ev->error_code == 300);
        CHECK(ev->error.category == ErrorCategory::Transaction);
        CHECK(ev->error.message == std::optional<std::string>{"STUN error"});
        CHECK(h.tc.done());
    }
}

// A response that does not decode -- here one whose mapped address is cut
// short -- is dropped as unreadable: nothing is said, the request is sent
// again, and a good response then succeeds; and a transaction answered with
// nothing that decodes fails at give-up, by a plain timeout. (Until the
// decoders came to ignore a mapped address of a family no reader reads, that
// was the shape of these two cases.)
TEST_SUITE("StunClientTransaction: a response that does not decode") {
    TEST_CASE("It is dropped, and the transaction goes on to a good response") {
        TestAccess::set_now(TimePoint{});
        Harness h{make_cmd()};
        const auto txn = stun_txn_of(to_span(h.drain_one().bytes));
        const auto srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        const auto good = make_binding_success(txn, srflx);

        // What the message is: one that does not decode, its mapped address
        // cut to four bytes of a value where eight are due.
        const auto odd = with_value_cut(good, kAttrXorMappedAddress, 4);
        const auto refused = decode(to_span(odd));
        REQUIRE(!refused);
        CHECK(refused.error().category == ErrorCategory::Buffer);
        CHECK(refused.error().message == std::optional<std::string>{"cursor read overrun"});

        h.deliver(odd);
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.done());

        // Nothing usable came, so at RTO the request is sent again.
        h.advance(std::chrono::milliseconds(500));
        CHECK(h.tc.poll_write().has_value());

        h.deliver(good);
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Success);
        CHECK(ev->srflx == srflx);
        CHECK(h.tc.done());
    }

    // With nothing better, the transaction fails where one with no usable
    // response fails: at give-up, by a plain timeout.
    TEST_CASE("With every response like it, the transaction fails at give-up by a timeout") {
        TestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{make_cmd(), rp};
        const auto txn = stun_txn_of(to_span(h.drain_one().bytes));
        const auto odd =
            with_value_cut(make_binding_success(txn, TransportAddress::ipv4({192, 0, 2, 1}, 32853)),
                           kAttrXorMappedAddress, 4);

        h.deliver(odd);
        int answered = 0;
        // Each retransmission (at 0.5, 1.5, 3.5 and 7.5 s) is answered the same
        // way, and nothing is said of any of them.
        for (int i = 0; i < 20 && !h.tc.done(); ++i) {
            h.advance(std::chrono::milliseconds(500));
            if (h.tc.done()) break;  // the give-up: its event is looked at below
            CHECK(!h.poll_event().has_value());
            if (h.tc.poll_write().has_value()) {
                h.deliver(odd);
                ++answered;
            }
        }
        CHECK(answered == 4);
        REQUIRE(h.tc.done());
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == StunClientEvent::Kind::Timeout);
        CHECK(ev->error.category == ErrorCategory::Transaction);
        CHECK(ev->error.message == std::optional<std::string>{"timeout"});
    }
}
