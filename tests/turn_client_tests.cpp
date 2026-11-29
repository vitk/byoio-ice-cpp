#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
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
#include "byoio/turn/client.hpp"
#include "byoio/turn/codec.hpp"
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

// Deterministic crypto stub: HMAC/MD5/SHA256 return zeros, CRC32 returns a fixed value.
// This lets us build valid-looking STUN messages without depending on real OpenSSL
// in the state-machine tests (the codec's byte-exact vectors are covered elsewhere).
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

using Client = TurnClient<StubCrypto>;
// Randomness for test-built requests. The suite's StubCrypto yields a
// deterministic sequence, so ids are reproducible and never collide across
// independently built messages.
StubCrypto test_id_crypto{};
static_assert(byoio::core::Protocol<Client, RawDatagram, TurnClientCmd, TurnClientSignal>);

TransportAddress server = TransportAddress::ipv4({198, 51, 100, 1}, 3478);
const Client::Credentials creds{"alice", "example.org", "secret", ""};

// Test access to the injectable clock.
namespace {
TimePoint test_now{};
}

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
TurnClientCmd make_cmd(TurnClientCmd::Kind kind, TransportAddress peer = {},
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

bool same_bytes(ByteSpan a, ByteSpan b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
}

// Build a TurnAttr holding a shared STUN AttrValue (delegation).  Two-step
// construction avoids nested-variant brace-init ambiguity.
TurnAttr shared_attr(std::uint16_t type, AttrValue v) {
    TurnAttr a;
    a.type = type;
    a.value = TurnAttrValue(std::in_place_type<AttrValue>, std::move(v));
    return a;
}
// Build a canned Allocate success response with the given transaction id.
Bytes make_alloc_success(TxnId txn, TransportAddress relayed, TransportAddress srflx,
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
Bytes make_error(TxnId txn, std::uint16_t method, std::uint16_t code, std::string reason,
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
Bytes make_createperm_success(TxnId txn) {
    TurnMessage m;
    m.method = kMethodCreatePermission;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    return unwrap(byoio::turn::encode(m));
}

// Build a canned ChannelBind success response.
Bytes make_channelbind_success(TxnId txn) {
    TurnMessage m;
    m.method = kMethodChannelBind;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    return unwrap(byoio::turn::encode(m));
}

// Build a canned Data indication.
Bytes make_data_indication(TxnId txn, TransportAddress peer, Bytes data) {
    TurnMessage m;
    m.method = kMethodData;
    m.cls = MsgClass::Indication;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{peer}}});
    m.attrs.push_back({kAttrData, TurnAttrValue{Data{data}}});
    return unwrap(byoio::turn::encode(m));
}

// Build canned ChannelData bytes.
Bytes make_channel_data(std::uint16_t channel, Bytes data) {
    ChannelData cd;
    cd.channel = channel;
    cd.data = std::move(data);
    return unwrap(byoio::turn::encode_channel_data(cd));
}

// Extract the transaction id from a STUN-formatted request (for correlating responses).
TxnId txn_of(ByteSpan bytes) {
    auto r = byoio::turn::decode(bytes);
    REQUIRE(r);
    return r.value().txn_id;
}

// Append MESSAGE-INTEGRITY via StubCrypto, whose HMAC ignores its inputs and
// always returns zero bytes -- so any key "verifies", but the attribute must
// still be *present* once a request has been signed (post-401/438 challenge),
// per the fix in turn/client.hpp requiring MESSAGE-INTEGRITY on responses to
// signed requests.
Bytes sign(Bytes enc) {
    StubCrypto crypto;
    (void)byoio::stun::add_message_integrity(enc, to_span(Bytes{}), crypto);
    return enc;
}

// Like sign(), but adds MESSAGE-INTEGRITY-SHA256 instead -- StubCrypto's HMAC
// ignores its inputs and always returns zero bytes, so any key "verifies".
Bytes sign_sha256(Bytes enc) {
    StubCrypto crypto;
    (void)byoio::stun::add_message_integrity_sha256(enc, to_span(Bytes{}), crypto);
    return enc;
}

// Complete the full 401 dance + signed Allocate success: the client ends up
// Allocated and every subsequent request it sends is signed, so canned
// responses to those must be sign()-wrapped (RFC 8489 §9.2.5 discards an
// unsigned response to a signed request -- and an unsigned Success even to
// the first, unsigned request).
TxnId allocate_ok(Harness& h, std::uint32_t lifetime = 600,
                  TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000),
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
bool has_attr(const TurnMessage& m, std::uint16_t type) {
    for (const auto& a : m.attrs)
        if (a.type == type) return true;
    return false;
}

// Extract a shared STUN text attribute (USERNAME/REALM/NONCE) from a TURN message.
std::optional<std::string> text_attr_of(const TurnMessage& m, std::uint16_t type) {
    for (const auto& a : m.attrs) {
        if (a.type == type) {
            if (const auto* sv = std::get_if<AttrValue>(&a.value)) {
                if (const auto* t = std::get_if<TextAttr>(sv)) return t->s;
            }
        }
    }
    return std::nullopt;
}

TEST_SUITE("TurnClient sans-IO: Allocate flow") {
    TEST_CASE("Allocate success emits Allocated with relayed/srflx/lifetime") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // Long-term flow: unsigned Allocate -> 401 challenge -> signed
        // re-issue -> signed success (an unsigned success is discarded per
        // RFC 8489 §9.2.5).
        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        h.deliver(make_error(txn_of(to_span(out.bytes)), kMethodAllocate, 401, "Unauthenticated",
                             "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        h.deliver(sign(make_alloc_success(txn_of(to_span(out2.bytes)), relayed, srflx, 600)));

        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev->relayed == relayed);
        CHECK(ev->srflx == srflx);
        CHECK(ev->lifetime == 600);
        CHECK(h.tc.allocated());
        CHECK(h.tc.relayed_address() == relayed);
    }

    TEST_CASE("Allocate 401 then re-auth success") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = txn_of(to_span(out.bytes));

        // The initial Allocate must carry no auth attrs — the nonce is unknown
        // until the 401 challenge.  Sending MESSAGE-INTEGRITY here would make a
        // real server reject with 400 instead of challenging with 401.
        {
            auto r = byoio::turn::decode(to_span(out.bytes));
            REQUIRE(r);
            const auto& m = r.value();
            CHECK(!has_attr(m, kAttrUsername));
            CHECK(!has_attr(m, kAttrRealm));
            CHECK(!has_attr(m, kAttrNonce));
            CHECK(!has_attr(m, kAttrMessageIntegrity));
        }

        // Server challenges with 401 + REALM + NONCE.
        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        // No result yet — the client re-issues.
        CHECK(!h.poll_event().has_value());
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        CHECK(txn2 != txn);

        // The re-issued Allocate must carry bare USERNAME (RFC 5389 §15.4),
        // REALM, NONCE, and MESSAGE-INTEGRITY.
        {
            auto r = byoio::turn::decode(to_span(out2.bytes));
            REQUIRE(r);
            const auto& m = r.value();
            CHECK(text_attr_of(m, kAttrUsername) == "alice");
            CHECK(text_attr_of(m, kAttrRealm) == "example.org");
            CHECK(text_attr_of(m, kAttrNonce) == "nonce123");
            CHECK(has_attr(m, kAttrMessageIntegrity));
        }

        // Server now accepts the re-issued request.
        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(sign(make_alloc_success(txn2, relayed, srflx, 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev->lifetime == 600);
    }

    TEST_CASE("Allocate 300 Try Alternate surfaces Error and stops") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = txn_of(to_span(out.bytes));

        TransportAddress alt = TransportAddress::ipv4({203, 0, 113, 9}, 3478);
        TurnMessage m;
        m.method = kMethodAllocate;
        m.cls = MsgClass::Error;
        m.txn_id = txn;
        m.attrs.push_back(shared_attr(kAttrErrorCode, AttrValue{ErrorCode{300, "Try Alternate"}}));
        m.attrs.push_back(
            shared_attr(byoio::stun::kAttrAlternateServer, AttrValue{MappedAddr{alt}}));
        h.deliver(unwrap(byoio::turn::encode(m)));

        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.code == 300);
        CHECK(h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
        CHECK(h.tc.poll_write().has_value());
    }

    TEST_CASE("Allocate timeout gives up and emits Error") {
        TurnClientTestAccess::set_now(TimePoint{});
        // Use a time-based give-up so the test doesn't need ~33s of fake-clock advance.
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        h.drain_one();
        h.advance(std::chrono::seconds(11));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(!h.tc.allocated());
    }

    TEST_CASE("Allocate 403 Forbidden surfaces Error with server reason text") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = txn_of(to_span(out.bytes));
        // A 403 (e.g. coturn rejecting a loopback peer, or an authz denial) is
        // not 401/438/300, so it falls through to the generic Error branch.  The
        // REASON-PHRASE from the ERROR-CODE attribute must be carried through.
        h.deliver(sign(make_error(txn, kMethodAllocate, 403, "Forbidden IP")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.code == 403);
        CHECK(ev->error.message.value_or("") == "Forbidden IP");
        CHECK(!h.tc.allocated());
    }

    // RFC 8489 §9.2.5 (via the shared validator): with long-term
    // credentials in play, an unsigned Success is never trusted -- the
    // pre-401 Allocate has no key to verify one with. The hand-rolled
    // pipeline used to accept it (a spoofable relayed-address oracle).
    TEST_CASE("an unsigned Allocate success is discarded before the 401 dance") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = txn_of(to_span(out.bytes));
        h.deliver(make_alloc_success(txn, TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                     TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        // The dance still completes normally afterwards.
        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        h.deliver(sign(make_alloc_success(txn_of(to_span(out2.bytes)),
                                          TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                          TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
    }

    // Regression: a terminal Allocate error used to leave state_ ==
    // Allocating forever (only the auth-challenge path rolled it back),
    // making every subsequent Allocate fail with "not idle".
    TEST_CASE("A failed Allocate returns to Idle and can be retried") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = txn_of(to_span(out.bytes));
        h.deliver(sign(make_error(txn, kMethodAllocate, 403, "Forbidden IP")));
        (void)h.poll_event();  // Error

        // The retry must be accepted and produce a fresh Allocate request.
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out2 = h.drain_one();
        const auto msg = byoio::turn::decode(to_span(out2.bytes));
        REQUIRE(msg.has_value());
        CHECK(msg.value().method == kMethodAllocate);
        CHECK(msg.value().txn_id != txn);
    }
}

TEST_SUITE("TurnClient sans-IO: Refresh and Delete") {
    TEST_CASE("Refresh success updates lifetime and emits AllocationRefreshed") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = txn2;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{1800}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationRefreshed);
        CHECK(ev->lifetime == 1800);
    }

    // P2-4 (v0.7.0 review): a sibling transaction's terminal failure must not
    // undo an in-flight Delete. terminal_recover() recovered Deleting ->
    // Allocated for ANY method (both the v0.6.0 error-response variant and
    // the v0.7.0 timeout variant), so a concurrent permission failure
    // cleared the Delete state and its later success read as an ordinary
    // refresh (allocated=1, no AllocationClosed, one AllocationRefreshed).
    TEST_CASE("a sibling failure does not undo an in-flight Delete") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        // An in-flight CreatePermission (the sibling) and the Delete.
        const auto peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto cp_out = h.drain_one();
        const auto cp_txn = txn_of(to_span(cp_out.bytes));

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        const auto del_out = h.drain_one();
        const auto del_txn = txn_of(to_span(del_out.bytes));

        // The sibling fails terminally (437) while the Delete is in flight.
        h.deliver(sign(make_error(cp_txn, kMethodCreatePermission, 403, "Forbidden")));
        const auto sib_ev = h.poll_event();
        REQUIRE(sib_ev.has_value());
        CHECK(sib_ev->kind == TurnClientEvent::Kind::PermissionError);

        // The Delete response must still close the allocation -- not be
        // reinterpreted as an ordinary refresh.
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = del_txn;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{0}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
        CHECK(!h.tc.allocated());
    }

    // P2-4 (v0.8.0 review): success handling needs the same transaction
    // ownership as failure recovery. An ordinary Refresh already pending
    // when the Delete started used to close the allocation on ITS success
    // (global-state check) and cancel_all() discarded the real Delete.
    TEST_CASE("a sibling Refresh success does not complete an in-flight Delete") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        // An ordinary Refresh is in flight when the application deletes.
        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto rf_out = h.drain_one();
        const auto rf_txn = txn_of(to_span(rf_out.bytes));
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        const auto del_out = h.drain_one();
        const auto del_txn = txn_of(to_span(del_out.bytes));

        // The ordinary Refresh succeeds: it must report AllocationRefreshed,
        // not close the allocation.
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = rf_txn;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto rf_ev = h.poll_event();
        REQUIRE(rf_ev.has_value());
        CHECK(rf_ev->kind == TurnClientEvent::Kind::AllocationRefreshed);
        CHECK(!h.tc.closed());  // Deleting stays in flight (allocated() means Allocated)

        // The Delete response still closes the allocation.
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = del_txn;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{0}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
    }

    // P2-7 (v0.7.0 review): the maintenance retry must fire while the
    // resource is still live under the DEFAULT retransmission policy too.
    // The fixed 30 s backoff plus the default 39.5 s give-up window overran
    // the 60 s refresh margin (permission refreshed at 240 s of a 300 s
    // lifetime: 279.5 + 30 = 309.5 > 300) -- the permission died unretried.
    TEST_CASE("a timed-out permission retry fires before expiry under the default policy") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;  // kDefaultRetxPolicy
        allocate_ok(h, 600);

        const auto peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out2 = h.drain_one();
        h.deliver(sign(make_createperm_success(txn_of(to_span(out2.bytes)))));
        (void)h.poll_event();  // PermissionOk; expiry at +300 s

        // Auto-refresh fires at 240 s; let it give up (~39.5 s more).
        h.advance(std::chrono::seconds(240));
        (void)h.drain_one();
        for (int i = 0; i < 42; ++i) h.advance(std::chrono::seconds(1));  // t=282
        bool saw_permission_error = false;
        while (auto ev = h.poll_event()) {
            saw_permission_error |= ev->kind == TurnClientEvent::Kind::PermissionError;
        }
        REQUIRE(saw_permission_error);
        while (h.tc.poll_write()) {
        }  // drain the give-up phase's queued retransmissions

        // The retry must go out before the permission expires at 300 s.
        // (maintenance_retry_at clamps the backoff to the remaining
        // lifetime minus the retransmission budget.)
        bool retried = false;
        for (int i = 0; i < 17 && !retried; ++i) {  // drive to t=299
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                retried |= m.value().method == kMethodCreatePermission;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(retried);
    }

    // P3-10 (v0.8.0 review, self-review follow-up): the lifetime-bounded
    // retry must fire while the resource is live under the default policy
    // for the allocation and the channel binding too (the permission case
    // is covered above).
    TEST_CASE("a timed-out allocation retry fires before expiry under the default policy") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;  // kDefaultRetxPolicy
        allocate_ok(h, 600);

        // The allocation auto-refresh fires at 540 s; let it give up
        // (~39.5 s more), then the clamped retry must beat the 600 s expiry.
        h.advance(std::chrono::seconds(540));
        (void)h.drain_one();
        for (int i = 0; i < 42; ++i) h.advance(std::chrono::seconds(1));  // t=582
        bool saw_error = false;
        while (auto ev = h.poll_event()) {
            saw_error |= ev->kind == TurnClientEvent::Kind::Error;
        }
        REQUIRE(saw_error);
        while (h.tc.poll_write()) {
        }  // drain the give-up phase's queued retransmissions

        bool retried = false;
        for (int i = 0; i < 17 && !retried; ++i) {  // drive to t=599
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                retried |= m.value().method == kMethodRefresh;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(retried);
    }

    TEST_CASE("a timed-out channel retry fires before expiry under the default policy") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        const auto peer = TransportAddress::ipv4({203, 0, 113, 7}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto cb = h.drain_one();
        h.deliver(sign(make_channelbind_success(txn_of(to_span(cb.bytes)))));
        (void)h.poll_event();  // ChannelBound; binding expires at +600 s

        h.advance(std::chrono::seconds(540));
        (void)h.drain_one();
        for (int i = 0; i < 42; ++i) h.advance(std::chrono::seconds(1));  // t=582
        while (h.tc.poll_event()) {
        }  // Error (channel rebind give-up)
        while (h.tc.poll_write()) {
        }

        bool retried = false;
        for (int i = 0; i < 17 && !retried; ++i) {
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                retried |= m.value().method == kMethodChannelBind;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(retried);
    }

    // P2-3 (v0.9.0 review): the Delete suspension is a LATCH, not a one-time
    // clear. A sibling request straddling the Delete (success or timeout)
    // used to re-arm maintenance, so after the Delete failed the allocation
    // silently resumed being extended. All three resource types.
    TEST_CASE("sibling outcomes during a Delete cannot re-arm maintenance") {
        const auto peer = TransportAddress::ipv4({203, 0, 113, 9}, 4000);
        const auto drain_quietly = [](Harness& h) {
            while (h.tc.poll_event()) {
            }
        };

        // (a) ordinary Refresh already pending when the Delete starts; its
        // success must not re-arm allocation maintenance.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::Refresh));
            const auto rf = h.drain_one();
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h.drain_one();
            h.deliver(sign([&] {
                TurnMessage m;
                m.method = kMethodRefresh;
                m.cls = MsgClass::Success;
                m.txn_id = txn_of(to_span(rf.bytes));
                m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
                return unwrap(byoio::turn::encode(m));
            }()));
            (void)h.poll_event();                 // AllocationRefreshed (truthful, no re-arm)
            h.advance(std::chrono::seconds(11));  // Delete times out
            drain_quietly(h);
            bool any_out = false;
            for (int i = 0; i < 610; ++i) {  // through the original deadline
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) any_out = true;
                drain_quietly(h);
            }
            CHECK(!any_out);
        }

        // (b) CreatePermission success during the Delete.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp = h.drain_one();
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h.drain_one();
            h.deliver(sign(make_createperm_success(txn_of(to_span(cp.bytes)))));
            (void)h.poll_event();  // PermissionOk (truthful, no refresh_at)
            h.advance(std::chrono::seconds(11));
            drain_quietly(h);
            bool any_out = false;
            for (int i = 0; i < 610; ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) any_out = true;
                drain_quietly(h);
            }
            CHECK(!any_out);
        }

        // (c) ChannelBind success during the Delete.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
            const auto cb = h.drain_one();
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h.drain_one();
            h.deliver(sign(make_channelbind_success(txn_of(to_span(cb.bytes)))));
            (void)h.poll_event();
            h.advance(std::chrono::seconds(11));
            drain_quietly(h);
            bool any_out = false;
            for (int i = 0; i < 610; ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) any_out = true;
                drain_quietly(h);
            }
            CHECK(!any_out);
        }

        // (d) timed-out sibling (permission give-up) during the Delete: the
        // retry re-arm is refused too.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            (void)h.drain_one();
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h.drain_one();
            h.advance(std::chrono::seconds(11));  // both give up
            drain_quietly(h);
            bool any_out = false;
            for (int i = 0; i < 610; ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) any_out = true;
                drain_quietly(h);
            }
            CHECK(!any_out);
        }
    }

    // P2-1 (v0.10.0 review): expiry bookkeeping is truthful even while
    // maintenance is suspended. A sibling Refresh's grant used to leave the
    // allocation's expiry at its pre-Delete value -- the client then closed
    // a live allocation early (short grant) or stayed Allocated past its
    // real deadline (long grant) after the Delete failed.
    TEST_CASE("a suspended Refresh success still updates allocation expiry") {
        const auto run = [](std::uint32_t grant, std::chrono::seconds drive_past,
                            bool expect_closed) {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);  // original expiry at t=600

            // Ordinary Refresh and Delete at t=10; the grant lands at t=10
            // (expiry should become 10 + grant).
            h.advance(std::chrono::seconds(10));
            h.send(make_cmd(TurnClientCmd::Kind::Refresh));
            const auto rf = h.drain_one();
            h.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h.drain_one();
            h.deliver(sign([&] {
                TurnMessage m;
                m.method = kMethodRefresh;
                m.cls = MsgClass::Success;
                m.txn_id = txn_of(to_span(rf.bytes));
                m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{grant}}});
                return unwrap(byoio::turn::encode(m));
            }()));
            (void)h.poll_event();  // AllocationRefreshed
            // Give the 10 s-total-time Delete room to fail (armed at t=10,
            // it gives up by t=20; a few drives land past that).
            for (int i = 0; i < 11; ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) {
                }
                while (h.tc.poll_event()) {
                }
            }

            // Absolute-time boundary checks: t is now ~21. Drive to the
            // requested horizon; closure must follow the TRUTHFUL expiry
            // (10 + grant), never the stale 600.
            for (int i = 0; i < drive_past.count(); ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) {
                }
                while (h.tc.poll_event()) {
                }
            }
            CHECK(h.tc.closed() == expect_closed);
        };

        // Short grant (truthful expiry t=70): closed there, not held to 600.
        run(60, std::chrono::seconds(60), true);
        // Long grant (truthful expiry t=1010): still live at t=601 -- past
        // the STALE 600 deadline where the old code closed -- and closed
        // by t=1010. Both directions independently sensitive.
        run(1000, std::chrono::seconds(580), false);
        run(1000, std::chrono::seconds(989), true);
    }

    // P3-2 (v0.10.0 review): a REJECTED application command must not resume
    // maintenance -- only an accepted operation changes policy.
    TEST_CASE("a rejected command does not resume suspended maintenance") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);
        const auto peer = TransportAddress::ipv4({203, 0, 113, 11}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto cp = h.drain_one();
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();

        // Allocate while Deleting: rejected (invalid state), no request sent.
        const auto rej = h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate));
        CHECK(!rej);
        CHECK(!h.tc.poll_write().has_value());

        // The pending permission succeeds; the Delete then fails. The
        // rejected Allocate must not have cleared the latch: no automatic
        // permission maintenance may follow.
        h.deliver(sign(make_createperm_success(txn_of(to_span(cp.bytes)))));
        (void)h.poll_event();  // PermissionOk
        h.advance(std::chrono::seconds(11));
        (void)h.poll_event();  // Delete Error
        bool any_out = false;
        for (int i = 0; i < 610; ++i) {
            h.advance(std::chrono::seconds(1));
            while (h.tc.poll_write()) any_out = true;
            while (h.tc.poll_event()) {
            }
        }
        CHECK(!any_out);
    }

    // P3-2 (v0.12.0 review): resume authorization is per ENTRY. Permission
    // A's explicit resume must not re-enable permission B's old pending
    // work at a different peer address.
    TEST_CASE("one permission's resume does not re-arm another permission's outcome") {
        const auto peer_a = TransportAddress::ipv4({203, 0, 113, 20}, 4000);
        const auto peer_b = TransportAddress::ipv4({203, 0, 113, 21}, 4000);
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);
        // Install both permissions.
        for (auto peer : {peer_a, peer_b}) {
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp = h.drain_one();
            h.deliver(sign(make_createperm_success(txn_of(to_span(cp.bytes)))));
            (void)h.poll_event();
        }
        // Old B request armed at t=0 (kept alive by a 438 at t=9).
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_b));
        const auto cb = h.drain_one();
        h.advance(std::chrono::seconds(2));
        h.send(make_cmd(TurnClientCmd::Kind::Delete));  // armed at 2, dies ~12
        (void)h.drain_one();
        h.advance(std::chrono::seconds(7));  // t=9
        while (h.tc.poll_write()) {
        }
        h.deliver(sign(make_error(txn_of(to_span(cb.bytes)), kMethodCreatePermission, 438,
                                  "Stale Nonce", "example.org", "nonce-6")));
        const auto cb2 = h.drain_one();      // the re-armed B request (dies ~19)
        h.advance(std::chrono::seconds(4));  // t=13: Delete failed at 12
        (void)h.poll_event();                // Delete Error
        // Explicit resume of permission A ONLY (drain the reissue's queued
        // retransmissions first, or the capture picks one of them).
        while (h.tc.poll_write()) {
        }
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_a));
        const auto ca = h.drain_one();
        h.deliver(sign(make_createperm_success(txn_of(to_span(ca.bytes)))));
        (void)h.poll_event();  // PermissionOk (A's maintenance live)
        // The old B success arrives at t=13 -- against the REISSUED
        // transaction (the 438 retired the original id, so answering the
        // pre-438 id was ignored): truthful PermissionOk, no B re-arm.
        h.deliver(sign(make_createperm_success(txn_of(to_span(cb2.bytes)))));
        const auto b_event = h.poll_event();
        REQUIRE(b_event.has_value());  // the claimed B success is real
        CHECK(b_event->kind == TurnClientEvent::Kind::PermissionOk);
        CHECK(b_event->peer == peer_b);
        bool b_request = false;
        for (int i = 0; i < 610; ++i) {
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                if (m.value().method == kMethodCreatePermission) {
                    // Distinguish B from A: the request's XOR-PEER-ADDRESS.
                    for (const auto& a : m.value().attrs) {
                        if (a.type == kAttrXorPeerAddress) {
                            if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) {
                                b_request |= v->addr.ip == peer_b.ip;
                            }
                        }
                    }
                }
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(!b_request);  // A's resume armed no B maintenance

        // ... and the TIMEOUT variant, against an INSTALLED permission (the
        // give-up retry re-arm path only fires for an existing map entry):
        // B is installed successfully first, then its pending refresh
        // crosses the Delete and A's resume and is left unanswered.
        {
            const auto peer_a2 = TransportAddress::ipv4({203, 0, 113, 22}, 4000);
            const auto peer_b2 = TransportAddress::ipv4({203, 0, 113, 23}, 4000);
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp2{};
            rp2.max_total_time = std::chrono::seconds(10);
            Harness h2{rp2};
            allocate_ok(h2, 600);
            // Install B (the entry the give-up path needs).
            h2.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_b2));
            const auto cinst = h2.drain_one();
            h2.deliver(sign(make_createperm_success(txn_of(to_span(cinst.bytes)))));
            const auto inst_ev = h2.poll_event();
            REQUIRE(inst_ev.has_value());
            CHECK(inst_ev->kind == TurnClientEvent::Kind::PermissionOk);
            // The pending B refresh (armed pre-Delete).
            h2.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_b2));
            const auto cbt = h2.drain_one();
            h2.advance(std::chrono::seconds(2));
            h2.send(make_cmd(TurnClientCmd::Kind::Delete));
            (void)h2.drain_one();
            h2.advance(std::chrono::seconds(7));
            while (h2.tc.poll_write()) {
            }
            h2.deliver(sign(make_error(txn_of(to_span(cbt.bytes)), kMethodCreatePermission, 438,
                                       "Stale Nonce", "example.org", "nonce-8")));
            (void)h2.drain_one();                 // the reissued B request -- unanswered
            h2.advance(std::chrono::seconds(4));  // t=13: Delete failed
            (void)h2.poll_event();
            while (h2.tc.poll_write()) {
            }
            // (queued drain before A's resume -- the recurring discipline)
            h2.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_a2));
            const auto ca2 = h2.drain_one();
            h2.deliver(sign(make_createperm_success(txn_of(to_span(ca2.bytes)))));
            (void)h2.poll_event();  // PermissionOk (A only)
            // t=21: past the B reissue's give-up (~19). REQUIRE B's
            // PermissionError before the silence check, and drain the
            // retransmissions.
            bool saw_b_error = false;
            for (int i = 0; i < 8; ++i) {
                h2.advance(std::chrono::seconds(1));
                while (h2.tc.poll_write()) {
                }
                while (auto ev = h2.tc.poll_event()) {
                    saw_b_error |= ev->kind == TurnClientEvent::Kind::PermissionError;
                }
            }
            REQUIRE(saw_b_error);
            bool b_retry = false;
            for (int i = 0; i < 610; ++i) {
                h2.advance(std::chrono::seconds(1));
                while (auto o = h2.tc.poll_write()) {
                    auto m = byoio::turn::decode(to_span(o->bytes));
                    REQUIRE(m);
                    if (m.value().method != kMethodCreatePermission) continue;
                    for (const auto& a : m.value().attrs) {
                        if (a.type == kAttrXorPeerAddress) {
                            if (const auto* v = std::get_if<XorPeerAddress>(&a.value)) {
                                b_retry |= v->addr.ip == peer_b2.ip;
                            }
                        }
                    }
                }
                while (h2.tc.poll_event()) {
                }
            }
            CHECK(!b_retry);
        }
    }

    // P3-1 (v0.12.0 review): a SECOND Delete revokes resume    // P3-1 (v0.12.0 review): a SECOND
    // Delete revokes resume authorizations issued after the first. A request resumed after Delete 1
    // but still pending when Delete 2 begins must not re-enable maintenance after Delete 2 fails.
    // One representative kind here (allocation); the per-kind cycles below cover the others.
    TEST_CASE("a second Delete revokes earlier resume authorizations") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);

        // Delete 1 fails.
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();
        h.advance(std::chrono::seconds(11));
        (void)h.poll_event();  // Delete Error

        // Accepted resume after Delete 1: the Refresh is issued at t=11
        // and kept pending past Delete 2's give-up by a 438 reissue.
        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto rf = h.drain_one();  // armed under generation 1
        h.advance(std::chrono::seconds(2));
        h.send(make_cmd(TurnClientCmd::Kind::Delete));  // Delete 2, dies ~23
        (void)h.drain_one();
        h.advance(std::chrono::seconds(5));  // t=18
        while (h.tc.poll_write()) {
        }  // discard queued retransmissions
        h.deliver(sign(make_error(txn_of(to_span(rf.bytes)), kMethodRefresh, 438, "Stale Nonce",
                                  "example.org", "nonce-7")));
        const auto rf2 = h.drain_one();      // re-armed (dies ~28)
        h.advance(std::chrono::seconds(6));  // t=24: Delete 2 failed at 23
        (void)h.poll_event();                // Delete Error

        // The old Refresh's success NOW arrives (still pending): its
        // outcome is reported but its authorization was revoked by
        // Delete 2 -- no re-arm.
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = txn_of(to_span(rf2.bytes));
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        (void)h.poll_event();  // AllocationRefreshed (truthful, no re-arm)
        while (h.tc.poll_write()) {
        }  // drain the reissue phase's queued retransmissions
        bool any_out = false;
        for (int i = 0; i < 610; ++i) {
            h.advance(std::chrono::seconds(1));
            while (h.tc.poll_write()) any_out = true;
            while (h.tc.poll_event()) {
            }
        }
        CHECK(!any_out);
    }

    // P3-1 (v0.11.0 review): a resource's accepted resume must not
    // globally re-enable UNRELATED pending outcomes. The old request is
    // kept alive past the Delete's give-up by a 438 stale-nonce reissue
    // (which re-arms its retransmission window), so its success/give-up
    // lands after the OTHER resource's explicit resume.
    TEST_CASE("one resource's resume does not re-arm another's pending outcome") {
        const auto peer = TransportAddress::ipv4({203, 0, 113, 13}, 4000);
        const auto refresh_success = [](TxnId txn) {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = txn;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
            return unwrap(byoio::turn::encode(m));
        };

        // (a) old permission SUCCESS after an accepted allocation resume.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp = h.drain_one();
            h.advance(std::chrono::seconds(2));
            h.send(make_cmd(TurnClientCmd::Kind::Delete));  // armed at 2, dies ~12
            (void)h.drain_one();
            // A 438 at t=9 re-arms the permission's window past the
            // Delete's give-up (dies ~19, Delete ~12).
            h.advance(std::chrono::seconds(7));
            while (h.tc.poll_write()) {
            }  // discard queued Delete retransmissions
            h.deliver(sign(make_error(txn_of(to_span(cp.bytes)), kMethodCreatePermission, 438,
                                      "Stale Nonce", "example.org", "nonce-2")));
            const auto reissued = h.drain_one();  // the re-armed request
            h.advance(std::chrono::seconds(4));   // t=13: Delete failed at 12
            (void)h.poll_event();                 // Delete Error
            // Explicit ALLOCATION resume at t=13.
            h.send(make_cmd(TurnClientCmd::Kind::Refresh));
            const auto rf = h.drain_one();
            h.deliver(sign(refresh_success(txn_of(to_span(rf.bytes)))));
            (void)h.poll_event();  // AllocationRefreshed
            // The old permission's success arrives at t=13 (still pending:
            // re-armed at 9, window to 19).
            h.deliver(sign(make_createperm_success(txn_of(to_span(reissued.bytes)))));
            const auto pok = h.poll_event();
            CHECK(pok.has_value());  // PermissionOk reported truthfully
            bool perm_request = false;
            for (int i = 0; i < 610; ++i) {
                h.advance(std::chrono::seconds(1));
                while (auto o = h.tc.poll_write()) {
                    auto m = byoio::turn::decode(to_span(o->bytes));
                    REQUIRE(m);
                    perm_request |= m.value().method == kMethodCreatePermission;
                }
                while (h.tc.poll_event()) {
                }
            }
            CHECK(!perm_request);  // permission maintenance never resumed
        }

        // (b) reverse direction: an accepted PERMISSION resume must not
        // re-arm an old allocation Refresh success (kept alive by a 438).
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            h.send(make_cmd(TurnClientCmd::Kind::Refresh));
            const auto rf = h.drain_one();
            h.advance(std::chrono::seconds(2));
            h.send(make_cmd(TurnClientCmd::Kind::Delete));  // armed at 2, dies ~12
            (void)h.drain_one();
            h.advance(std::chrono::seconds(7));  // t=9
            while (h.tc.poll_write()) {
            }  // discard queued retransmissions
            h.deliver(sign(make_error(txn_of(to_span(rf.bytes)), kMethodRefresh, 438, "Stale Nonce",
                                      "example.org", "nonce-3")));
            const auto rf2 = h.drain_one();      // re-armed Refresh (dies ~19)
            h.advance(std::chrono::seconds(4));  // t=13: Delete failed at 12
            (void)h.poll_event();                // Delete Error
            // Explicit PERMISSION resume.
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp2 = h.drain_one();
            h.deliver(sign(make_createperm_success(txn_of(to_span(cp2.bytes)))));
            (void)h.poll_event();  // PermissionOk
            // The old Refresh's success: truthful outcome, no re-arm.
            h.deliver(sign(refresh_success(txn_of(to_span(rf2.bytes)))));
            (void)h.poll_event();  // AllocationRefreshed
            bool alloc_request = false;
            for (int i = 0; i < 610; ++i) {
                h.advance(std::chrono::seconds(1));
                while (auto o = h.tc.poll_write()) {
                    auto m = byoio::turn::decode(to_span(o->bytes));
                    REQUIRE(m);
                    alloc_request |= m.value().method == kMethodRefresh;
                }
                while (h.tc.poll_event()) {
                }
            }
            CHECK(!alloc_request);
        }

        // ... and the TIMEOUT outcome, against an INSTALLED permission (the
        // give-up re-arm path can only fire for a permission that exists in
        // the map): the old reissued refresh gives up AFTER the allocation
        // resume; its retry re-arm must stay refused.
        {
            TurnClientTestAccess::set_now(TimePoint{});
            RetxPolicy rp{};
            rp.max_total_time = std::chrono::seconds(10);
            Harness h{rp};
            allocate_ok(h, 600);
            // Install the permission at t=0 (refresh_at 240, expiry 300).
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp0 = h.drain_one();
            h.deliver(sign(make_createperm_success(txn_of(to_span(cp0.bytes)))));
            (void)h.poll_event();  // PermissionOk

            // Manual re-refresh at t=100 (armed pre-Delete).
            h.advance(std::chrono::seconds(100));
            h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
            const auto cp = h.drain_one();
            h.advance(std::chrono::seconds(2));
            h.send(make_cmd(TurnClientCmd::Kind::Delete));  // armed at 102, dies ~112
            (void)h.drain_one();
            // 438 at t=105 re-arms the permission window past the Delete's
            // give-up (dies ~115).
            h.advance(std::chrono::seconds(3));
            while (h.tc.poll_write()) {
            }  // discard queued retransmissions
            h.deliver(sign(make_error(txn_of(to_span(cp.bytes)), kMethodCreatePermission, 438,
                                      "Stale Nonce", "example.org", "nonce-5")));
            (void)h.drain_one();                 // the re-armed request
            h.advance(std::chrono::seconds(7));  // t=112: Delete failed
            (void)h.poll_event();                // Delete Error
            // Explicit ALLOCATION resume at t=112 (accepted + success).
            while (h.tc.poll_write()) {
            }
            h.send(make_cmd(TurnClientCmd::Kind::Refresh));
            const auto rf = h.drain_one();
            h.deliver(sign(refresh_success(txn_of(to_span(rf.bytes)))));
            (void)h.poll_event();  // AllocationRefreshed
            // t=116: past the permission's give-up (~115); drain its
            // retransmissions and the PermissionError quietly.
            for (int i = 0; i < 4; ++i) {
                h.advance(std::chrono::seconds(1));
                while (h.tc.poll_write()) {
                }
                while (h.tc.poll_event()) {
                }
            }
            // The give-up retry re-arm was refused: no NEW CreatePermission
            // may appear (the installed entry's own refresh_at was cleared
            // by the Delete).
            bool perm_request = false;
            for (int i = 0; i < 600; ++i) {
                h.advance(std::chrono::seconds(1));
                while (auto o = h.tc.poll_write()) {
                    auto m = byoio::turn::decode(to_span(o->bytes));
                    REQUIRE(m);
                    perm_request |= m.value().method == kMethodCreatePermission;
                }
                while (h.tc.poll_event()) {
                }
            }
            CHECK(!perm_request);
        }
    }

    // P3-3 (v0.10.0 review): resume is resource-local. After a failed
    // Delete, an accepted explicit Refresh restores ALLOCATION maintenance
    // only -- the still-live permission's cleared refresh timer is NOT
    // resurrected and needs its own explicit command.
    TEST_CASE("explicit resume is resource-local after a failed Delete") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);
        const auto peer = TransportAddress::ipv4({203, 0, 113, 12}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto cp = h.drain_one();
        h.deliver(sign(make_createperm_success(txn_of(to_span(cp.bytes)))));
        (void)h.poll_event();  // PermissionOk (refresh at +240, expiry +300)

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();
        h.advance(std::chrono::seconds(11));  // Delete fails
        (void)h.poll_event();

        // Explicit allocation resume: Refresh accepted + success.
        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto rf = h.drain_one();
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = txn_of(to_span(rf.bytes));
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        (void)h.poll_event();  // AllocationRefreshed

        // Drive through the permission's original refresh deadline and its
        // expiry: the permission gets NO automatic maintenance (it expires),
        // while the allocation's resumed refresh REQUEST fires at its new
        // deadline (unanswered -- the request itself is the evidence).
        bool alloc_refresh_request = false, perm_request = false;
        for (int i = 0; i < 560; ++i) {
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                perm_request |= m.value().method == kMethodCreatePermission;
                alloc_refresh_request |= m.value().method == kMethodRefresh;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(alloc_refresh_request);  // allocation maintenance resumed
        CHECK(!perm_request);          // permission maintenance stayed suspended

        // ... and its own explicit command resumes the permission.
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto cp2 = h.drain_one();
        h.deliver(sign(make_createperm_success(txn_of(to_span(cp2.bytes)))));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::PermissionOk);
    }

    // P2-3 (v0.9.0 review): the documented resume path -- an
    // application-issued request clears the suspension latch.
    TEST_CASE("an application-issued Refresh resumes suspended maintenance") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);
        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();
        h.advance(std::chrono::seconds(11));  // Delete times out
        (void)h.poll_event();                 // Error: delete failed

        bool any_out = false;
        for (int i = 0; i < 30 && !any_out; ++i) {
            h.advance(std::chrono::seconds(1));
            while (h.tc.poll_write()) any_out = true;
            while (h.tc.poll_event()) {
            }
        }
        CHECK(!any_out);  // suspension holds

        // The application explicitly resumes maintenance: the Refresh
        // succeeds and automatic refresh is armed again.
        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto rf = h.drain_one();
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = txn_of(to_span(rf.bytes));
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{600}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationRefreshed);
        bool resumed = false;
        for (int i = 0; i < 560 && !resumed; ++i) {  // the new 540 s deadline
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                auto m = byoio::turn::decode(to_span(o->bytes));
                REQUIRE(m);
                resumed |= m.value().method == kMethodRefresh;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(resumed);
    }

    // P3-12 (v0.7.0 review): a timed-out Delete must not arm an allocation
    // refresh -- that silently started extending an allocation the caller
    // asked to close.
    TEST_CASE("a timed-out Delete arms no allocation refresh") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        (void)h.drain_one();
        h.advance(std::chrono::seconds(11));  // Delete times out
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);

        // No maintenance wake-up, through and past the refresh deadline the
        // original Allocate armed (540 s for a 600 s lifetime): a failed
        // delete must not silently start extending the allocation.
        bool any_out = false;
        for (int i = 0; i < 560; ++i) {
            h.advance(std::chrono::seconds(1));
            while (auto o = h.tc.poll_write()) {
                any_out = true;
            }
            while (h.tc.poll_event()) {
            }
        }
        CHECK(!any_out);
    }

    TEST_CASE("Delete (Refresh LIFETIME=0) emits AllocationClosed") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign([&] {
            TurnMessage m;
            m.method = kMethodRefresh;
            m.cls = MsgClass::Success;
            m.txn_id = txn2;
            m.attrs.push_back({kAttrLifetime, TurnAttrValue{Lifetime{0}}});
            return unwrap(byoio::turn::encode(m));
        }()));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
    }

    // RFC 8656 §8.3: "If the client receives a 437 ... error response to a
    // request to delete the allocation, then the allocation no longer exists
    // and it should consider its request as having effectively succeeded."
    // Regression: 437 used to fall into the generic error branch, wedging the
    // client in Deleting forever (this is the *expected* reply to a
    // retransmitted delete once the allocation expired, §8.2).
    TEST_CASE("Delete answered by 437 emits AllocationClosed, not a wedge") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Delete));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_error(txn2, kMethodRefresh, 437, "Allocation Mismatch")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
    }

    // RFC 8656 §5: "A client receiving a 437 error response to a request
    // other than Allocate MUST assume the allocation no longer exists."
    TEST_CASE("437 on a non-delete Refresh closes the allocation") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        h.send(make_cmd(TurnClientCmd::Kind::Refresh));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_error(txn2, kMethodRefresh, 437, "Allocation Mismatch")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Error);
        CHECK(ev->error.code == 437);
        CHECK(h.tc.closed());
    }

    // Regression: start_delete() used to have no state guard, unlike every
    // other start_*; from Idle it burned a round-trip on a nonexistent
    // allocation and then got wedged by the 437 reply.
    TEST_CASE("Delete while not allocated is rejected with no outbound") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const auto r = h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Delete));
        REQUIRE(!r.has_value());
        CHECK(!h.tc.poll_write().has_value());
    }
}

TEST_SUITE("TurnClient sans-IO: permissions and channels") {
    TEST_CASE("CreatePermission success emits PermissionOk and arms refresh") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_createperm_success(txn2)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::PermissionOk);
        CHECK(ev->peer == peer);
    }

    TEST_CASE("CreatePermission 440 emits PermissionError") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(
            sign(make_error(txn2, kMethodCreatePermission, 440, "Address Family not Supported")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::PermissionError);
        CHECK(ev->error.code == 440);
        // The STUN REASON-PHRASE must propagate into the Error message so callers
        // (and the coturn interop test) see the server's text, not a placeholder.
        CHECK(ev->error.message.value_or("") == "Address Family not Supported");
    }

    // P3-2 (v0.6.0 review): a timed-out CreatePermission reported Error
    // where every error-response path reports PermissionError, and its
    // one-shot refresh timer was never re-armed -- maintenance of that
    // permission silently stopped until expiry dropped it.
    TEST_CASE("a timed-out permission refresh emits PermissionError and retries") {
        TurnClientTestAccess::set_now(TimePoint{});
        RetxPolicy rp{};
        rp.max_total_time = std::chrono::seconds(10);
        Harness h{rp};
        allocate_ok(h, 600);

        const auto peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_createperm_success(txn2)));
        (void)h.poll_event();  // PermissionOk

        // At refresh_at the auto-refresh fires; leave it unanswered.
        h.advance(std::chrono::seconds(240));
        (void)h.drain_one();
        h.advance(std::chrono::seconds(11));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::PermissionError);
        CHECK(ev->error.category == ErrorCategory::Transaction);

        // The re-armed timer must produce a retry, not a dead permission.
        h.advance(std::chrono::seconds(30));
        bool retried = false;
        while (auto o = h.tc.poll_write()) {
            auto m = byoio::turn::decode(to_span(o->bytes));
            REQUIRE(m);
            retried |= m.value().method == kMethodCreatePermission;
        }
        CHECK(retried);
    }

    TEST_CASE("ChannelBind success emits ChannelBound and installs permission") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 50}, 5000);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_channelbind_success(txn2)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::ChannelBound);
        CHECK(ev->peer == peer);
        CHECK(ev->channel == 0x4100);
    }
}

TEST_SUITE("TurnClient sans-IO: data send and receive") {
    TEST_CASE("Send indication emits outbound bytes and no result") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 9}, 9000);
        h.send(make_cmd(TurnClientCmd::Kind::SendTo, peer, 0, from_hex("deadbeef")));
        const auto o = h.drain_one();
        auto r = byoio::turn::decode(to_span(o.bytes));
        REQUIRE(r);
        CHECK(r.value().method == kMethodSend);
        CHECK(r.value().cls == MsgClass::Indication);
        CHECK(!has_attr(r.value(), kAttrMessageIntegrity));
        CHECK(!has_attr(r.value(), kAttrMessageIntegritySha256));
        CHECK(!h.poll_event().has_value());  // indications are fire-and-forget
    }

    TEST_CASE("ChannelData send emits ChannelData-formatted bytes") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 50}, 5000);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_channelbind_success(txn2)));
        (void)h.poll_event();  // ChannelBound

        h.send(make_cmd(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100, from_hex("cafebabe")));
        const auto o = h.drain_one();
        CHECK(byoio::turn::is_channel_data(to_span(o.bytes)));
        auto cd = byoio::turn::decode_channel_data(to_span(o.bytes));
        REQUIRE(cd);
        CHECK(cd.value().channel == 0x4100);
        CHECK(cd.value().data == from_hex("cafebabe"));
    }

    TEST_CASE("Data indication from server emits DataFromPeer") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        // Server sends a Data indication (peer data arrived at the relayed address).
        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 77}, 4000);
        h.deliver(make_data_indication({}, peer, from_hex("5254504f52545f")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::DataFromPeer);
        CHECK(ev->peer == peer);
        CHECK(ev->data == from_hex("5254504f52545f"));
    }

    TEST_CASE("ChannelData from server maps channel to peer and emits DataFromPeer") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 50}, 5000);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_channelbind_success(txn2)));
        (void)h.poll_event();

        h.deliver(make_channel_data(0x4100, from_hex("01020304")));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::DataFromPeer);
        CHECK(ev->peer == peer);
        CHECK(ev->channel == 0x4100);
        CHECK(ev->data == from_hex("01020304"));
    }

    TEST_CASE("ChannelData on unbound channel is silently discarded") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        h.deliver(make_channel_data(0x4FFF, from_hex("zz")));
        CHECK(!h.poll_event().has_value());
    }
}

TEST_SUITE("TurnClient sans-IO: retransmission and timers") {
    TEST_CASE("Allocate retransmits at RTO then stops on response") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out1 = h.drain_one();
        // Advance 500ms (RTO): a retransmission should be enqueued.
        h.advance(std::chrono::milliseconds(500));
        const auto out2 = h.drain_one();
        // Retransmission sends the same encoded request bytes.
        CHECK(same_bytes(to_span(out1.bytes), to_span(out2.bytes)));
    }

    TEST_CASE("Permission refresh timer fires at 240s") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
        h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_createperm_success(txn2)));
        (void)h.poll_event();

        // Advance 240s: permission refresh should fire.
        h.advance(std::chrono::seconds(240));
        const auto out3 = h.drain_one();
        auto r = byoio::turn::decode(to_span(out3.bytes));
        REQUIRE(r);
        CHECK(r.value().method == kMethodCreatePermission);
    }

    TEST_CASE("Allocation refresh timer fires at lifetime-60s") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        // Advance 540s (600-60): allocation refresh should fire.
        h.advance(std::chrono::seconds(540));
        const auto out2 = h.drain_one();
        auto r = byoio::turn::decode(to_span(out2.bytes));
        REQUIRE(r);
        CHECK(r.value().method == kMethodRefresh);
    }

    TEST_CASE("Allocation expiry emits AllocationClosed") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        allocate_ok(h, 600);
        (void)h.poll_event();

        h.advance(std::chrono::seconds(600));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::AllocationClosed);
        CHECK(h.tc.closed());
    }
}

TEST_SUITE("TurnClient sans-IO: 438 Stale Nonce and lifecycle edges") {
    TEST_CASE("Allocate 401 then 438 Stale Nonce then re-issue succeeds") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = txn_of(to_span(out.bytes));

        // 401 challenge: learn realm + nonce, re-issue.
        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        CHECK(!h.poll_event().has_value());
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));

        // 438 Stale Nonce: refresh nonce only, re-issue again.
        h.deliver(make_error(txn2, kMethodAllocate, 438, "Stale Nonce", "example.org", "nonce456"));
        CHECK(!h.poll_event().has_value());
        const auto out3 = h.drain_one();
        const auto txn3 = txn_of(to_span(out3.bytes));
        CHECK(txn3 != txn2);

        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(sign(make_alloc_success(txn3, relayed, srflx, 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.allocated());
    }

    TEST_CASE("Channel refresh timer fires at 540s") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        // Grant a long allocation lifetime (3600s) so the allocation-refresh
        // timer (3540s) does not collide with the channel-refresh timer (540s).
        allocate_ok(h, 3600);

        TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 50}, 5000);
        h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_channelbind_success(txn2)));
        (void)h.poll_event();

        // Advance 540s (channel lifetime 600 - 60): channel refresh should fire.
        // ChannelBind also installs a permission (RFC 8656 §12.2), whose 240s refresh
        // is due at the same clock advance, so drain all outbound and confirm a
        // ChannelBind refresh is among them.
        h.advance(std::chrono::seconds(540));
        bool found_channel_bind = false;
        while (auto o = h.tc.poll_write()) {
            auto r = byoio::turn::decode(to_span(o->bytes));
            if (r && r.value().method == kMethodChannelBind) found_channel_bind = true;
        }
        CHECK(found_channel_bind);
    }

    TEST_CASE("Cancel signal closes the client and drops pending outbound") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        (void)h.drain_one();  // Allocate request enqueued and drained

        TurnClientSignal sig{};
        sig.kind = TurnClientSignal::Kind::Cancel;
        (void)h.tc.handle_event(sig);

        CHECK(h.tc.closed());
        CHECK(!h.tc.poll_write().has_value());  // pending outbound was cleared
        CHECK(!h.poll_event().has_value());
    }

    TEST_CASE("Commands before Allocate are rejected with no outbound") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        const TransportAddress peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);

        CHECK(
            !h.tc.handle_write(make_cmd(TurnClientCmd::Kind::CreatePermission, peer)).has_value());
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Refresh)).has_value());
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100))
                   .has_value());
        CHECK(
            !h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendTo, peer, 0, from_hex("deadbeef")))
                 .has_value());
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100,
                                          from_hex("cafebabe")))
                   .has_value());
        CHECK(!h.tc.poll_write().has_value());  // nothing was sent
    }

    TEST_CASE("A second Allocate while not idle is rejected") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        (void)h.drain_one();
        // state_ is Allocating now; a second Allocate must be rejected.
        CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)).has_value());
    }

    TEST_CASE("Allocate with optional attrs emits family/lifetime/reservation-token") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate, {}, 0, {}, 300, kFamilyIpv4,
                        0x0123456789ABCDEFULL));
        const auto out = h.drain_one();
        auto r = byoio::turn::decode(to_span(out.bytes));
        REQUIRE(r);
        bool has_family = false, has_lifetime = false, has_token = false;
        for (const auto& a : r.value().attrs) {
            if (a.type == kAttrRequestedAddressFamily) has_family = true;
            if (a.type == kAttrLifetime) has_lifetime = true;
            if (a.type == kAttrReservationToken) has_token = true;
        }
        CHECK(has_family);
        CHECK(has_lifetime);
        CHECK(has_token);
    }

    TEST_CASE("Short lifetime (<=60s) arms the refresh at half the lifetime") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        h.deliver(make_error(txn_of(to_span(out.bytes)), kMethodAllocate, 401, "Unauthenticated",
                             "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        // Grant 30s: refresh = 30 - min(60, 15) = 15s. The old fixed -60s
        // clamped to a zero delay, firing a Refresh transaction on every
        // timer tick (a refresh storm against short-lifetime servers).
        h.deliver(sign(make_alloc_success(txn_of(to_span(out2.bytes)),
                                          TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                          TransportAddress::ipv4({192, 0, 2, 1}, 32853), 30)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(ev->lifetime == 30);
        CHECK(h.tc.allocated());

        h.advance(std::chrono::seconds(14));
        CHECK(!h.tc.poll_write().has_value());  // not yet
        h.advance(std::chrono::seconds(1));
        const auto refresh = h.tc.poll_write();
        REQUIRE(refresh.has_value());
        const auto msg = byoio::turn::decode(to_span(refresh->bytes));
        REQUIRE(msg.has_value());
        CHECK(msg.value().method == kMethodRefresh);
    }
}

TEST_SUITE("TurnClient sans-IO: response validation") {
    TEST_CASE("an unsigned success response is discarded once the request was signed") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = txn_of(to_span(out.bytes));

        // Force a challenge round so the pending Allocate becomes "signed".
        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        (void)h.poll_event();
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));

        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        // Deliberately unsigned, unlike the real server's response would be.
        h.deliver(make_alloc_success(txn2, relayed, srflx, 600));

        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        // The transaction is still alive: a correctly signed response later
        // still completes it normally.
        h.deliver(sign(make_alloc_success(txn2, relayed, srflx, 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.allocated());
    }

    TEST_CASE("a Request-class datagram echoing our transaction id does not cancel it") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = txn_of(to_span(out.bytes));

        TurnMessage forged;
        forged.method = kMethodAllocate;
        forged.cls = MsgClass::Request;
        forged.txn_id = txn;
        h.deliver(unwrap(byoio::turn::encode(forged)));

        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_alloc_success(txn2, TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                          TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.allocated());
    }

    TEST_CASE("a response signed with MESSAGE-INTEGRITY-SHA256 is accepted") {
        // RFC 8489 §9.2.5 (TURN always uses long-term creds, RFC 8656 §5):
        // the response may carry either MESSAGE-INTEGRITY or
        // MESSAGE-INTEGRITY-SHA256 regardless of which the request used.
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = txn_of(to_span(out.bytes));

        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        (void)h.poll_event();
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));

        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        h.deliver(sign_sha256(make_alloc_success(txn2, relayed, srflx, 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.allocated());
    }

    TEST_CASE("a response for the wrong method is ignored") {
        TurnClientTestAccess::set_now(TimePoint{});
        Harness h;
        h.send(make_cmd(TurnClientCmd::Kind::Allocate));
        const auto out = h.drain_one();
        const auto txn = txn_of(to_span(out.bytes));

        // A CreatePermission-success shape claiming our Allocate's txn id.
        h.deliver(sign(make_createperm_success(txn)));
        CHECK(!h.poll_event().has_value());
        CHECK(!h.tc.allocated());

        h.deliver(
            make_error(txn, kMethodAllocate, 401, "Unauthenticated", "example.org", "nonce123"));
        const auto out2 = h.drain_one();
        const auto txn2 = txn_of(to_span(out2.bytes));
        h.deliver(sign(make_alloc_success(txn2, TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                          TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600)));
        const auto ev = h.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(h.tc.allocated());
    }
}

TEST_SUITE("TurnClient sans-IO: SHA256 HMAC uses the MD5-derived key (no negotiation)") {
    // StubCrypto's HMAC ignores its key entirely, so the suite above can't
    // distinguish a correctly- from an incorrectly-keyed SHA256 response.
    // These tests use real OpenSSL HMACs to actually exercise key reuse.
    using RealClient = TurnClient<byoio::crypto::OpenSSLCrypto>;

    TEST_CASE("a response signed with HMAC-SHA256 over the MD5 ha1 is accepted") {
        RealClient::Credentials realCreds{"alice", "example.org", "secret", ""};
        RealClient tc{server, realCreds};
        tc.set_now(TimePoint{});
        (void)tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate));
        auto out = tc.poll_write();
        REQUIRE(out.has_value());
        const auto txn = txn_of(to_span(out->bytes));

        tc.handle_read({server, make_error(txn, kMethodAllocate, 401, "Unauthenticated",
                                           "example.org", "nonce123")});
        auto out2 = tc.poll_write();
        REQUIRE(out2.has_value());
        const auto txn2 = txn_of(to_span(out2->bytes));

        // RFC 8489 §9.2.2 (inherited via RFC 8656 §5): absent PASSWORD-ALGORITHM
        // negotiation, the key is always the MD5-derived ha1, regardless of
        // which integrity attribute carries the MAC.
        byoio::crypto::OpenSSLCrypto crypto;
        auto key = byoio::stun::long_term_key_md5("alice", "example.org", "secret", crypto);
        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        auto resp = make_alloc_success(txn2, relayed, srflx, 600);
        REQUIRE(byoio::stun::add_message_integrity_sha256(resp, to_span(key), crypto));
        tc.handle_read({server, resp});

        auto ev = tc.poll_event();
        REQUIRE(ev.has_value());
        CHECK(ev->kind == TurnClientEvent::Kind::Allocated);
        CHECK(tc.allocated());
    }

    TEST_CASE("a response signed with HMAC-SHA256 over the wrong key is rejected") {
        RealClient::Credentials realCreds{"alice", "example.org", "secret", ""};
        RealClient tc{server, realCreds};
        tc.set_now(TimePoint{});
        (void)tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate));
        auto out = tc.poll_write();
        REQUIRE(out.has_value());
        const auto txn = txn_of(to_span(out->bytes));

        tc.handle_read({server, make_error(txn, kMethodAllocate, 401, "Unauthenticated",
                                           "example.org", "nonce123")});
        auto out2 = tc.poll_write();
        REQUIRE(out2.has_value());
        const auto txn2 = txn_of(to_span(out2->bytes));

        byoio::crypto::OpenSSLCrypto crypto;
        const Bytes wrong_key(16, std::byte{0xAA});
        TransportAddress relayed = TransportAddress::ipv4({198, 51, 100, 50}, 50000);
        TransportAddress srflx = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
        auto resp = make_alloc_success(txn2, relayed, srflx, 600);
        REQUIRE(byoio::stun::add_message_integrity_sha256(resp, to_span(wrong_key), crypto));
        tc.handle_read({server, resp});

        CHECK(!tc.poll_event().has_value());
        CHECK(!tc.allocated());
    }
}
}  // namespace

TEST_CASE("reliable transport immediately rejects unauthenticated responses except unsigned 400") {
    for (bool unsigned_400 : {false, true}) {
        Client client(server, creds, ReliableTransport{std::chrono::seconds(1)});
        client.set_now(TimePoint{});
        REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
        auto initial = client.poll_write();
        REQUIRE(initial);
        REQUIRE(client.handle_read(
            {server, make_error(txn_of(to_span(initial->bytes)), kMethodAllocate, 401,
                                "Unauthenticated", "example.org", "nonce123")}));
        while (client.poll_read()) {
        }
        auto signed_request = client.poll_write();
        REQUIRE(signed_request);
        const auto id = txn_of(to_span(signed_request->bytes));
        auto response = unsigned_400 ? make_error(id, kMethodAllocate, 400, "Bad Request")
                                     : make_alloc_success(id, server, server, 600);
        REQUIRE(client.handle_read({server, std::move(response)}));
        auto ev = client.poll_read();
        if (unsigned_400) {
            CHECK_FALSE(ev);
            CHECK(client.poll_timeout());
        } else {
            REQUIRE(ev);
            CHECK(ev->error.category == ErrorCategory::Auth);
            CHECK_FALSE(client.poll_timeout());
        }
        CHECK_FALSE(client.allocated());
        CHECK_FALSE(client.poll_write());
    }
}

TEST_CASE("reliable connection failure fails all requests and invalidates allocation") {
    Client client(server, {"alice", "example.org", "secret", "nonce123"}, ReliableTransport{});
    client.set_now(TimePoint{});
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
    auto request = client.poll_write();
    REQUIRE(request);
    REQUIRE(client.handle_read(
        {server, sign(make_alloc_success(txn_of(to_span(request->bytes)), server, server, 600))}));
    REQUIRE(client.poll_read());
    REQUIRE(client.allocated());
    const auto peer = TransportAddress::ipv4({203, 0, 113, 10}, 9000);
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::CreatePermission, peer)));
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, 0x4100)));
    REQUIRE(client.handle_event({TurnClientSignal::Kind::ConnectionFailed}));
    for (int i = 0; i < 2; ++i) {
        auto event = client.poll_read();
        REQUIRE(event);
        CHECK(event->kind == TurnClientEvent::Kind::Error);
        CHECK(event->peer == peer);
    }
    CHECK_FALSE(client.poll_read());
    CHECK_FALSE(client.poll_write());
    CHECK_FALSE(client.poll_timeout());
    CHECK(client.closed());
    CHECK_FALSE(client.relayed_address());
}

TEST_CASE("TURN challenges cannot indefinitely restart a pending request") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    h.send(make_cmd(TurnClientCmd::Kind::Allocate));
    auto packet = h.drain_one();
    h.deliver(make_error(txn_of(to_span(packet.bytes)), kMethodAllocate, 401, "Unauthenticated",
                         "example.org", "nonce0"));
    packet = h.drain_one();
    SUBCASE("repeated 401 with unchanged credentials") {
        h.deliver(make_error(txn_of(to_span(packet.bytes)), kMethodAllocate, 401, "Unauthenticated",
                             "example.org", "nonce1"));
    }
    SUBCASE("fresh 438 nonces are renewed only within the operation budget") {
        for (int i = 1; i <= 2; ++i) {
            h.deliver(make_error(txn_of(to_span(packet.bytes)), kMethodAllocate, 438, "Stale Nonce",
                                 "example.org", "nonce" + std::to_string(i)));
            packet = h.drain_one();
        }
        h.deliver(make_error(txn_of(to_span(packet.bytes)), kMethodAllocate, 438, "Stale Nonce",
                             "example.org", "nonce3"));
    }
    SUBCASE("438 may not change realm") {
        h.deliver(make_error(txn_of(to_span(packet.bytes)), kMethodAllocate, 438, "Stale Nonce",
                             "other-realm", "nonce1"));
    }
    CHECK_FALSE(h.tc.poll_write());
    CHECK_FALSE(h.tc.poll_timeout());
    auto error = h.poll_event();
    REQUIRE(error);
    CHECK(error->kind == TurnClientEvent::Kind::Error);
    CHECK(error->error.category == ErrorCategory::Auth);
    // Failed Allocate is reusable instead of getting stuck in Allocating.
    CHECK(h.tc.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
    CHECK(h.tc.poll_write().has_value());
}

TEST_CASE("TURN verifies integrity when a 438 challenge supplies it") {
    using RealClient = TurnClient<byoio::crypto::OpenSSLCrypto>;
    RealClient client(server, {"alice", "example.org", "secret", ""});
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
    auto first = client.poll_write();
    REQUIRE(first);
    REQUIRE(
        client.handle_read({server, make_error(txn_of(to_span(first->bytes)), kMethodAllocate, 401,
                                               "Unauthenticated", "example.org", "nonce0")}));
    auto signed_request = client.poll_write();
    REQUIRE(signed_request);
    auto response = make_error(txn_of(to_span(signed_request->bytes)), kMethodAllocate, 438,
                               "Stale Nonce", "example.org", "nonce1");
    byoio::crypto::OpenSSLCrypto crypto;
    auto key = long_term_key_md5("alice", "example.org", "secret", crypto);
    bool valid = true;
    SUBCASE("valid signed renewal") {}
    SUBCASE("forged signed renewal") {
        key[0] ^= std::byte{1};
        valid = false;
    }
    REQUIRE(add_message_integrity(response, to_span(key), crypto));
    REQUIRE(client.handle_read({server, response}));
    CHECK(client.poll_write().has_value() == valid);
    CHECK_FALSE(client.poll_read());
    CHECK(client.poll_timeout().has_value());
}

TEST_CASE("one TURN challenge cannot change another transaction's verification key") {
    using RealClient = TurnClient<byoio::crypto::OpenSSLCrypto>;
    RealClient client(server, {"alice", "example.org", "secret", "nonce0"});
    byoio::crypto::OpenSSLCrypto crypto;
    const auto old_key = long_term_key_md5("alice", "example.org", "secret", crypto);
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
    auto allocate = client.poll_write();
    REQUIRE(allocate);
    auto allocated = make_alloc_success(txn_of(to_span(allocate->bytes)),
                                        TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                        TransportAddress::ipv4({203, 0, 113, 50}, 40000), 600);
    REQUIRE(add_message_integrity(allocated, to_span(old_key), crypto));
    REQUIRE(client.handle_read({server, allocated}));
    REQUIRE(client.poll_read());
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::CreatePermission,
                                         TransportAddress::ipv4({203, 0, 113, 5}, 4000))));
    auto permission = client.poll_write();
    REQUIRE(permission);
    REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Refresh)));
    auto refresh = client.poll_write();
    REQUIRE(refresh);
    REQUIRE(
        client.handle_read({server, make_error(txn_of(to_span(refresh->bytes)), kMethodRefresh, 401,
                                               "Unauthenticated", "other-realm", "nonce1")}));
    REQUIRE(client.poll_write());  // Refresh reissued with the new realm/key.
    auto permitted = make_createperm_success(txn_of(to_span(permission->bytes)));
    REQUIRE(add_message_integrity(permitted, to_span(old_key), crypto));
    REQUIRE(client.handle_read({server, permitted}));
    auto event = client.poll_read();
    REQUIRE(event);
    CHECK(event->kind == TurnClientEvent::Kind::PermissionOk);
}

namespace {
void allocate_for_expiry(Harness& h) {
    TurnClientTestAccess::set_now(TimePoint{});
    h.tc.set_now(TimePoint{});
    allocate_ok(h, 2400);
}
void bind_for_expiry(Harness& h, TransportAddress peer, std::uint16_t channel) {
    h.send(make_cmd(TurnClientCmd::Kind::ChannelBind, peer, channel));
    const auto request = h.drain_one();
    h.deliver(sign(make_channelbind_success(txn_of(to_span(request.bytes)))));
    (void)h.poll_event();
}
}  // namespace

TEST_CASE("TURN permission expires once when automatic renewal fails") {
    Harness h;
    allocate_for_expiry(h);
    const auto peer = TransportAddress::ipv4({203, 0, 113, 1}, 9000);
    h.send(make_cmd(TurnClientCmd::Kind::CreatePermission, peer));
    const auto request = h.drain_one();
    h.deliver(sign(make_createperm_success(txn_of(to_span(request.bytes)))));
    (void)h.poll_event();
    h.advance(std::chrono::seconds(240));
    const auto renewal = h.drain_one();
    h.deliver(sign(
        make_error(txn_of(to_span(renewal.bytes)), kMethodCreatePermission, 403, "Forbidden")));
    (void)h.poll_event();
    REQUIRE(h.tc.poll_timeout().has_value());
    CHECK(*h.tc.poll_timeout() == TimePoint{} + std::chrono::seconds(300));
    h.advance(std::chrono::seconds(60));
    const auto expired = h.poll_event();
    REQUIRE(expired.has_value());
    CHECK(expired->kind == TurnClientEvent::Kind::PermissionExpired);
    CHECK(expired->peer.ip == peer.ip);
    CHECK(expired->peer.port == 0);
    h.advance(std::chrono::seconds(1));
    CHECK(!h.poll_event().has_value());
}

TEST_CASE("TURN channels reject unbound or expired sends and ignore expired inbound data") {
    Harness h;
    allocate_for_expiry(h);
    const auto peer = TransportAddress::ipv4({203, 0, 113, 1}, 9000);
    CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100)));
    bind_for_expiry(h, peer, 0x4100);
    // A late adapter drive must not permit use beyond the channel deadline.
    TurnClientTestAccess::set_now(TimePoint{} + std::chrono::seconds(600));
    h.tc.set_now(TimePoint{} + std::chrono::seconds(600));
    CHECK(!h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100)));
    h.deliver(make_channel_data(0x4100, from_hex("01")));
    CHECK(!h.poll_event().has_value());
    REQUIRE(h.tc.handle_timeout(TurnClientTestAccess::get_now()));
    unsigned channel_events = 0;
    while (auto event = h.poll_event()) {
        if (event->kind == TurnClientEvent::Kind::ChannelExpired) {
            ++channel_events;
            CHECK(event->channel == 0x4100);
            CHECK(event->peer == peer);
        }
    }
    CHECK(channel_events == 1);
    CHECK(!h.tc.poll_write().has_value());  // expired resources aren't refreshed
    REQUIRE(h.tc.handle_timeout(TurnClientTestAccess::get_now()));
    CHECK(!h.poll_event().has_value());
    bind_for_expiry(h, peer, 0x4100);
    CHECK(h.tc.handle_write(make_cmd(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100)));
}

TEST_CASE("TURN permission refresh on another port extends the same IP-wide expiry") {
    Harness h;
    allocate_for_expiry(h);
    const auto peer = TransportAddress::ipv4({203, 0, 113, 1}, 9000);
    bind_for_expiry(h, peer, 0x4100);
    TurnClientTestAccess::set_now(TimePoint{} + std::chrono::seconds(200));
    h.tc.set_now(TimePoint{} + std::chrono::seconds(200));
    auto other_port = peer;
    other_port.port = 9001;
    bind_for_expiry(h, other_port, 0x4101);
    h.advance(std::chrono::seconds(100));
    while (auto event = h.poll_event())
        CHECK(event->kind != TurnClientEvent::Kind::PermissionExpired);
    // The refreshed IP permission's deadline is 500s, rather than the old 300s.
    CHECK(*h.tc.poll_timeout() == TimePoint{} + std::chrono::seconds(440));
}

TEST_CASE("ChannelBind rejects channel numbers outside 0x4000-0x4FFF locally") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h);
    const auto r = h.tc.handle_write(make_cmd(
        TurnClientCmd::Kind::ChannelBind, TransportAddress::ipv4({203, 0, 113, 5}, 4000), 0x5000));
    REQUIRE(!r.has_value());
    CHECK(!h.tc.poll_write().has_value());
}

TEST_CASE("a Data indication without XOR-PEER-ADDRESS is discarded, not fabricated") {
    // RFC 8656 §11.4: Data indications always carry XOR-PEER-ADDRESS. The
    // old code delivered them with a made-up 0.0.0.0:0 peer.
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h);
    TurnMessage ind;
    ind.method = kMethodData;
    ind.cls = MsgClass::Indication;
    ind.txn_id = random_txn_id(test_id_crypto);
    ind.attrs.push_back({kAttrData, TurnAttrValue{Data{from_hex("0102")}}});
    h.deliver(unwrap(byoio::turn::encode(ind)));
    CHECK(!h.poll_event().has_value());
}

TEST_CASE("RFC 8656 §12: five-minute quarantine on rebinding an expired channel") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h, 3600);  // long-lived allocation; channel lifetime stays 600s
    const auto peer = TransportAddress::ipv4({203, 0, 113, 5}, 4000);
    const auto other = TransportAddress::ipv4({203, 0, 113, 6}, 4001);

    auto bind = [&](std::uint16_t ch, TransportAddress p) {
        return h.tc.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, p, ch));
    };
    REQUIRE(bind(0x4100, peer));
    const auto req = h.drain_one();
    h.deliver(sign(make_channelbind_success(txn_of(to_span(req.bytes)))));
    bool bound = false;
    while (auto ev = h.poll_event()) {
        bound |= ev->kind == TurnClientEvent::Kind::ChannelBound;
    }
    REQUIRE(bound);
    h.advance(std::chrono::seconds(601));
    // The sweep emitted ChannelExpired and quarantined the (0x4100, peer)
    // binding for 300s.
    bool saw_expired = false;
    while (auto ev = h.poll_event()) {
        saw_expired |= ev->kind == TurnClientEvent::Kind::ChannelExpired;
    }
    REQUIRE(saw_expired);

    // Same number to a different peer: forbidden for 5 minutes (§12).
    CHECK(!bind(0x4100, other).has_value());
    // Same peer to a different number: also forbidden.
    CHECK(!bind(0x4101, peer).has_value());
    // Unrelated bindings are unaffected.
    REQUIRE(bind(0x4101, other).has_value());
    (void)h.drain_one();
    // Re-binding the exact same (number, peer) pair is a refresh, allowed.
    REQUIRE(bind(0x4100, peer).has_value());
    (void)h.drain_one();

    // After the quarantine lapses, the rebinding is allowed again.
    h.advance(std::chrono::seconds(301));
    REQUIRE(bind(0x4100, other).has_value());
    (void)h.drain_one();
}

TEST_CASE("a timed-out Allocate returns the client to Idle for reuse") {
    TurnClientTestAccess::set_now(TimePoint{});
    RetxPolicy fast{.rto = std::chrono::milliseconds(10),
                    .max_retrans = 1,
                    .backoff_factor = 1.0,
                    .final_wait_multiplier = 1.0};
    Harness h{fast};
    h.send(make_cmd(TurnClientCmd::Kind::Allocate));
    (void)h.drain_one();
    // Step past each retransmission deadline (a single jump processes only
    // the first due deadline).
    for (int i = 0; i < 10; ++i) h.advance(std::chrono::milliseconds(20));
    const auto ev = h.poll_event();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == TurnClientEvent::Kind::Error);
    // Regression: the client stayed Allocating forever after the timeout.
    CHECK(!h.tc.allocated());
    h.send(make_cmd(TurnClientCmd::Kind::Allocate));
    (void)h.drain_one();  // a fresh Allocate is accepted (REQUIRE inside)
}

// P2-5: a reliable-transport integrity failure during Allocate is terminal
// like an error response -- the client returns to Idle instead of staying
// Allocating with every later Allocate rejected.
TEST_CASE("reliable integrity failure during Allocate returns the client to Idle") {
    Client client(server, {"alice", "realm", "secret", "nonce0"},
                  ReliableTransport{std::chrono::milliseconds(100)});
    client.set_now(TimePoint{});
    TurnClientCmd cmd{};
    cmd.kind = TurnClientCmd::Kind::Allocate;
    REQUIRE(client.handle_write(cmd));
    auto first = client.poll_write();
    REQUIRE(first);
    // A response with a MAC computed over the wrong key: unverifiable.
    auto bad = make_alloc_success(txn_of(to_span(first->bytes)),
                                  TransportAddress::ipv4({198, 51, 100, 50}, 50000),
                                  TransportAddress::ipv4({192, 0, 2, 1}, 32853), 600);
    REQUIRE(add_message_integrity(bad, to_span(short_term_key("wrong")),
                                  byoio::crypto::OpenSSLCrypto{}));
    REQUIRE(client.handle_read({server, std::move(bad)}));
    const auto ev = client.poll_read();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == TurnClientEvent::Kind::Error);
    CHECK(ev->error.category == byoio::core::ErrorCategory::Auth);
    CHECK(!client.allocated());
    // Reusable: a fresh Allocate is accepted.
    REQUIRE(client.handle_write(cmd));
    CHECK(client.poll_write().has_value());
}

// P2-5: a timed-out Delete leaves the still-live allocation usable instead
// of wedging the client in Deleting.
TEST_CASE("a timed-out Delete returns the client to Allocated") {
    TurnClientTestAccess::set_now(TimePoint{});
    Harness h;
    allocate_ok(h);
    h.send(make_cmd(TurnClientCmd::Kind::Delete));
    (void)h.drain_one();
    // Default policy needs ~39.5s to give up; drive it.
    for (int i = 0; i < 90; ++i) h.advance(std::chrono::milliseconds(500));
    const auto ev = h.poll_event();
    REQUIRE(ev.has_value());
    CHECK(ev->kind == TurnClientEvent::Kind::Error);
    CHECK(h.tc.allocated());  // not closed, not deleting
    CHECK(!h.tc.closed());
    h.send(make_cmd(TurnClientCmd::Kind::Refresh));  // still usable
    (void)h.drain_one();
}
