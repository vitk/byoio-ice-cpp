// Password-algorithm negotiation in the long-term credential mechanism (RFC
// 8489 §9.2): the shared helpers, the server's nonce, and the STUN client
// against the STUN server. The TURN server and the TURN client have their
// cases beside their other authentication tests; all four go through the
// helpers in byoio/stun/auth.hpp, so each rule is pinned once here and once
// on the TURN wire.
//
// Everything runs on the real crypto provider. NullCrypto's HMAC is all zero
// bytes whatever the key, so it cannot tell the MD5 key from the SHA-256 one
// -- which is the whole of a password algorithm.
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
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
#include "byoio/stun/nonce.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/stun/server.hpp"
#include "common_support.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::test;

namespace {

using byoio::crypto::OpenSSLCrypto;
using RealServer = StunServerAgent<OpenSSLCrypto>;
using RealClient = StunClientTransaction<OpenSSLCrypto>;

inline OpenSSLCrypto crypto{};

const TransportAddress client = TransportAddress::ipv4({192, 0, 2, 1}, 32853);
// What the client takes for the server. The server is driven by hand and
// answers from here.
const TransportAddress endpoint = TransportAddress::ipv4({198, 51, 100, 1}, 3478);
constexpr std::string_view kRealm = "example.org";

// A policy that keeps passwords: it has a key under both algorithms.
class PasswordCreds : public CredentialPolicy {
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
class Ha1Creds : public CredentialPolicy {
public:
    [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view username,
                                                     std::string_view realm) const override {
        if (username != "alice") return std::nullopt;
        return long_term_key_md5(username, realm, "secret", crypto);
    }
};

// The key of `password` under `algorithm`, for "alice" in the realm.
Bytes key_of(std::string_view password, std::uint16_t algorithm) {
    return *long_term_key_for("alice", kRealm, password, algorithm, crypto);
}
Bytes md5_key() {
    return key_of("secret", kPwdAlgMd5);
}
Bytes sha256_key() {
    return key_of("secret", kPwdAlgSha256);
}

// A policy that keeps derived keys and, by default, has no password: one key
// per algorithm for "alice", as a server that stores them has (RFC 8489
// §18.5.1). A test gives a key bytes of its own, which tells a key that was
// kept from one derived from a password. The two older hooks hold nothing
// and count their calls.
class StoredKeysCreds : public CredentialPolicy {
public:
    mutable int stored_calls = 0;
    mutable int key_calls = 0;
    mutable int password_calls = 0;
    std::map<std::uint16_t, Bytes> keys{{kPwdAlgSha256, sha256_key()}, {kPwdAlgMd5, md5_key()}};
    std::optional<std::string> password;
    [[nodiscard]] std::vector<std::uint16_t> password_algorithms() const override {
        return {kPwdAlgSha256, kPwdAlgMd5};
    }
    [[nodiscard]] std::optional<Bytes> stored_long_term_key(
        std::string_view username, std::string_view realm, std::uint16_t algorithm) const override {
        ++stored_calls;
        if (username != "alice" || realm != kRealm) return std::nullopt;
        if (const auto it = keys.find(algorithm); it != keys.end()) return it->second;
        return std::nullopt;
    }
    [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view /*username*/,
                                                     std::string_view /*realm*/) const override {
        ++key_calls;
        return std::nullopt;
    }
    [[nodiscard]] std::optional<std::string> long_term_password(
        std::string_view /*username*/, std::string_view /*realm*/) const override {
        ++password_calls;
        return password;
    }
};

enum class Integrity { Sha1, Sha256 };

// Whether `raw` carries a `kind` signature that verifies under `key`.
bool verifies(ByteSpan raw, const Bytes& key, Integrity kind) {
    const auto verdict = kind == Integrity::Sha1
                             ? verify_message_integrity(raw, to_span(key), crypto)
                             : verify_message_integrity_sha256(raw, to_span(key), crypto);
    return verdict && verdict.value();
}

StunMessage decoded(ByteSpan raw) {
    auto message = decode(raw);
    REQUIRE(message);
    return message.value();
}

std::optional<std::uint16_t> error_code_of(const StunMessage& message) {
    for (const auto& a : message.attrs) {
        if (const auto* e = std::get_if<ErrorCode>(&a.value)) return e->code;
    }
    return std::nullopt;
}

Bytes bare_request(TxnId txn) {
    StunMessage m;
    m.method = kMethodBinding;
    m.txn_id = txn;
    return unwrap(encode(m));
}

// A Binding request of `username` under `nonce` that carries `pair`, signed
// with `integrity` under the key of `signed_as` -- by default the algorithm
// it names, or MD5 when it names none.
Bytes make_request(TxnId txn, std::string nonce, const AlgorithmPair& pair, Integrity integrity,
                   std::optional<std::uint16_t> signed_as = std::nullopt,
                   std::string_view username = "alice", std::string_view password = "secret") {
    StunMessage m;
    m.method = kMethodBinding;
    m.txn_id = txn;
    m.attrs.push_back({kAttrUsername, TextAttr{std::string{username}}});
    m.attrs.push_back({kAttrRealm, TextAttr{std::string{kRealm}}});
    m.attrs.push_back({kAttrNonce, TextAttr{std::move(nonce)}});
    add_algorithm_pair(m, pair);
    Bytes enc = unwrap(encode(m));
    // A number no key can be derived under (unassigned) signs with the MD5
    // key: what becomes of such a request is decided before its signature.
    const auto key =
        long_term_key_for(username, kRealm, password,
                          signed_as.value_or(pair.algorithm.value_or(kPwdAlgMd5)), crypto)
            .value_or(md5_key());
    const auto signed_ok = integrity == Integrity::Sha1
                               ? add_message_integrity(enc, to_span(key), crypto)
                               : add_message_integrity_sha256(enc, to_span(key), crypto);
    REQUIRE(signed_ok);
    return enc;
}

// A server's answer to one request.
Bytes deliver(RealServer& agent, Bytes request) {
    REQUIRE(agent.handle_read({client, std::move(request)}));
    auto out = agent.poll_write();
    REQUIRE(out.has_value());
    return out->bytes;
}

// What the server's first answer to a bare request says.
struct Challenge {
    std::string nonce;
    std::optional<std::vector<std::uint16_t>> algorithms;
    bool realm_is_default = false;
    bool signed_response = false;
    std::uint16_t code = 0;
};

// What `response`, a server's answer to a bare request, says.
Challenge challenge_of(const StunMessage& response) {
    Challenge out;
    out.code = error_code_of(response).value_or(0);
    out.nonce = text_of_attr(response, kAttrNonce).value_or("");
    out.realm_is_default =
        text_of_attr(response, kAttrRealm) == std::optional<std::string>{std::string{kRealm}};
    if (const auto list = password_algorithms_of(response)) out.algorithms = algorithms_of(*list);
    out.signed_response = has_stun_attr(response, kAttrMessageIntegrity) ||
                          has_stun_attr(response, kAttrMessageIntegritySha256);
    return out;
}

// A server's answer to a bare request: its challenge.
Challenge challenge_of(RealServer& agent) {
    return challenge_of(decoded(to_span(deliver(agent, bare_request(random_txn_id(crypto))))));
}

// The same, from a server the test needs nothing more of.
template <class Policy>
Challenge challenge_from(Policy& creds) {
    RealServer agent{&creds};
    agent.set_now(TimePoint{});
    return challenge_of(agent);
}

// ---- what the client sends, and what it is given ----

// A client on `cmd`.
struct ClientHarness {
    RealClient tc;
    explicit ClientHarness(StunClientCmd cmd = {}, RetxPolicy rp = kDefaultRetxPolicy)
        : tc(StunClientCmd{}, rp, TimePoint{}) {
        cmd.server = endpoint;
        REQUIRE(tc.handle_write(std::move(cmd)));
    }
    Bytes take_request() {
        auto out = tc.poll_write();
        REQUIRE(out.has_value());
        return out->bytes;
    }
    bool has_request() { return tc.poll_write().has_value(); }
    void deliver(Bytes bytes) { REQUIRE(tc.handle_read({endpoint, std::move(bytes)})); }
};

StunClientCmd long_term_cmd() {
    StunClientCmd cmd;
    cmd.username = "alice";
    cmd.password = "secret";
    cmd.long_term = true;
    return cmd;
}

// A 401 or a 438 from a server that supports RFC 8489: the realm, a nonce,
// and -- where `list` is set -- the algorithms it offers.
Bytes make_challenge(TxnId txn, std::uint16_t code, std::string nonce,
                     const std::optional<PwdAlgorithms>& list) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Error;
    m.txn_id = txn;
    m.attrs.push_back(
        {kAttrErrorCode, ErrorCode{code, code == 401 ? "Unauthenticated" : "Stale Nonce"}});
    m.attrs.push_back({kAttrRealm, TextAttr{std::string{kRealm}}});
    m.attrs.push_back({kAttrNonce, TextAttr{std::move(nonce)}});
    if (list) m.attrs.push_back({kAttrPasswordAlgorithms, *list});
    return unwrap(encode(m));
}

// A Binding success for `client`, signed with `kind` under `key`.
Bytes make_success(TxnId txn, Integrity kind, const Bytes& key,
                   std::optional<std::string> nonce = std::nullopt) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Success;
    m.txn_id = txn;
    m.attrs.push_back({kAttrXorMappedAddress, XorMappedAddr{client}});
    if (nonce) m.attrs.push_back({kAttrNonce, TextAttr{std::move(*nonce)}});
    Bytes enc = unwrap(encode(m));
    const auto signed_ok = kind == Integrity::Sha1
                               ? add_message_integrity(enc, to_span(key), crypto)
                               : add_message_integrity_sha256(enc, to_span(key), crypto);
    REQUIRE(signed_ok);
    return enc;
}

// Nonces as canned challenges carry them. A client reads only the cookie.
const std::string kAnnouncing = "obMatJos2gAAA" + std::string(40, 'q');
const std::string kPlain = "nonce123";
const std::string kSilent = "obMatJos2AAAA" + std::string(40, 'q');

// SHA-256 behind an unassigned algorithm that has parameters of its own: the
// first supported one is SHA-256, and the list has to go back as it came.
PwdAlgorithms listed_sha256() {
    PwdAlgorithms list;
    list.algs.push_back({0x7fff, Bytes{std::byte{1}, std::byte{2}}});
    list.algs.push_back({kPwdAlgSha256, {}});
    list.algs.push_back({kPwdAlgMd5, {}});
    return list;
}
PwdAlgorithms listed_unsupported() {
    return pwd_list({0x7fff});
}

struct SentRequest {
    StunMessage message;
    std::optional<PwdAlgorithms> list;
    std::optional<std::uint16_t> algorithm;
    std::size_t sha1 = 0;
    std::size_t sha256 = 0;
    std::string nonce;
};

SentRequest read_request(const Bytes& raw) {
    SentRequest out;
    out.message = decoded(to_span(raw));
    if (auto list = password_algorithms_of(out.message)) out.list = std::move(list);
    out.algorithm = password_algorithm_of(out.message);
    out.sha1 = count_attr(out.message, kAttrMessageIntegrity);
    out.sha256 = count_attr(out.message, kAttrMessageIntegritySha256);
    out.nonce = text_of_attr(out.message, kAttrNonce).value_or("");
    return out;
}

// A request that negotiated `algorithm` out of `list`: it carries the list
// as it came, names the algorithm, and is signed with
// MESSAGE-INTEGRITY-SHA256 under that algorithm's key -- with no
// MESSAGE-INTEGRITY beside it.
void check_negotiated(const Bytes& raw, const PwdAlgorithms& list, std::uint16_t algorithm) {
    const auto sent = read_request(raw);
    REQUIRE(sent.list);
    CHECK(*sent.list == list);
    CHECK(sent.algorithm == algorithm);
    CHECK(sent.sha256 == 1);
    CHECK(sent.sha1 == 0);
    CHECK(verifies(to_span(raw), key_of("secret", algorithm), Integrity::Sha256));
    CHECK(text_of_attr(sent.message, kAttrUsername) == std::optional<std::string>{"alice"});
}

// The client's refusal of a challenge, as an event: `code` back, an
// authentication error saying `why`, nothing more to send.
void check_refused(ClientHarness& h, std::uint16_t code, std::string_view why) {
    CHECK_FALSE(h.has_request());
    REQUIRE(h.tc.done());
    const auto event = h.tc.poll_read();
    REQUIRE(event);
    CHECK(event->kind == StunClientEvent::Kind::Error);
    CHECK(event->error_code == code);
    CHECK(event->error.category == ErrorCategory::Auth);
    CHECK(event->error.message == std::optional<std::string>{std::string{why}});
}

}  // namespace

// ---- The helpers both servers and both clients go through ----

TEST_SUITE(
    "Password algorithms: keys, attributes and the nonce cookie (RFC 8489 §9.2, §18.1, "
    "§18.5.1)") {
    TEST_CASE("the nonce cookie carries the feature bits, most significant bit first") {
        // RFC 8489 §9.2 has bit 0 "as the most significant bit of the first
        // byte", and §18.1 makes it Password algorithms.
        CHECK(kNonceCookie == "obMatJos2");
        CHECK(nonce_cookie({std::byte{0x80}, std::byte{0}, std::byte{0}}) == "obMatJos2gAAA");
        CHECK(nonce_cookie({std::byte{0}, std::byte{0}, std::byte{0}}) == "obMatJos2AAAA");
        CHECK(nonce_cookie({std::byte{0x80}, std::byte{0}, std::byte{0}}).size() == 13);
        const auto sample = nonce_security_features("obMatJos2AAACf//499k954d6OL34oL9FSTvy64sA");
        REQUIRE(sample);
        // Appendix B.1's sample nonce, decoded as it is: bits 21 and 22.
        CHECK(*sample == std::array<std::byte, 3>{std::byte{0}, std::byte{0}, std::byte{2}});
        CHECK_FALSE(nonce_security_features("obMatJos2").has_value());
        CHECK_FALSE(nonce_security_features("obMatJos2AAA").has_value());  // 11 characters
        CHECK(nonce_security_features("obMatJos2AAAA").has_value());  // a cookie, and only that
        CHECK_FALSE(nonce_security_features("obMatJos2A*AAA").has_value());
    }

    TEST_CASE("a nonce announces password algorithms exactly when its cookie's first bit is set") {
        CHECK(nonce_announces_password_algorithms(kAnnouncing));
        CHECK(nonce_announces_password_algorithms("obMatJos2/QAA" + std::string(30, 'q')));
        CHECK_FALSE(nonce_announces_password_algorithms(kSilent));
        CHECK_FALSE(nonce_announces_password_algorithms("obMatJos2QAAB" + std::string(30, 'q')));
        CHECK_FALSE(nonce_announces_password_algorithms("obMatJos2AAAC" + std::string(30, 'q')));
        CHECK_FALSE(nonce_announces_password_algorithms(kPlain));
        CHECK_FALSE(nonce_announces_password_algorithms(""));
        CHECK_FALSE(nonce_announces_password_algorithms("byoio1:AAAAAAAA"));
    }

    TEST_CASE(
        "a long-term key is derived under MD5 and under SHA-256, and under no other "
        "algorithm") {
        CHECK(password_algorithm_supported(kPwdAlgMd5));
        CHECK(password_algorithm_supported(kPwdAlgSha256));
        CHECK_FALSE(password_algorithm_supported(0x0000));
        CHECK_FALSE(password_algorithm_supported(0x0003));
        const auto md5 = long_term_key_for("alice", "example.org", "secret", kPwdAlgMd5, crypto);
        const auto sha = long_term_key_for("alice", "example.org", "secret", kPwdAlgSha256, crypto);
        REQUIRE(md5);
        REQUIRE(sha);
        CHECK(*md5 == long_term_key_md5("alice", "example.org", "secret", crypto));
        CHECK(*sha == long_term_key_sha256("alice", "example.org", "secret", crypto));
        // §18.5.1.1: "The key length is 16 bytes"; §18.5.1.2 says 32.
        CHECK(md5->size() == 16);
        CHECK(sha->size() == 32);
        CHECK_FALSE(long_term_key_for("alice", "example.org", "secret", 0x0003, crypto));
    }

    TEST_CASE("PASSWORD-ALGORITHMS and PASSWORD-ALGORITHM are read back as they were written") {
        // The second entry keeps its parameters through the wire.
        PwdAlgorithms list;
        list.algs.push_back({kPwdAlgSha256, {}});
        list.algs.push_back({0x7fff, Bytes{std::byte{1}, std::byte{2}}});
        StunMessage m;
        add_password_algorithm_attributes(m, list, kPwdAlgMd5);
        const auto back = decoded(to_span(unwrap(encode(m))));
        CHECK(password_algorithms_of(back) == list);
        CHECK(password_algorithm_of(back) == kPwdAlgMd5);
        CHECK((algorithms_of(*password_algorithms_of(back)) ==
               std::vector<std::uint16_t>{kPwdAlgSha256, 0x7fff}));
        CHECK(request_names_password_algorithm(back));
        CHECK(request_password_algorithm(back) == kPwdAlgMd5);
        CHECK_FALSE(password_algorithms_of(StunMessage{}).has_value());
        CHECK_FALSE(password_algorithm_of(StunMessage{}).has_value());
        CHECK_FALSE(request_names_password_algorithm(StunMessage{}));
        CHECK(request_password_algorithm(StunMessage{}) == kPwdAlgMd5);

        // Replacing takes the earlier pair out first.
        StunMessage twice = back;
        replace_password_algorithm_attributes(twice, pwd_list({kPwdAlgMd5}), kPwdAlgMd5);
        CHECK(count_attr(twice, kAttrPasswordAlgorithms) == 1);
        CHECK(count_attr(twice, kAttrPasswordAlgorithm) == 1);
        CHECK(password_algorithm_of(twice) == kPwdAlgMd5);

        // A list agrees with what the nonce was issued with when it is the
        // same algorithms in the same order, bare, and it names one of them.
        const auto issued = pwd_list({kPwdAlgSha256, 0x7fff});
        StunMessage echoed;
        add_algorithm_pair(echoed, {issued, kPwdAlgSha256});
        CHECK(password_algorithms_agree(echoed, {kPwdAlgSha256, 0x7fff}));
        CHECK_FALSE(password_algorithms_agree(echoed, {0x7fff, kPwdAlgSha256}));
        CHECK_FALSE(password_algorithms_agree(echoed, {kPwdAlgSha256}));
        StunMessage outsider;
        add_algorithm_pair(outsider, {list, 1});
        CHECK_FALSE(password_algorithms_agree(outsider, {kPwdAlgSha256, 0x7fff}));
        StunMessage bare;
        add_algorithm_pair(bare, {pwd_list({kPwdAlgSha256}), kPwdAlgSha256});
        CHECK(password_algorithms_agree(bare, {kPwdAlgSha256}));
        CHECK_FALSE(password_algorithms_agree(StunMessage{}, {}));
        // An entry with parameters is another value, though its number is one
        // of the issued.
        StunMessage padded;
        PwdAlgorithms with_parameters;
        with_parameters.algs.push_back({kPwdAlgSha256, Bytes{std::byte{9}}});
        with_parameters.algs.push_back({0x7fff, {}});
        add_algorithm_pair(padded, {with_parameters, kPwdAlgSha256});
        CHECK_FALSE(password_algorithms_agree(padded, {kPwdAlgSha256, 0x7fff}));
    }

    TEST_CASE("a policy's offered list keeps what a key can be derived for, each once, in order") {
        struct Policy {
            std::vector<std::uint16_t> listed;
            [[nodiscard]] std::vector<std::uint16_t> password_algorithms() const { return listed; }
        } policy;
        policy.listed = {kPwdAlgMd5, 0x7fff, kPwdAlgSha256, kPwdAlgMd5, kPwdAlgSha256};
        CHECK((offered_password_algorithms(policy) ==
               std::vector<std::uint16_t>{kPwdAlgMd5, kPwdAlgSha256}));
        policy.listed = {0x0000, 0x0003};
        CHECK(offered_password_algorithms(policy).empty());
        CHECK((CredentialPolicy{}.password_algorithms() == std::vector<std::uint16_t>{kPwdAlgMd5}));
        CHECK_FALSE(CredentialPolicy{}.long_term_password("alice", "example.org").has_value());
    }

    TEST_CASE(
        "a server's key comes from long_term_key for MD5 and from long_term_password "
        "otherwise") {
        struct Policy : CredentialPolicy {
            mutable int key_calls = 0;
            mutable int password_calls = 0;
            bool keeps_ha1 = true;
            bool keeps_password = true;
            [[nodiscard]] std::optional<Bytes> long_term_key(
                std::string_view username, std::string_view /*realm*/) const override {
                ++key_calls;
                if (!keeps_ha1 || username != "alice") return std::nullopt;
                return Bytes(16, std::byte{0x11});
            }
            [[nodiscard]] std::optional<std::string> long_term_password(
                std::string_view username, std::string_view /*realm*/) const override {
                ++password_calls;
                if (!keeps_password || username != "alice") return std::nullopt;
                return "secret";
            }
        } policy;
        const Bytes ha1(16, std::byte{0x11});
        // MD5 is H(A1)'s, and nothing is derived.
        CHECK(long_term_key_of(policy, "alice", kRealm, kPwdAlgMd5, crypto) == ha1);
        CHECK(policy.key_calls == 1);
        CHECK(policy.password_calls == 0);
        // SHA-256 comes from the password: H(A1) cannot make it.
        CHECK(long_term_key_of(policy, "alice", kRealm, kPwdAlgSha256, crypto) == sha256_key());
        CHECK(policy.key_calls == 1);
        CHECK(policy.password_calls == 1);
        // An algorithm no key can be derived under.
        CHECK_FALSE(long_term_key_of(policy, "alice", kRealm, 0x0003, crypto).has_value());
        // A user the policy knows nothing of.
        CHECK_FALSE(long_term_key_of(policy, "bob", kRealm, kPwdAlgMd5, crypto).has_value());
        CHECK_FALSE(long_term_key_of(policy, "bob", kRealm, kPwdAlgSha256, crypto).has_value());
        // H(A1) alone: MD5 and nothing else.
        policy.keeps_password = false;
        CHECK(long_term_key_of(policy, "alice", kRealm, kPwdAlgMd5, crypto) == ha1);
        CHECK_FALSE(long_term_key_of(policy, "alice", kRealm, kPwdAlgSha256, crypto).has_value());
        // The password alone: MD5 is derived from it.
        policy.keeps_ha1 = false;
        policy.keeps_password = true;
        CHECK(long_term_key_of(policy, "alice", kRealm, kPwdAlgMd5, crypto) == md5_key());
        CHECK(long_term_key_of(policy, "alice", kRealm, kPwdAlgSha256, crypto) == sha256_key());
    }

    TEST_CASE(
        "a server's key is the one the policy keeps under the algorithm, for either algorithm, "
        "and a password is asked for only when it keeps none") {
        StoredKeysCreds creds;
        // Keys of the policy's own: not what the password derives.
        const Bytes kept_sha256(32, std::byte{0x22});
        const Bytes kept_md5(16, std::byte{0x11});
        creds.keys[kPwdAlgSha256] = kept_sha256;
        creds.keys[kPwdAlgMd5] = kept_md5;
        // With no password, under either algorithm.
        CHECK(long_term_key_of(creds, "alice", kRealm, kPwdAlgSha256, crypto) == kept_sha256);
        CHECK(long_term_key_of(creds, "alice", kRealm, kPwdAlgMd5, crypto) == kept_md5);
        CHECK(creds.password_calls == 0);
        // With the password as well: the key it keeps still comes first.
        creds.password = "secret";
        CHECK(long_term_key_of(creds, "alice", kRealm, kPwdAlgSha256, crypto) == kept_sha256);
        CHECK(creds.password_calls == 0);
        // Where it keeps no key for the user under the algorithm, the
        // password is asked for and a key derived from it.
        creds.keys.erase(kPwdAlgMd5);
        CHECK(long_term_key_of(creds, "alice", kRealm, kPwdAlgMd5, crypto) == md5_key());
        CHECK(creds.password_calls == 1);
        // Without the password either: nothing -- and the older key was never
        // asked for.
        creds.password.reset();
        CHECK_FALSE(long_term_key_of(creds, "alice", kRealm, kPwdAlgMd5, crypto).has_value());
        CHECK_FALSE(long_term_key_of(creds, "bob", kRealm, kPwdAlgSha256, crypto).has_value());
        CHECK_FALSE(
            long_term_key_of(creds, "alice", "other.org", kPwdAlgSha256, crypto).has_value());
        CHECK(creds.key_calls == 0);
    }

    TEST_CASE(
        "stored_long_term_key's default is long_term_key for MD5 and nothing otherwise, so a "
        "policy written on the old hook alone serves what it did") {
        // The base class keeps nothing, and offers MD5 alone.
        const CredentialPolicy base;
        CHECK_FALSE(base.stored_long_term_key("alice", kRealm, kPwdAlgMd5).has_value());
        CHECK_FALSE(base.stored_long_term_key("alice", kRealm, kPwdAlgSha256).has_value());
        CHECK((base.password_algorithms() == std::vector<std::uint16_t>{kPwdAlgMd5}));
        // H(A1) under MD5 and nothing under SHA-256; MD5 alone offered.
        Ha1Creds creds;
        CHECK(creds.stored_long_term_key("alice", kRealm, kPwdAlgMd5) == md5_key());
        CHECK_FALSE(creds.stored_long_term_key("alice", kRealm, kPwdAlgSha256).has_value());
        CHECK_FALSE(creds.stored_long_term_key("bob", kRealm, kPwdAlgMd5).has_value());
        CHECK((creds.password_algorithms() == std::vector<std::uint16_t>{kPwdAlgMd5}));
        // Through the lookup, the same.
        CHECK(long_term_key_of(creds, "alice", kRealm, kPwdAlgMd5, crypto) == md5_key());
        CHECK_FALSE(long_term_key_of(creds, "alice", kRealm, kPwdAlgSha256, crypto).has_value());
    }

    TEST_CASE("no key is served under an algorithm no key can be derived under, kept or not") {
        StoredKeysCreds creds;
        // The policy would have one: a table can hold any number.
        creds.keys[0x0003] = Bytes(16, std::byte{0x33});
        CHECK_FALSE(long_term_key_of(creds, "alice", kRealm, 0x0003, crypto).has_value());
        // The policy was not asked.
        CHECK(creds.stored_calls == 0);
    }

    TEST_CASE(
        "what a challenge tells a client: the first supported algorithm, and when to refuse") {
        StunMessage listed;
        add_algorithm_pair(listed, {pwd_list({0x7fff, kPwdAlgSha256, kPwdAlgMd5}), 0x7fff});
        // §9.2.5 has the client name "the first algorithm supported on the list".
        const auto read = read_challenge_algorithms(listed, kAnnouncing);
        REQUIRE(read.listed);
        CHECK((algorithms_of(*read.listed) ==
               std::vector<std::uint16_t>{0x7fff, kPwdAlgSha256, kPwdAlgMd5}));
        CHECK(read.algorithm == kPwdAlgSha256);
        CHECK_FALSE(read.refuse);

        // The nonce still announces the feature, and the list is gone.
        const auto dropped = read_challenge_algorithms(StunMessage{}, kAnnouncing);
        CHECK(dropped.refuse);
        CHECK(dropped.refusal == kRefusalDroppedAlgorithms);
        CHECK_FALSE(dropped.listed.has_value());

        // A list with nothing a key can be derived for.
        StunMessage unsupported;
        add_algorithm_pair(unsupported, {pwd_list({0x7fff}), 0x7fff});
        const auto odd = read_challenge_algorithms(unsupported, kAnnouncing);
        CHECK(odd.refuse);
        CHECK(odd.refusal == kRefusalUnsupportedAlgorithms);
        REQUIRE(odd.listed);

        // No list under a nonce that announces nothing: nothing to refuse.
        const auto plain = read_challenge_algorithms(StunMessage{}, kPlain);
        CHECK_FALSE(plain.refuse);
        CHECK_FALSE(plain.listed.has_value());
        CHECK_FALSE(read_challenge_algorithms(StunMessage{}, kSilent).refuse);
        // A list under a nonce that announces nothing is followed all the same.
        const auto unannounced = read_challenge_algorithms(listed, kSilent);
        CHECK_FALSE(unannounced.refuse);
        CHECK(unannounced.algorithm == kPwdAlgSha256);
    }
}

// ---- The server's nonce ----

TEST_SUITE("ServerNonces: the nonce cookie and the offered algorithms (RFC 8489 §9.2, §14.10)") {
    TEST_CASE(
        "a nonce remembers the algorithms it was issued with, and its cookie announces them") {
        ServerNonces<OpenSSLCrypto> nonces{crypto};
        const auto now = TimePoint{} + std::chrono::seconds{1'700'000'000};
        const std::vector<std::uint16_t> two{kPwdAlgSha256, kPwdAlgMd5};
        const auto token = nonces.issue(client, now, crypto, two);
        CHECK(token.size() == 115);
        CHECK(token.starts_with("obMatJos2gAAA"));
        std::vector<std::uint16_t> offered{99};
        REQUIRE(nonces.valid(token, client, now, crypto, offered));
        CHECK(offered == two);
        CHECK(nonces.issued_with(token, crypto) == two);

        // No list: nothing announced, and the token is shorter.
        const auto bare = nonces.issue(client, now, crypto);
        CHECK(bare.size() == 109);
        CHECK(bare.starts_with("obMatJos2AAAA"));
        CHECK_FALSE(nonce_announces_password_algorithms(bare));
        REQUIRE(nonces.issued_with(bare, crypto));
        CHECK(nonces.issued_with(bare, crypto)->empty());
        REQUIRE(nonces.valid(bare, client, now, crypto, offered));
        CHECK(offered.empty());

        // Six fit the budget and a seventh is left out. §14.10: "The NONCE
        // attribute MUST be fewer than 128 characters".
        const std::vector<std::uint16_t> seven{1, 2, 3, 4, 5, 6, 7};
        const auto capped = nonces.issue(client, now, crypto, seven);
        CHECK(capped.size() == 125);
        CHECK(capped.size() < 128);
        CHECK(kMaxOfferedPasswordAlgorithms == 6);
        const auto remembered = nonces.issued_with(capped, crypto);
        REQUIRE(remembered);
        CHECK(*remembered == std::vector<std::uint16_t>({1, 2, 3, 4, 5, 6}));
    }

    TEST_CASE("the cookie and the list are under the nonce's MAC") {
        ServerNonces<OpenSSLCrypto> nonces{crypto};
        const auto now = TimePoint{} + std::chrono::seconds{1'700'000'000};
        const auto issued = nonces.issue(client, now, crypto, {kPwdAlgSha256, kPwdAlgMd5});
        std::string token = issued;
        SUBCASE("the cookie stops announcing the list the body holds") {
            token[9] = 'A';
        }
        SUBCASE("the cookie gains an unassigned feature") {
            token[12] = 'B';
        }
        SUBCASE("the body is changed") {
            // A character in a full four-character group, so the change is a byte.
            token[20] = token[20] == 'A' ? 'B' : 'A';
        }
        CHECK(token != issued);
        CHECK_FALSE(nonces.valid(token, client, now, crypto));
        CHECK_FALSE(nonces.issued_with(token, crypto).has_value());
    }

    TEST_CASE("a cookie that contradicts its list is refused even where the MAC cannot") {
        // NullCrypto's MAC is the same whatever it signs, so this is the
        // check on its own: the cookie must say what the body holds.
        byoio::crypto::NullCrypto constant{};
        ServerNonces<byoio::crypto::NullCrypto> nonces{constant};
        const auto now = TimePoint{};
        std::string token = nonces.issue(client, now, constant, {kPwdAlgMd5});
        REQUIRE(nonces.valid(token, client, now, constant));
        token[9] = 'A';  // the cookie announces nothing; the body still lists one
        CHECK_FALSE(nonces.valid(token, client, now, constant));
        CHECK_FALSE(nonces.issued_with(token, constant).has_value());
        std::string bare = nonces.issue(client, now, constant);
        REQUIRE(nonces.valid(bare, client, now, constant));
        bare[9] = 'g';  // announces a list; the body lists none
        CHECK_FALSE(nonces.valid(bare, client, now, constant));
    }

    TEST_CASE("a nonce is bound to its source and to its hour, with a list or without") {
        ServerNonces<OpenSSLCrypto> nonces{crypto};
        const auto now = TimePoint{};
        for (const auto& offered :
             {std::vector<std::uint16_t>{}, std::vector<std::uint16_t>{kPwdAlgSha256}}) {
            const auto token = nonces.issue(client, now, crypto, offered);
            const auto other = TransportAddress::ipv4({192, 0, 2, 2}, client.port);
            CHECK(nonces.valid(token, client, now, crypto));
            CHECK(nonces.valid(token, client, now + std::chrono::minutes(59), crypto));
            CHECK_FALSE(nonces.valid(token, client, now + std::chrono::hours(1), crypto));
            CHECK_FALSE(nonces.valid(token, other, now, crypto));
            // The source and the hour are not what the list is read from.
            const auto list = nonces.issued_with(token, crypto);
            REQUIRE(list);
            CHECK(*list == offered);
            CHECK_FALSE(nonces.valid(token + "AAAA", client, now, crypto));
            CHECK_FALSE(nonces.valid(token.substr(0, token.size() - 4), client, now, crypto));
        }
    }
}

// ---- The STUN server ----

TEST_SUITE("StunServerAgent: password algorithms (RFC 8489 §9.2.4)") {
    TEST_CASE(
        "a challenge lists the policy's algorithms under a nonce cookie that announces them") {
        Challenge challenge;
        SUBCASE("a policy that keeps H(A1) alone lists MD5") {
            Ha1Creds creds;
            challenge = challenge_from(creds);
            CHECK(challenge.algorithms == std::vector<std::uint16_t>{kPwdAlgMd5});
        }
        SUBCASE("a policy that keeps passwords lists both, most preferred first") {
            PasswordCreds creds;
            challenge = challenge_from(creds);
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
        PasswordCreds creds;
        creds.algorithms.clear();
        const auto challenge = challenge_from(creds);
        CHECK(challenge.code == 401);
        CHECK(challenge.realm_is_default);
        CHECK_FALSE(challenge.algorithms.has_value());
        CHECK(challenge.nonce.starts_with("obMatJos2AAAA"));
        CHECK_FALSE(nonce_announces_password_algorithms(challenge.nonce));
    }

    TEST_CASE(
        "a request naming an algorithm is authenticated with that algorithm's key, and "
        "answered with MESSAGE-INTEGRITY-SHA256") {
        PasswordCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
        REQUIRE(challenge.algorithms);
        std::uint16_t named = kPwdAlgSha256;
        Bytes key = sha256_key();
        Bytes other_key = md5_key();
        SUBCASE("SHA-256, the first on the list") {}
        SUBCASE("MD5, the second") {
            named = kPwdAlgMd5;
            key = md5_key();
            other_key = sha256_key();
        }
        const auto raw = deliver(
            agent, make_request(random_txn_id(crypto), challenge.nonce,
                                {pwd_list(*challenge.algorithms), named}, Integrity::Sha256));
        const auto response = decoded(to_span(raw));
        CHECK(response.cls == MsgClass::Success);
        // §9.2.4: "Any response generated by the server MUST include the MESSAGE-
        // INTEGRITY-SHA256 attribute, computed using the username and password
        // utilized to authenticate the request".
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == 1);
        CHECK(count_attr(response, kAttrMessageIntegrity) == 0);
        CHECK(verifies(raw, key, Integrity::Sha256));
        // Under the other algorithm's key the same signature does not verify.
        CHECK_FALSE(verifies(raw, other_key, Integrity::Sha256));
    }

    TEST_CASE(
        "a request naming neither attribute is processed as MD5 and answered with "
        "MESSAGE-INTEGRITY") {
        PasswordCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
        const auto raw = deliver(
            agent, make_request(random_txn_id(crypto), challenge.nonce, {}, Integrity::Sha1));
        const auto response = decoded(to_span(raw));
        CHECK(response.cls == MsgClass::Success);
        CHECK(count_attr(response, kAttrMessageIntegrity) == 1);
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == 0);
        CHECK(verifies(raw, md5_key(), Integrity::Sha1));
    }

    TEST_CASE(
        "a policy that keeps derived keys alone serves a request naming either algorithm, signed "
        "under the key it keeps") {
        StoredKeysCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
        REQUIRE(challenge.algorithms);
        CHECK((*challenge.algorithms == std::vector<std::uint16_t>{kPwdAlgSha256, kPwdAlgMd5}));
        std::uint16_t named = kPwdAlgSha256;
        Bytes key = sha256_key();
        Bytes other_key = md5_key();
        SUBCASE("SHA-256, the first on the list") {}
        SUBCASE("MD5, the second") {
            named = kPwdAlgMd5;
            key = md5_key();
            other_key = sha256_key();
        }
        const auto raw = deliver(
            agent, make_request(random_txn_id(crypto), challenge.nonce,
                                {pwd_list(*challenge.algorithms), named}, Integrity::Sha256));
        const auto response = decoded(to_span(raw));
        CHECK(response.cls == MsgClass::Success);
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == 1);
        CHECK(count_attr(response, kAttrMessageIntegrity) == 0);
        CHECK(verifies(raw, key, Integrity::Sha256));
        CHECK_FALSE(verifies(raw, other_key, Integrity::Sha256));
        // Neither the older key nor a password was asked for.
        CHECK(creds.key_calls == 0);
        CHECK(creds.password_calls == 0);
    }

    TEST_CASE(
        "a policy that keeps derived keys alone serves a request naming neither attribute as "
        "MD5, signed with MESSAGE-INTEGRITY") {
        StoredKeysCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
        const auto raw = deliver(
            agent, make_request(random_txn_id(crypto), challenge.nonce, {}, Integrity::Sha1));
        const auto response = decoded(to_span(raw));
        CHECK(response.cls == MsgClass::Success);
        CHECK(count_attr(response, kAttrMessageIntegrity) == 1);
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == 0);
        CHECK(verifies(raw, md5_key(), Integrity::Sha1));
        CHECK_FALSE(verifies(raw, sha256_key(), Integrity::Sha1));
        CHECK(creds.key_calls == 0);
        CHECK(creds.password_calls == 0);
    }

    TEST_CASE(
        "a request naming an algorithm the user keeps no key under is a 401 that carries the "
        "list, when the policy has no password either") {
        StoredKeysCreds creds;
        std::uint16_t named = kPwdAlgMd5;
        SUBCASE("MD5, which it stopped keeping") {
            creds.keys.erase(kPwdAlgMd5);
        }
        SUBCASE("SHA-256, which it stopped keeping") {
            named = kPwdAlgSha256;
            creds.keys.erase(kPwdAlgSha256);
        }
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
        REQUIRE(challenge.algorithms);
        const auto raw = deliver(
            agent, make_request(random_txn_id(crypto), challenge.nonce,
                                {pwd_list(*challenge.algorithms), named}, Integrity::Sha256));
        const auto response = decoded(to_span(raw));
        CHECK(response.cls == MsgClass::Error);
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{401});
        // §9.2.4: "The response MUST include a PASSWORD-ALGORITHMS attribute."
        CHECK(password_algorithms_of(response) == pwd_list(*challenge.algorithms));
        CHECK(text_of_attr(response, kAttrRealm) ==
              std::optional<std::string>{std::string{kRealm}});
        CHECK(text_of_attr(response, kAttrNonce).has_value());
    }

    TEST_CASE(
        "under a nonce that announces algorithms, a request naming them has to echo its "
        "list and pick from it") {
        PasswordCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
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
        SUBCASE("an entry that gained parameters") {
            PwdAlgorithms padded;
            padded.algs.push_back({kPwdAlgSha256, Bytes{std::byte{9}}});
            padded.algs.push_back({kPwdAlgMd5, {}});
            pair.list = padded;
        }
        const auto response = decoded(to_span(deliver(
            agent, make_request(random_txn_id(crypto), challenge.nonce, pair, Integrity::Sha256))));
        CHECK(response.cls == MsgClass::Error);
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{400});
        // Nothing in it to retry with.
        CHECK_FALSE(text_of_attr(response, kAttrNonce).has_value());
    }

    TEST_CASE("a wrong key under a named algorithm is a 401 that carries the algorithms") {
        PasswordCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
        REQUIRE(challenge.algorithms);
        // Names SHA-256; signed with the MD5 key.
        const auto raw =
            deliver(agent, make_request(random_txn_id(crypto), challenge.nonce,
                                        {pwd_list(*challenge.algorithms), kPwdAlgSha256},
                                        Integrity::Sha256, kPwdAlgMd5));
        const auto response = decoded(to_span(raw));
        CHECK(response.cls == MsgClass::Error);
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{401});
        // §9.2.4: "The response MUST include a PASSWORD-ALGORITHMS attribute."
        CHECK(password_algorithms_of(response) == pwd_list(*challenge.algorithms));
        CHECK(text_of_attr(response, kAttrRealm) ==
              std::optional<std::string>{std::string{kRealm}});
        CHECK(text_of_attr(response, kAttrNonce).has_value());
    }

    TEST_CASE(
        "a user the policy does not know gets a 401 that carries the algorithms, whatever "
        "algorithm the request names") {
        PasswordCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
        REQUIRE(challenge.algorithms);
        const auto response = decoded(to_span(
            deliver(agent, make_request(random_txn_id(crypto), challenge.nonce,
                                        {pwd_list(*challenge.algorithms), kPwdAlgSha256},
                                        Integrity::Sha256, std::nullopt, "bob", "secret"))));
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{401});
        CHECK(password_algorithms_of(response) == pwd_list(*challenge.algorithms));
    }

    TEST_CASE("a disagreeing pair is a 400 before the username is looked at") {
        PasswordCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
        REQUIRE(challenge.algorithms);
        // The list is not the nonce's, and the user is unknown as well.
        const auto response = decoded(to_span(
            deliver(agent, make_request(random_txn_id(crypto), challenge.nonce,
                                        {pwd_list({kPwdAlgMd5, kPwdAlgSha256}), kPwdAlgSha256},
                                        Integrity::Sha256, std::nullopt, "bob", "secret"))));
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{400});
    }

    TEST_CASE(
        "under a nonce that announces nothing, a request names an algorithm at its own risk") {
        PasswordCreds creds;
        creds.algorithms.clear();
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
        std::optional<std::uint16_t> expected_code;
        SUBCASE("one a key can be derived for is served") {
            expected_code = std::nullopt;
        }
        SUBCASE("one no key can be derived for is a 401") {
            expected_code = 401;
        }
        std::uint16_t named = expected_code ? 0x7fff : kPwdAlgSha256;
        const auto raw =
            deliver(agent, make_request(random_txn_id(crypto), challenge.nonce,
                                        {pwd_list({named}), named}, Integrity::Sha256));
        const auto response = decoded(to_span(raw));
        CHECK(response.cls == (expected_code ? MsgClass::Error : MsgClass::Success));
        CHECK(error_code_of(response) == expected_code);
        if (!expected_code) CHECK(verifies(raw, sha256_key(), Integrity::Sha256));
    }

    TEST_CASE("a nonce that is not the server's is stale, not a 400") {
        PasswordCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        RealServer other{&creds};
        other.set_now(TimePoint{});
        // The same policy, so the list is the one this server offers too.
        const auto foreign = challenge_of(other);
        REQUIRE(foreign.algorithms);
        const auto response = decoded(
            to_span(deliver(agent, make_request(random_txn_id(crypto), foreign.nonce,
                                                {pwd_list(*foreign.algorithms), kPwdAlgSha256},
                                                Integrity::Sha256))));
        CHECK(response.cls == MsgClass::Error);
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{438});
    }

    TEST_CASE(
        "the 438 of a stale nonce lists the algorithms and is signed with the request's key") {
        PasswordCreds creds;
        RealServer agent{&creds};
        agent.set_now(TimePoint{});
        const auto challenge = challenge_of(agent);
        REQUIRE(challenge.algorithms);
        agent.set_now(TimePoint{} + std::chrono::hours(1));
        const auto raw =
            deliver(agent, make_request(random_txn_id(crypto), challenge.nonce,
                                        {pwd_list(*challenge.algorithms), kPwdAlgSha256},
                                        Integrity::Sha256));
        const auto response = decoded(to_span(raw));
        CHECK(response.cls == MsgClass::Error);
        CHECK(error_code_of(response) == std::optional<std::uint16_t>{438});
        // §9.2.4: "This response MUST include NONCE, REALM, and PASSWORD-
        // ALGORITHMS attributes".
        CHECK(text_of_attr(response, kAttrRealm) ==
              std::optional<std::string>{std::string{kRealm}});
        CHECK(password_algorithms_of(response) == pwd_list(*challenge.algorithms));
        const auto renewed = text_of_attr(response, kAttrNonce);
        REQUIRE(renewed);
        CHECK(renewed->starts_with("obMatJos2gAAA"));
        CHECK(*renewed != challenge.nonce);
        // Signed with the SHA-256 key the request named.
        CHECK(count_attr(response, kAttrMessageIntegritySha256) == 1);
        CHECK(count_attr(response, kAttrMessageIntegrity) == 0);
        CHECK(verifies(raw, sha256_key(), Integrity::Sha256));
        CHECK_FALSE(verifies(raw, md5_key(), Integrity::Sha256));

        // The renewed nonce admits the same request.
        const auto accepted = decoded(
            to_span(deliver(agent, make_request(random_txn_id(crypto), *renewed,
                                                {pwd_list(*challenge.algorithms), kPwdAlgSha256},
                                                Integrity::Sha256))));
        CHECK(accepted.cls == MsgClass::Success);
    }
}

// ---- The STUN client ----

TEST_SUITE("StunClientTransaction: password algorithms (RFC 8489 §9.2.5)") {
    TEST_CASE(
        "a challenge that lists algorithms is answered with the list, the first supported "
        "one, and MESSAGE-INTEGRITY-SHA256") {
        ClientHarness h{long_term_cmd()};
        // §9.2.3.1: "the first request is sent as if there were no
        // authentication or message integrity applied".
        const auto probe = h.take_request();
        const auto probe_shape = read_request(probe);
        CHECK_FALSE(probe_shape.list.has_value());
        CHECK_FALSE(probe_shape.algorithm.has_value());
        CHECK(probe_shape.sha1 == 0);
        CHECK(probe_shape.sha256 == 0);
        CHECK(probe_shape.nonce.empty());

        h.deliver(make_challenge(stun_txn_of(to_span(probe)), 401, kAnnouncing, listed_sha256()));
        const auto retry = h.take_request();
        check_negotiated(retry, listed_sha256(), kPwdAlgSha256);
        CHECK(read_request(retry).nonce == kAnnouncing);
        CHECK_FALSE(h.tc.poll_read().has_value());

        // And the transaction ends on a response signed as the request was.
        h.deliver(make_success(stun_txn_of(to_span(retry)), Integrity::Sha256, sha256_key()));
        const auto event = h.tc.poll_read();
        REQUIRE(event);
        CHECK(event->kind == StunClientEvent::Kind::Success);
        CHECK(event->srflx == client);
    }

    TEST_CASE("a challenge whose nonce announces algorithms it does not list is not retried") {
        // §9.2.5: the client "MUST NOT retry the request with a new transaction".
        ClientHarness h{long_term_cmd()};
        const auto probe = h.take_request();
        std::uint16_t code = 401;
        SUBCASE("a 401") {}
        SUBCASE("a 438") {
            code = 438;
        }
        h.deliver(make_challenge(stun_txn_of(to_span(probe)), code, kAnnouncing, std::nullopt));
        check_refused(h, code, kRefusalDroppedAlgorithms);
    }

    TEST_CASE("a challenge listing nothing a key can be derived for is not retried") {
        ClientHarness h{long_term_cmd()};
        const auto probe = h.take_request();
        h.deliver(
            make_challenge(stun_txn_of(to_span(probe)), 401, kAnnouncing, listed_unsupported()));
        check_refused(h, 401, kRefusalUnsupportedAlgorithms);
    }

    TEST_CASE(
        "a challenge that lists nothing is answered as before, and a list under a nonce "
        "that announces nothing is followed") {
        ClientHarness h{long_term_cmd()};
        const auto probe = h.take_request();
        std::optional<PwdAlgorithms> listed;
        std::string nonce = kPlain;
        SUBCASE("no cookie and no list") {}
        SUBCASE("a cookie that announces nothing, and no list") {
            nonce = kSilent;
        }
        SUBCASE("a list under a cookie that announces nothing") {
            nonce = kSilent;
            listed = listed_sha256();
        }
        h.deliver(make_challenge(stun_txn_of(to_span(probe)), 401, nonce, listed));
        const auto retry = h.take_request();
        const auto sent = read_request(retry);
        CHECK(sent.nonce == nonce);
        CHECK(sent.list == listed);
        CHECK_FALSE(h.tc.poll_read().has_value());
        if (listed) {
            check_negotiated(retry, *listed, kPwdAlgSha256);
        } else {
            // Neither attribute, and MESSAGE-INTEGRITY under the MD5 key: the
            // request a challenge without a list always got.
            CHECK_FALSE(sent.algorithm.has_value());
            CHECK(sent.sha1 == 1);
            CHECK(sent.sha256 == 0);
            CHECK(verifies(to_span(retry), md5_key(), Integrity::Sha1));
        }
    }

    TEST_CASE(
        "after a listed challenge a response signed with MESSAGE-INTEGRITY is discarded, "
        "and the loss is reported") {
        RetxPolicy policy{};
        policy.max_total_time = std::chrono::seconds(10);
        ClientHarness h{long_term_cmd(), policy};
        const auto probe = h.take_request();
        h.deliver(make_challenge(stun_txn_of(to_span(probe)), 401, kAnnouncing, listed_sha256()));
        const auto retry = h.take_request();
        check_negotiated(retry, listed_sha256(), kPwdAlgSha256);
        const auto txn = stun_txn_of(to_span(retry));
        SUBCASE("MESSAGE-INTEGRITY over the negotiated key") {
            h.deliver(make_success(txn, Integrity::Sha1, sha256_key()));
            CHECK_FALSE(h.tc.poll_read().has_value());
            CHECK_FALSE(h.tc.done());
            // §9.2.5: "the layer MUST signal that the integrity protection was
            // violated".
            REQUIRE(h.tc.handle_timeout(TimePoint{} + std::chrono::seconds(11)));
            const auto event = h.tc.poll_read();
            REQUIRE(event);
            CHECK(event->kind == StunClientEvent::Kind::Timeout);
            CHECK(event->error.category == ErrorCategory::Auth);
            CHECK(event->error.message ==
                  std::optional<std::string>{"response integrity violated"});
        }
        SUBCASE("MESSAGE-INTEGRITY-SHA256 over the MD5 key") {
            h.deliver(make_success(txn, Integrity::Sha256, md5_key()));
            CHECK_FALSE(h.tc.poll_read().has_value());
            CHECK_FALSE(h.tc.done());
        }
        SUBCASE("MESSAGE-INTEGRITY-SHA256 over the negotiated key") {
            h.deliver(make_success(txn, Integrity::Sha256, sha256_key()));
            const auto event = h.tc.poll_read();
            REQUIRE(event);
            CHECK(event->kind == StunClientEvent::Kind::Success);
            CHECK(event->srflx == client);
        }
    }

    TEST_CASE("a 438 that lists the algorithms renews the request under the same algorithm") {
        ClientHarness h{long_term_cmd()};
        const auto probe = h.take_request();
        h.deliver(make_challenge(stun_txn_of(to_span(probe)), 401, kAnnouncing, listed_sha256()));
        const auto retry = h.take_request();
        const std::string renewed = "obMatJos2gAAA" + std::string(40, 'r');
        h.deliver(make_challenge(stun_txn_of(to_span(retry)), 438, renewed, listed_sha256()));
        const auto again = h.take_request();
        check_negotiated(again, listed_sha256(), kPwdAlgSha256);
        CHECK(read_request(again).nonce == renewed);
        CHECK(stun_txn_of(to_span(again)) != stun_txn_of(to_span(retry)));
        CHECK_FALSE(h.tc.poll_read().has_value());
    }

    TEST_CASE("a 438 that lists nothing keeps what was negotiated") {
        ClientHarness h{long_term_cmd()};
        const auto probe = h.take_request();
        h.deliver(make_challenge(stun_txn_of(to_span(probe)), 401, kAnnouncing, listed_sha256()));
        const auto retry = h.take_request();
        h.deliver(make_challenge(stun_txn_of(to_span(retry)), 438, kSilent, std::nullopt));
        const auto again = h.take_request();
        // §9.2.5: "all the subsequent requests MUST be authenticated using
        // MESSAGE-INTEGRITY-SHA256 only". A challenge that lists nothing does
        // not take back what an earlier one negotiated.
        check_negotiated(again, listed_sha256(), kPwdAlgSha256);
        CHECK(read_request(again).nonce == kSilent);
    }

    TEST_CASE("a response whose nonce announces algorithms it does not list is ignored") {
        ClientHarness h{long_term_cmd()};
        const auto probe = h.take_request();
        h.deliver(make_challenge(stun_txn_of(to_span(probe)), 401, kAnnouncing, listed_sha256()));
        const auto retry = h.take_request();
        const auto txn = stun_txn_of(to_span(retry));
        // §9.2.5, of every response but a challenge: a NONCE that starts with
        // the nonce cookie announcing password algorithms, "but
        // PASSWORD-ALGORITHMS is not present, the response MUST be ignored".
        std::optional<std::string> nonce = kAnnouncing;
        SUBCASE("announcing a list it does not carry") {}
        SUBCASE("announcing nothing") {
            nonce = kSilent;
        }
        SUBCASE("no nonce at all") {
            nonce = std::nullopt;
        }
        h.deliver(make_success(txn, Integrity::Sha256, sha256_key(), nonce));
        const auto event = h.tc.poll_read();
        if (nonce == std::optional<std::string>{kAnnouncing}) {
            CHECK_FALSE(event.has_value());
            CHECK_FALSE(h.tc.done());
            // Still alive: the same response without the nonce completes it.
            h.deliver(make_success(txn, Integrity::Sha256, sha256_key()));
            REQUIRE(h.tc.poll_read());
            CHECK(h.tc.done());
        } else {
            REQUIRE(event);
            CHECK(event->kind == StunClientEvent::Kind::Success);
        }
    }

    TEST_CASE(
        "a command naming an algorithm needs long-term credentials, the list it was chosen "
        "from, and a number a key can be derived under") {
        StunClientCmd good = long_term_cmd();
        good.realm = std::string{kRealm};
        good.nonce = kAnnouncing;
        good.password_algorithms = listed_sha256();
        good.password_algorithm = kPwdAlgSha256;
        {
            // A later request (§9.2.3.2) names what the command names.
            ClientHarness h{good};
            check_negotiated(h.take_request(), listed_sha256(), kPwdAlgSha256);
        }
        StunClientCmd bad = good;
        const char* why = nullptr;
        SUBCASE("short-term credentials") {
            bad.long_term = false;
            bad.realm.clear();
            bad.nonce.clear();
            why = "a password algorithm requires long-term authentication";
        }
        SUBCASE("no list") {
            bad.password_algorithms = std::nullopt;
            why = "a password algorithm requires the list it was chosen from";
        }
        SUBCASE("an unassigned number") {
            bad.password_algorithm = 0x7fff;
            why = "unsupported password algorithm";
        }
        REQUIRE(why != nullptr);
        RealClient tc;
        const auto refused = tc.handle_write(bad);
        CHECK_FALSE(refused);
        CHECK(refused.error().message == std::optional<std::string>{why});
        CHECK_FALSE(tc.poll_write().has_value());
    }

    TEST_CASE("a first request carries no algorithm attributes even when the command names one") {
        // §9.2.3.1: "the first request is sent as if there were no authentication or message
        // integrity applied".
        StunClientCmd cmd = long_term_cmd();
        cmd.password_algorithms = listed_sha256();
        cmd.password_algorithm = kPwdAlgSha256;
        ClientHarness h{cmd};
        const auto probe = read_request(h.take_request());
        CHECK_FALSE(probe.list.has_value());
        CHECK_FALSE(probe.algorithm.has_value());
        CHECK(probe.sha1 == 0);
        CHECK(probe.sha256 == 0);
        CHECK_FALSE(text_of_attr(probe.message, kAttrUsername).has_value());
    }

    // A real client against a real server, datagram by datagram, until the
    // client reports the mapped address.
    void exchange(RealServer & server, RealClient & tc) {
        StunClientCmd cmd = long_term_cmd();
        cmd.server = endpoint;
        cmd.password = "secret";
        REQUIRE(tc.handle_write(cmd));
        auto probe = tc.poll_write();
        REQUIRE(probe);
        REQUIRE(server.handle_read({client, probe->bytes}));
        auto challenge = server.poll_write();
        REQUIRE(challenge);
        REQUIRE(tc.handle_read({endpoint, challenge->bytes}));
        auto authenticated = tc.poll_write();
        REQUIRE(authenticated);
        // What the client names is the first algorithm on the server's list.
        const auto listed = password_algorithms_of(decoded(to_span(challenge->bytes)));
        REQUIRE(listed);
        check_negotiated(authenticated->bytes, *listed, algorithms_of(*listed).front());
        REQUIRE(server.handle_read({client, authenticated->bytes}));
        auto success = server.poll_write();
        REQUIRE(success);
        // Signed as the request was, under the key of the algorithm it named.
        CHECK(verifies(to_span(success->bytes), key_of("secret", algorithms_of(*listed).front()),
                       Integrity::Sha256));
        REQUIRE(tc.handle_read({endpoint, success->bytes}));
        const auto event = tc.poll_read();
        REQUIRE(event);
        CHECK(event->kind == StunClientEvent::Kind::Success);
        CHECK(event->srflx == client);
    }

    TEST_CASE(
        "a client and a server that keeps passwords end on SHA-256, the first algorithm "
        "both have") {
        PasswordCreds creds;
        RealServer server{&creds};
        server.set_now(TimePoint{});
        RealClient tc;
        tc.set_now(TimePoint{});
        exchange(server, tc);
    }

    TEST_CASE(
        "a client and a server that keeps H(A1) alone end on MD5, signed with "
        "MESSAGE-INTEGRITY-SHA256") {
        Ha1Creds creds;
        RealServer server{&creds};
        server.set_now(TimePoint{});
        RealClient tc;
        tc.set_now(TimePoint{});
        exchange(server, tc);
    }

    TEST_CASE(
        "a client that has the password and a server that keeps derived keys alone end on "
        "SHA-256") {
        StoredKeysCreds creds;
        RealServer server{&creds};
        server.set_now(TimePoint{});
        RealClient tc;
        tc.set_now(TimePoint{});
        StunClientCmd cmd = long_term_cmd();
        cmd.server = endpoint;
        cmd.password = "secret";
        REQUIRE(tc.handle_write(cmd));
        auto probe = tc.poll_write();
        REQUIRE(probe);
        REQUIRE(server.handle_read({client, probe->bytes}));
        auto challenge = server.poll_write();
        REQUIRE(challenge);
        const auto challenge_message = decoded(to_span(challenge->bytes));
        const auto listed = password_algorithms_of(challenge_message);
        REQUIRE(listed);
        REQUIRE((algorithms_of(*listed) == std::vector<std::uint16_t>{kPwdAlgSha256, kPwdAlgMd5}));
        REQUIRE(tc.handle_read({endpoint, challenge->bytes}));
        auto authenticated = tc.poll_write();
        REQUIRE(authenticated);
        // The client names SHA-256, the first on the list, and signs under
        // the key it derives from the password.
        check_negotiated(authenticated->bytes, *listed, kPwdAlgSha256);
        REQUIRE(server.handle_read({client, authenticated->bytes}));
        auto success = server.poll_write();
        REQUIRE(success);
        // The server, which keeps that key and has no password, accepts the
        // request and signs its success with MESSAGE-INTEGRITY-SHA256 under
        // the key -- and not under MD5's.
        const auto success_message = decoded(to_span(success->bytes));
        CHECK(success_message.cls == MsgClass::Success);
        CHECK(count_attr(success_message, kAttrMessageIntegritySha256) == 1);
        CHECK(count_attr(success_message, kAttrMessageIntegrity) == 0);
        CHECK(verifies(to_span(success->bytes), sha256_key(), Integrity::Sha256));
        CHECK_FALSE(verifies(to_span(success->bytes), md5_key(), Integrity::Sha256));
        REQUIRE(tc.handle_read({endpoint, success->bytes}));
        const auto event = tc.poll_read();
        REQUIRE(event);
        CHECK(event->kind == StunClientEvent::Kind::Success);
        CHECK(event->srflx == client);
        // The server was never asked for the older key or for a password.
        CHECK(creds.stored_calls > 0);
        CHECK(creds.key_calls == 0);
        CHECK(creds.password_calls == 0);
    }

    TEST_CASE("a wrong password is refused once the algorithms are negotiated") {
        PasswordCreds creds;
        RealServer server{&creds};
        server.set_now(TimePoint{});
        RealClient tc;
        tc.set_now(TimePoint{});
        StunClientCmd cmd = long_term_cmd();
        cmd.server = endpoint;
        cmd.password = "not-secret";
        REQUIRE(tc.handle_write(cmd));
        auto probe = tc.poll_write();
        REQUIRE(probe);
        REQUIRE(server.handle_read({client, probe->bytes}));
        auto challenge = server.poll_write();
        REQUIRE(challenge);
        REQUIRE(tc.handle_read({endpoint, challenge->bytes}));
        auto authenticated = tc.poll_write();
        REQUIRE(authenticated);
        REQUIRE(server.handle_read({client, authenticated->bytes}));
        auto refused = server.poll_write();
        REQUIRE(refused);
        CHECK(error_code_of(decoded(to_span(refused->bytes))) == std::optional<std::uint16_t>{401});
        REQUIRE(tc.handle_read({endpoint, refused->bytes}));
        const auto event = tc.poll_read();
        REQUIRE(event);
        CHECK(event->kind == StunClientEvent::Kind::Error);
        CHECK(event->error_code == 401);
        CHECK(event->error.message ==
              std::optional<std::string>{"invalid or repeated authentication challenge"});
        CHECK(tc.done());
    }
}
