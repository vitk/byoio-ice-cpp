#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/stun/validate.hpp"
#include "byoio/turn/attr.hpp"
#include "byoio/turn/codec.hpp"
#include "common_support.hpp"
#include "doctest.h"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::test;

using byoio::crypto::OpenSSLCrypto;

namespace {

std::string text_of(const Attr& a) {
    return std::get<TextAttr>(a.value).s;
}
bool same_message(const StunMessage& a, const StunMessage& b) {
    if (a.method != b.method || a.cls != b.cls || a.txn_id != b.txn_id) return false;
    if (a.attrs.size() != b.attrs.size()) return false;
    for (std::size_t i = 0; i < a.attrs.size(); ++i) {
        if (!(a.attrs[i] == b.attrs[i])) return false;
    }
    return true;
}

// RFC 5769 §2.1 Sample Request (short-term creds, MESSAGE-INTEGRITY + FINGERPRINT).
const std::string_view kVecSampleRequest =
    "000100582112a442b7e7a701bc34d686fa87dfae"
    "802200105354554e207465737420636c69656e74"
    "002400046e0001ff"
    "80290008932ff9b151263b36"
    "000600096576746a3a68367659202020"
    "000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2"
    "80280004e57a3bcf";

// RFC 5769 §2.4 Sample Request with Long-Term Authentication (no FINGERPRINT).
const std::string_view kVecLongTerm =
    "000100602112a44278ad3433c6ad72c029da412e"
    "00060012e3839ee38388e383aae38383e382afe382b90000"
    "0015001c662f2f3439396b39353464364f4c33346f4c39465354767936347341"
    "0014000b6578616d706c652e6f726700"
    "00080014f67024656dd64a3e02b8e0712e85c9a28ca89666";

// RFC 8489 Appendix B.1 — corrected per verified erratum EID 6268.  The original
// vector had a wrong message-length field (0x9c = total incl header, should be
// body excl header per §5) and was missing the required PASSWORD-ALGORITHM attr.
// The erratum fixes the length to 0x90, inserts PASSWORD-ALGORITHM (SHA-256),
// and recalculates MESSAGE-INTEGRITY-SHA256.
const std::string_view kVec8489B1 =
    "000100902112a44278ad3433c6ad72c029da412e"
    "001e00204a3cf38fef6992bda952c6780417da0f24819415569e60b205c46e41407f1704"
    "001500296f624d61744a6f733241414143662f2f3439396b39353464364f4c33346f4c394653547679363473410000"
    "00"
    "0014000b6578616d706c652e6f726700"
    "001d000400020000"
    "001c0020b5c7bf005b6c52a21c51c5e892f81924136296cb927c43149309278cc6518e65";

// UTF-8 for "マトリックス" (U+30DE U+30C8 U+30EA U+30C3 U+30AF U+30B9).
const std::string_view kUsername =
    "\xe3\x83\x9e\xe3\x83\x88\xe3\x83\xaa\xe3\x83\x83\xe3\x82\xaf\xe3\x82\xb9";
const std::string_view kNonceB1 = "obMatJos2AAACf//499k954d6OL34oL9FSTvy64sA";

}  // namespace

TEST_SUITE("message type encoding (RFC 8489 App. A)") {
    TEST_CASE("encode/decode round-trip across classes and methods") {
        CHECK(encode_type(kMethodBinding, MsgClass::Request) == 0x0001);
        CHECK(encode_type(kMethodBinding, MsgClass::Success) == 0x0101);
        CHECK(encode_type(kMethodBinding, MsgClass::Indication) == 0x0011);
        CHECK(encode_type(kMethodBinding, MsgClass::Error) == 0x0111);
        CHECK(encode_type(kMethodAllocate, MsgClass::Request) == 0x0003);
        CHECK(encode_type(kMethodChannelBind, MsgClass::Request) == 0x0009);
        for (uint16_t m = 0; m <= 0xFFF; ++m) {
            for (int c = 0; c < 4; ++c) {
                const auto t = encode_type(m, static_cast<MsgClass>(c));
                CHECK(decode_method(t) == m);
                CHECK(decode_class(t) == static_cast<MsgClass>(c));
            }
        }
    }
}

TEST_SUITE("RFC 5769 conformance vectors") {
    TEST_CASE("§2.1 sample request decodes and verifies (short-term)") {
        OpenSSLCrypto crypto;
        const auto buf = from_hex(kVecSampleRequest);
        REQUIRE(buf.size() == 108);
        REQUIRE(is_stun(to_span(buf)));
        auto r = decode(to_span(buf));
        REQUIRE(r);
        const auto& m = r.value();
        CHECK(m.method == kMethodBinding);
        CHECK(m.cls == MsgClass::Request);
        CHECK(m.attrs.size() == 6);
        CHECK(m.attrs[0].type == kAttrSoftware);
        CHECK(text_of(m.attrs[0]) == "STUN test client");
        CHECK(m.attrs[3].type == kAttrUsername);
        CHECK(text_of(m.attrs[3]) == "evtj:h6vY");
        // Short-term key = password bytes.
        const auto key = short_term_key("VOkJxbRl1RmTxUk/WvJxBt");
        auto vi = verify_message_integrity(to_span(buf), to_span(key), crypto);
        REQUIRE(vi);
        CHECK(*vi);
        auto vf = verify_fingerprint(to_span(buf), crypto);
        REQUIRE(vf);
        CHECK(*vf);
        // Semantic round-trip (padding may differ, so compare decoded form).
        const auto re = unwrap(encode(m));
        auto r2 = decode(to_span(re));
        REQUIRE(r2);
        CHECK(same_message(m, r2.value()));
    }

    TEST_CASE("§2.2 IPv4 response: XOR-MAPPED-ADDRESS 192.0.2.1:32853") {
        OpenSSLCrypto crypto;
        const auto buf = from_hex(
            "0101003c2112a442b7e7a701bc34d686fa87dfae"
            "8022000b7465737420766563746f7220"
            "00200008"
            "0001a147e112a643"
            "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7"
            "80280004c07d4c96");
        REQUIRE(buf.size() == 80);
        auto r = decode(to_span(buf));
        REQUIRE(r);
        const auto& m = r.value();
        CHECK(m.cls == MsgClass::Success);
        const auto& xma = std::get<XorMappedAddr>(m.attrs[1].value);
        CHECK(xma.addr.family == Family::IPv4);
        CHECK(xma.addr.port == 32853);
        CHECK(std::get<Ipv4>(xma.addr.ip).octets == std::array<std::uint8_t, 4>{192, 0, 2, 1});
        const auto key = short_term_key("VOkJxbRl1RmTxUk/WvJxBt");
        CHECK(*verify_message_integrity(to_span(buf), to_span(key), crypto));
        CHECK(*verify_fingerprint(to_span(buf), crypto));
        const auto re = unwrap(encode(m));
        CHECK(same_message(m, *decode(to_span(re))));
    }

    TEST_CASE("§2.3 IPv6 response: XOR-MAPPED-ADDRESS v6") {
        OpenSSLCrypto crypto;
        const auto buf = from_hex(
            "010100482112a442b7e7a701bc34d686fa87dfae"
            "8022000b7465737420766563746f7220"
            "00200014"
            "0002a1470113a9faa5d3f179bc25f4b5bed2b9d9"
            "00080014a382954e4be67bf11784c97c8292c275bfe3ed41"
            "80280004c8fb0b4c");
        REQUIRE(buf.size() == 92);
        auto r = decode(to_span(buf));
        REQUIRE(r);
        const auto& m = r.value();
        const auto& xma = std::get<XorMappedAddr>(m.attrs[1].value);
        CHECK(xma.addr.family == Family::IPv6);
        CHECK(xma.addr.port == 32853);
        const std::array<std::uint8_t, 16> expected{0x20, 0x01, 0x0d, 0xb8, 0x12, 0x34, 0x56, 0x78,
                                                    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};
        CHECK(std::get<Ipv6>(xma.addr.ip).octets == expected);
        const auto key = short_term_key("VOkJxbRl1RmTxUk/WvJxBt");
        CHECK(*verify_message_integrity(to_span(buf), to_span(key), crypto));
        CHECK(*verify_fingerprint(to_span(buf), crypto));
    }

    TEST_CASE("§2.4 long-term auth: ha1=MD5(user:realm:pw) verifies") {
        OpenSSLCrypto crypto;
        const auto buf = from_hex(kVecLongTerm);
        REQUIRE(buf.size() == 116);
        auto r = decode(to_span(buf));
        REQUIRE(r);
        const auto& m = r.value();
        CHECK(m.method == kMethodBinding);
        CHECK(text_of(m.attrs[0]) ==
              "\xe3\x83\x9e\xe3\x83\x88\xe3\x83\xaa\xe3\x83\x83\xe3\x82\xaf\xe3\x82\xb9");
        CHECK(text_of(m.attrs[2]) == "example.org");
        CHECK(text_of(m.attrs[1]) == "f//499k954d6OL34oL9FSTvy64sA");
        const auto key = long_term_key_md5(
            "\xe3\x83\x9e\xe3\x83\x88\xe3\x83\xaa\xe3\x83\x83\xe3\x82\xaf\xe3\x82\xb9",
            "example.org", "TheMatrIX", crypto);
        CHECK(*verify_message_integrity(to_span(buf), to_span(key), crypto));
        // No FINGERPRINT in this vector.
        CHECK(!verify_fingerprint(to_span(buf), crypto).has_value());
    }

    TEST_CASE("§2.4 reconstructed from scratch is byte-exact") {
        OpenSSLCrypto crypto;
        StunMessage msg;
        msg.method = kMethodBinding;
        msg.cls = MsgClass::Request;
        const std::uint8_t txn[] = {0x78, 0xad, 0x34, 0x33, 0xc6, 0xad,
                                    0x72, 0xc0, 0x29, 0xda, 0x41, 0x2e};
        std::copy_n(as_byte(txn), 12, msg.txn_id.begin());
        msg.attrs.push_back(Attr{
            kAttrUsername,
            TextAttr{"\xe3\x83\x9e\xe3\x83\x88\xe3\x83\xaa\xe3\x83\x83\xe3\x82\xaf\xe3\x82\xb9"}});
        msg.attrs.push_back(Attr{kAttrNonce, TextAttr{"f//499k954d6OL34oL9FSTvy64sA"}});
        msg.attrs.push_back(Attr{kAttrRealm, TextAttr{"example.org"}});
        Bytes out = unwrap(encode(msg));
        const auto key = long_term_key_md5(
            "\xe3\x83\x9e\xe3\x83\x88\xe3\x83\xaa\xe3\x83\x83\xe3\x82\xaf\xe3\x82\xb9",
            "example.org", "TheMatrIX", crypto);
        REQUIRE(add_message_integrity(out, to_span(key), crypto));
        const auto expected = from_hex(kVecLongTerm);
        CHECK(to_hex(to_span(out)) == to_hex(to_span(expected)));
    }
}

TEST_SUITE("RFC 8489 Appendix B.1 (erratum-corrected)") {
    TEST_CASE("corrected vector decodes and verifies") {
        OpenSSLCrypto crypto;
        const auto buf = from_hex(kVec8489B1);
        REQUIRE(buf.size() == 164);
        REQUIRE(is_stun(to_span(buf)));
        auto r = decode(to_span(buf));
        REQUIRE(r);
        const auto& m = r.value();
        CHECK(m.method == kMethodBinding);
        CHECK(m.cls == MsgClass::Request);
        REQUIRE(m.attrs.size() == 5);
        CHECK(m.attrs[0].type == kAttrUserhash);
        CHECK(std::get<Userhash>(m.attrs[0].value).h == userhash(kUsername, "example.org", crypto));
        CHECK(m.attrs[1].type == kAttrNonce);
        CHECK(text_of(m.attrs[1]) == kNonceB1);
        CHECK(m.attrs[2].type == kAttrRealm);
        CHECK(text_of(m.attrs[2]) == "example.org");
        CHECK(m.attrs[3].type == kAttrPasswordAlgorithm);
        CHECK(std::get<PwdAlgorithm>(m.attrs[3].value).algorithm == kPwdAlgSha256);
        CHECK(m.attrs[4].type == kAttrMessageIntegritySha256);
        const auto key = long_term_key_sha256(kUsername, "example.org", "TheMatrIX", crypto);
        CHECK(*verify_message_integrity_sha256(to_span(buf), to_span(key), crypto));
    }

    TEST_CASE("reconstructed from scratch is byte-exact") {
        OpenSSLCrypto crypto;
        StunMessage msg;
        msg.method = kMethodBinding;
        msg.cls = MsgClass::Request;
        const std::uint8_t txn[] = {0x78, 0xad, 0x34, 0x33, 0xc6, 0xad,
                                    0x72, 0xc0, 0x29, 0xda, 0x41, 0x2e};
        std::copy_n(as_byte(txn), 12, msg.txn_id.begin());
        const auto uh = userhash(kUsername, "example.org", crypto);
        msg.attrs.push_back(Attr{kAttrUserhash, Userhash{uh}});
        msg.attrs.push_back(Attr{kAttrNonce, TextAttr{std::string{kNonceB1}}});
        msg.attrs.push_back(Attr{kAttrRealm, TextAttr{"example.org"}});
        msg.attrs.push_back(Attr{kAttrPasswordAlgorithm, PwdAlgorithm{kPwdAlgSha256}});
        Bytes out = unwrap(encode(msg));
        const auto key = long_term_key_sha256(kUsername, "example.org", "TheMatrIX", crypto);
        REQUIRE(add_message_integrity_sha256(out, to_span(key), crypto, 32));
        const auto expected = from_hex(kVec8489B1);
        CHECK(to_hex(to_span(out)) == to_hex(to_span(expected)));
    }
}

TEST_SUITE("MESSAGE-INTEGRITY-SHA256 and USERHASH (RFC 8489)") {
    TEST_CASE("self-consistent round-trip") {
        OpenSSLCrypto crypto;
        StunMessage msg;
        msg.method = kMethodBinding;
        msg.cls = MsgClass::Request;
        for (std::size_t i = 0; i < 12; ++i)
            msg.txn_id[i] = std::byte{static_cast<std::uint8_t>(0x40 + i)};
        const auto uh = userhash("alice", "example.org", crypto);
        msg.attrs.push_back(Attr{kAttrUserhash, Userhash{uh}});
        msg.attrs.push_back(Attr{kAttrRealm, TextAttr{"example.org"}});
        msg.attrs.push_back(Attr{kAttrNonce, TextAttr{"abc123nonce"}});
        Bytes out = unwrap(encode(msg));
        const auto key = long_term_key_sha256("alice", "example.org", "secret", crypto);
        REQUIRE(add_message_integrity_sha256(out, to_span(key), crypto, 32));
        // Verify decodes and integrity checks out.
        auto r = decode(to_span(out));
        REQUIRE(r);
        CHECK(*verify_message_integrity_sha256(to_span(out), to_span(key), crypto));
        // USERHASH matches an independent recomputation.
        const auto uh2 = userhash("alice", "example.org", crypto);
        const auto& decoded_uh = std::get<Userhash>(r.value().attrs[0].value);
        CHECK(decoded_uh.h == uh2);
    }
}

// Build a 20-byte STUN Binding request with no attributes.
Bytes minimal_stun() {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Request;
    return unwrap(encode(m));
}

// Build a STUN Binding request carrying one attribute with a raw (possibly
// malformed-length) value, so decode_attr_value's size guards can be hit.
Bytes stun_msg_with_attr(std::uint16_t type, ByteSpan val) {
    const std::size_t padded = (val.size() + 3u) & ~std::size_t{3u};
    Bytes m;
    m.resize(20 + 4 + padded);
    auto* p = as_u8(m.data());
    store_be16(p, 0x0001);                                      // Binding Request
    store_be16(p + 2, static_cast<std::uint16_t>(4 + padded));  // body length
    store_be32(p + 4, 0x2112A442u);                             // magic cookie
    // transaction id left zero
    store_be16(p + 20, type);
    store_be16(p + 22, static_cast<std::uint16_t>(val.size()));
    std::copy(as_u8(val.data()), as_u8(val.data()) + val.size(), p + 24);
    return m;
}

Bytes zbytes(std::size_t n) {
    return Bytes(n, std::byte{0});
}

TEST_SUITE("Constant-time secret comparison") {
    // The property that matters (data-independence of the comparison time)
    // cannot be asserted from a unit test; what CAN be pinned is the
    // contract the constant-time property rests on, plus the fact that the
    // helper is actually what the MAC verifiers use. Running this suite with
    // the helper body swapped back to std::equal makes the
    // verifier-wiring cases below go red, which is the regression it guards.
    TEST_CASE("fixed_time_equal: equal inputs") {
        const std::byte a[] = {std::byte{0x00}, std::byte{0xFF}, std::byte{0x10}};
        const std::byte b[] = {std::byte{0x00}, std::byte{0xFF}, std::byte{0x10}};
        CHECK(fixed_time_equal(a, b, 3));
    }

    TEST_CASE("fixed_time_equal: a differing byte at every position is detected") {
        // One mismatch, walked across every index -- the case a buggy
        // loop bound (e.g. stopping at n-1) would miss at the last byte.
        const std::byte a[] = {std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}};
        for (std::size_t i = 0; i < 4; ++i) {
            std::byte b[] = {std::byte{0x11}, std::byte{0x22}, std::byte{0x33}, std::byte{0x44}};
            b[i] ^= std::byte{0x01};
            CHECK_FALSE(fixed_time_equal(a, b, 4));
        }
    }

    TEST_CASE("fixed_time_equal: differences in the high bit are detected") {
        // Guards the unsigned conversion: a signed char would make 0x80
        // and 0x00 compare "equal" under some buggy foldings.
        const std::byte a[] = {std::byte{0x80}};
        const std::byte b[] = {std::byte{0x00}};
        CHECK_FALSE(fixed_time_equal(a, b, 1));
        const std::byte c[] = {std::byte{0x80}};
        CHECK(fixed_time_equal(a, c, 1));
    }

    TEST_CASE("fixed_time_equal: zero length is equal, and does not read") {
        const std::byte a[] = {std::byte{0x01}};
        const std::byte b[] = {std::byte{0x02}};
        CHECK(fixed_time_equal(a, b, 0));  // no bytes -> vacuously equal
    }

    // Verifier wiring: the MAC checks must be byte-exact in BOTH directions.
    // (A helper wired with swapped or truncated length would pass one of
    // these.) Together with the red-proof against std::equal this pins the
    // two production call sites to the constant-time path.
    TEST_CASE("verify_message_integrity rejects a MAC wrong in its LAST byte") {
        auto crypto = byoio::crypto::OpenSSLCrypto{};
        Bytes msg(40);
        std::fill(msg.begin(), msg.end(), std::byte{0x00});
        REQUIRE(byoio::stun::add_message_integrity(msg, to_span(Bytes{std::byte{1}}), crypto));
        const auto key = Bytes{std::byte{1}};
        CHECK(byoio::stun::verify_message_integrity(to_span(msg), to_span(key), crypto).value());
        // Corrupt the final MAC byte -- the one a short-circuiting compare
        // and an off-by-one length would both be slowest / most likely to
        // mishandle.
        msg.back() ^= std::byte{0x01};
        CHECK_FALSE(
            byoio::stun::verify_message_integrity(to_span(msg), to_span(key), crypto).value());
    }

    TEST_CASE("verify_message_integrity_sha256 rejects a MAC wrong in its LAST byte") {
        auto crypto = byoio::crypto::OpenSSLCrypto{};
        Bytes msg(40);
        std::fill(msg.begin(), msg.end(), std::byte{0x00});
        REQUIRE(byoio::stun::add_message_integrity_sha256(msg, to_span(Bytes{std::byte{1}}), crypto,
                                                          /*digest_len=*/16));
        const auto key = Bytes{std::byte{1}};
        // verify_* takes no digest length: it is read from the attribute
        // present on the wire, so a 16-byte tag is verified as 16 bytes.
        REQUIRE(byoio::stun::verify_message_integrity_sha256(to_span(msg), to_span(key), crypto)
                    .value());
        msg.back() ^= std::byte{0x01};
        CHECK_FALSE(byoio::stun::verify_message_integrity_sha256(to_span(msg), to_span(key), crypto)
                        .value());
    }
}

TEST_SUITE("MESSAGE-INTEGRITY / FINGERPRINT error paths") {
    TEST_CASE("verify_message_integrity: attribute absent -> error") {
        OpenSSLCrypto crypto;
        const auto key = short_term_key("secret");
        CHECK(!verify_message_integrity(to_span(minimal_stun()), to_span(key), crypto).has_value());
    }
    TEST_CASE("verify_message_integrity: truncated value -> error") {
        OpenSSLCrypto crypto;
        const auto key = short_term_key("secret");
        // MESSAGE-INTEGRITY declared length 10 (< 20): found but too short.
        const auto buf = stun_msg_with_attr(kAttrMessageIntegrity, zbytes(10));
        CHECK(!verify_message_integrity(to_span(buf), to_span(key), crypto).has_value());
    }
    TEST_CASE("verify_fingerprint: attribute absent -> error") {
        OpenSSLCrypto crypto;
        CHECK(!verify_fingerprint(to_span(minimal_stun()), crypto).has_value());
    }
    TEST_CASE("verify_fingerprint: zero-length value -> error") {
        OpenSSLCrypto crypto;
        const auto buf = stun_msg_with_attr(kAttrFingerprint, zbytes(0));
        CHECK(!verify_fingerprint(to_span(buf), crypto).has_value());
    }
    // Same rule as Cursor's readers: every error find_attr_value_offset returns
    // owns its message ("message too short" is 17 characters, beyond libstdc++'s
    // 15-character small buffer), so an allocation failure has to escape as
    // std::bad_alloc rather than terminate the process.
    TEST_CASE("find_attr_value_offset is not noexcept: its errors can allocate") {
        ByteSpan empty;
        auto err = detail::find_attr_value_offset(empty, kAttrMessageIntegrity);
        REQUIRE_FALSE(err.has_value());
        CHECK(err.error().message == std::optional<std::string>{"message too short"});
        CHECK_FALSE(noexcept(detail::find_attr_value_offset(empty, kAttrMessageIntegrity)));
    }
    TEST_CASE("verify_message_integrity_sha256: absent / truncated / bad length") {
        OpenSSLCrypto crypto;
        const auto key = short_term_key("secret");
        CHECK(!verify_message_integrity_sha256(to_span(minimal_stun()), to_span(key), crypto)
                   .has_value());
        // alen=0 -> value_off+4 > size (truncated).
        CHECK(!verify_message_integrity_sha256(
                   to_span(stun_msg_with_attr(kAttrMessageIntegritySha256, zbytes(0))),
                   to_span(key), crypto)
                   .has_value());
        // alen=3 -> digest_len < 16 (RFC 8489 §14.6 minimum).
        CHECK(!verify_message_integrity_sha256(
                   to_span(stun_msg_with_attr(kAttrMessageIntegritySha256, zbytes(3))),
                   to_span(key), crypto)
                   .has_value());
        // alen=15 -> just below the 16-byte minimum.
        CHECK(!verify_message_integrity_sha256(
                   to_span(stun_msg_with_attr(kAttrMessageIntegritySha256, zbytes(15))),
                   to_span(key), crypto)
                   .has_value());
        // alen=17 -> within 16..32 but not a multiple of 4.
        CHECK(!verify_message_integrity_sha256(
                   to_span(stun_msg_with_attr(kAttrMessageIntegritySha256, zbytes(17))),
                   to_span(key), crypto)
                   .has_value());
        // alen=36 -> digest_len > 32.
        CHECK(!verify_message_integrity_sha256(
                   to_span(stun_msg_with_attr(kAttrMessageIntegritySha256, zbytes(36))),
                   to_span(key), crypto)
                   .has_value());
    }
    TEST_CASE("add_message_integrity: too-short buffer -> error") {
        OpenSSLCrypto crypto;
        const auto key = short_term_key("secret");
        Bytes short_buf = zbytes(10);
        CHECK(!add_message_integrity(short_buf, to_span(key), crypto).has_value());
    }
    TEST_CASE("add_message_integrity_sha256: bad digest length / too-short buffer -> error") {
        OpenSSLCrypto crypto;
        const auto key = short_term_key("secret");
        auto good = minimal_stun();
        CHECK(!add_message_integrity_sha256(good, to_span(key), crypto, 3).has_value());
        CHECK(!add_message_integrity_sha256(good, to_span(key), crypto, 33).has_value());
        // RFC 8489 §14.6: below the 16-byte minimum, and not a multiple of 4.
        CHECK(!add_message_integrity_sha256(good, to_span(key), crypto, 15).has_value());
        CHECK(!add_message_integrity_sha256(good, to_span(key), crypto, 17).has_value());
        // The permitted lengths (16/20/24/28/32) all succeed.
        for (std::size_t len : {16, 20, 24, 28, 32}) {
            auto buf = minimal_stun();
            CHECK(add_message_integrity_sha256(buf, to_span(key), crypto, len).has_value());
        }
        Bytes short_buf = zbytes(10);
        CHECK(!add_message_integrity_sha256(short_buf, to_span(key), crypto, 32).has_value());
    }
    TEST_CASE("add_fingerprint: too-short buffer -> error") {
        OpenSSLCrypto crypto;
        Bytes short_buf = zbytes(10);
        CHECK(!add_fingerprint(short_buf, crypto).has_value());
    }
}

TEST_SUITE("STUN attribute decode size guards") {
    TEST_CASE("USERHASH wrong length -> error") {
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrUserhash, zbytes(16)))).has_value());
    }
    TEST_CASE("MESSAGE-INTEGRITY wrong length -> error") {
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrMessageIntegrity, zbytes(10)))).has_value());
    }
    TEST_CASE("FINGERPRINT wrong length -> error") {
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrFingerprint, zbytes(8)))).has_value());
    }
    TEST_CASE("MESSAGE-INTEGRITY-SHA256 out of range -> error") {
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrMessageIntegritySha256, zbytes(2))))
                   .has_value());
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrMessageIntegritySha256, zbytes(36))))
                   .has_value());
        // RFC 8489 §14.6: below the 16-byte minimum, and not a multiple of 4.
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrMessageIntegritySha256, zbytes(15))))
                   .has_value());
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrMessageIntegritySha256, zbytes(17))))
                   .has_value());
    }
    TEST_CASE("ERROR-CODE too short -> error") {
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrErrorCode, zbytes(2)))).has_value());
    }
    TEST_CASE("UNKNOWN-ATTRIBUTES odd length -> error") {
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrUnknownAttributes, zbytes(3)))).has_value());
    }
    TEST_CASE("PASSWORD-ALGORITHMS too short -> error") {
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrPasswordAlgorithms, zbytes(1)))).has_value());
    }
    TEST_CASE("XOR-MAPPED-ADDRESS too short -> error") {
        CHECK(!decode(to_span(stun_msg_with_attr(kAttrXorMappedAddress, zbytes(2)))).has_value());
    }
}

TEST_SUITE("integrity boundary (RFC 8489 §9: ignore attrs after MESSAGE-INTEGRITY)") {
    // Build a signed message, then splice an attacker-controlled attribute in
    // between the integrity attribute(s) and a trailing FINGERPRINT, exactly
    // as an on-path attacker could (no key needed: FINGERPRINT is a public
    // CRC, not a MAC). decode() must not expose the injected attribute.
    TEST_CASE("injected attribute after MESSAGE-INTEGRITY is dropped") {
        OpenSSLCrypto crypto;
        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Success;
        const TransportAddress real = TransportAddress::ipv4({192, 0, 2, 1}, 1000);
        const TransportAddress injected = TransportAddress::ipv4({6, 6, 6, 6}, 6666);
        m.attrs.push_back({kAttrXorMappedAddress, XorMappedAddr{real}});
        Bytes bytes = unwrap(encode(m));
        const auto key = short_term_key("secret");
        REQUIRE(add_message_integrity(bytes, to_span(key), crypto));

        // Splice in a bogus XOR-MAPPED-ADDRESS attribute after MESSAGE-INTEGRITY
        // (mirroring how an on-path attacker would append it), then re-add a
        // valid FINGERPRINT over the whole mutated buffer.
        StunMessage suffix;
        suffix.txn_id = m.txn_id;
        suffix.attrs.push_back({kAttrXorMappedAddress, XorMappedAddr{injected}});
        const auto tail = unwrap(encode(suffix));
        bytes.insert(bytes.end(), tail.begin() + 20, tail.end());
        REQUIRE(add_fingerprint(bytes, crypto));

        // The original HMAC still verifies (it only ever covered the prefix).
        CHECK(*verify_message_integrity(to_span(bytes), to_span(key), crypto));
        auto r = decode(to_span(bytes));
        REQUIRE(r);
        int xma_count = 0;
        for (const auto& a : r.value().attrs) {
            if (a.type == kAttrXorMappedAddress) {
                CHECK(std::get<XorMappedAddr>(a.value).addr == real);
                ++xma_count;
            }
        }
        CHECK(xma_count == 1);  // the injected duplicate must not appear
    }

    TEST_CASE("MESSAGE-INTEGRITY-SHA256 and FINGERPRINT after MESSAGE-INTEGRITY are kept") {
        OpenSSLCrypto crypto;
        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Request;
        Bytes bytes = unwrap(encode(m));
        const auto key = short_term_key("secret");
        REQUIRE(add_message_integrity(bytes, to_span(key), crypto));
        REQUIRE(add_message_integrity_sha256(bytes, to_span(key), crypto));
        REQUIRE(add_fingerprint(bytes, crypto));
        auto r = decode(to_span(bytes));
        REQUIRE(r);
        bool has_mi = false, has_mi256 = false, has_fp = false;
        for (const auto& a : r.value().attrs) {
            if (a.type == kAttrMessageIntegrity) has_mi = true;
            if (a.type == kAttrMessageIntegritySha256) has_mi256 = true;
            if (a.type == kAttrFingerprint) has_fp = true;
        }
        CHECK(has_mi);
        CHECK(has_mi256);
        CHECK(has_fp);
    }

    TEST_CASE(
        "injected attribute after a lone MESSAGE-INTEGRITY-SHA256 is dropped, FINGERPRINT kept") {
        OpenSSLCrypto crypto;
        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Request;
        Bytes bytes = unwrap(encode(m));
        const auto key = short_term_key("secret");
        REQUIRE(add_message_integrity_sha256(bytes, to_span(key), crypto));

        StunMessage suffix;
        suffix.txn_id = m.txn_id;
        suffix.attrs.push_back({kAttrUsername, TextAttr{"injected"}});
        const auto tail = unwrap(encode(suffix));
        bytes.insert(bytes.end(), tail.begin() + 20, tail.end());
        REQUIRE(add_fingerprint(bytes, crypto));

        auto r = decode(to_span(bytes));
        REQUIRE(r);
        bool has_username = false, has_fp = false;
        for (const auto& a : r.value().attrs) {
            if (a.type == kAttrUsername) has_username = true;
            if (a.type == kAttrFingerprint) has_fp = true;
        }
        CHECK(!has_username);
        CHECK(has_fp);
    }

    TEST_CASE("messages with no integrity attribute are unaffected") {
        StunMessage m;
        m.method = kMethodBinding;
        m.cls = MsgClass::Request;
        m.attrs.push_back({kAttrUsername, TextAttr{"alice"}});
        m.attrs.push_back({kAttrRealm, TextAttr{"example.org"}});
        auto r = decode(to_span(unwrap(encode(m))));
        REQUIRE(r);
        CHECK(r.value().attrs.size() == 2);
    }
}

TEST_SUITE("RetxPolicy and RetxState") {
    TEST_CASE("interval grows with backoff factor") {
        RetxPolicy p;
        p.rto = std::chrono::milliseconds(500);
        p.backoff_factor = 2.0;
        CHECK(p.interval(0) == std::chrono::milliseconds(500));
        CHECK(p.interval(1) == std::chrono::milliseconds(1000));
        CHECK(p.interval(2) == std::chrono::milliseconds(2000));
    }

    TEST_CASE("total_until sums intervals 0..n") {
        RetxPolicy p;
        p.rto = std::chrono::milliseconds(500);
        p.backoff_factor = 2.0;
        // total_until(0) = interval(0) = 500ms
        CHECK(p.total_until(0) == std::chrono::milliseconds(500));
        // total_until(2) = 500 + 1000 + 2000 = 3500ms
        CHECK(p.total_until(2) == std::chrono::milliseconds(3500));
    }

    TEST_CASE("on_timeout before the deadline fires no retransmission") {
        RetxState rs{RetxPolicy{}};
        rs.arm(TimePoint{});
        CHECK(rs.active());
        // 200ms < 500ms RTO -> no retransmission.
        CHECK(!rs.on_timeout(TimePoint{} + std::chrono::milliseconds(200)));
        CHECK(rs.active());
        CHECK(!rs.given_up());
    }

    TEST_CASE("on_timeout at the deadline fires a retransmission") {
        RetxState rs{RetxPolicy{}};
        rs.arm(TimePoint{});
        CHECK(rs.on_timeout(TimePoint{} + std::chrono::milliseconds(500)));
        CHECK(rs.active());
    }

    TEST_CASE("cancel clears the active state") {
        RetxState rs{RetxPolicy{}};
        rs.arm(TimePoint{});
        CHECK(rs.active());
        rs.cancel();
        CHECK(!rs.active());
        CHECK(!rs.given_up());
    }

    TEST_CASE("default-constructed RetxState is inactive") {
        RetxState rs;
        CHECK(!rs.active());
        CHECK(!rs.given_up());
        CHECK(!rs.next_deadline().has_value());
    }

    TEST_CASE("max_total_time cap causes give-up") {
        RetxPolicy p;
        p.rto = std::chrono::milliseconds(100);
        p.max_total_time = std::chrono::milliseconds(250);
        RetxState rs{p};
        rs.arm(TimePoint{});
        // First timeout at 100ms: fires (now-start=100 < 250).
        CHECK(rs.on_timeout(TimePoint{} + std::chrono::milliseconds(100)));
        // Second timeout at 300ms: now-start=300 >= 250 -> give up, no retx.
        CHECK(!rs.on_timeout(TimePoint{} + std::chrono::milliseconds(300)));
        CHECK(rs.given_up());
        CHECK(!rs.active());
    }
}

TEST_SUITE("RFC 7983 demux") {
    TEST_CASE("classify first byte") {
        CHECK(classify(0x00) == DemuxType::Stun);
        CHECK(classify(0x01) == DemuxType::Stun);
        CHECK(classify(0x03) == DemuxType::Stun);
        CHECK(classify(0x10) == DemuxType::Zrtp);
        CHECK(classify(0x13) == DemuxType::Zrtp);
        CHECK(classify(0x14) == DemuxType::Dtls);
        CHECK(classify(0x16) == DemuxType::Dtls);
        CHECK(classify(0x3F) == DemuxType::Dtls);
        CHECK(classify(0x40) == DemuxType::ChannelData);
        CHECK(classify(0x4F) == DemuxType::ChannelData);
        CHECK(classify(0x50) == DemuxType::Unknown);
        CHECK(classify(0x80) == DemuxType::Srtp);
        CHECK(classify(0xBF) == DemuxType::Srtp);
        CHECK(classify(0xC0) == DemuxType::Unknown);
        CHECK(classify(0xFF) == DemuxType::Unknown);
    }
}

TEST_SUITE("decode error paths") {
    TEST_CASE("short buffer, bad magic, odd length") {
        CHECK(!decode(ByteSpan{}).has_value());
        CHECK(
            !decode(ByteSpan{as_byte(reinterpret_cast<const std::uint8_t*>("x")), 1}).has_value());
        auto badmagic = from_hex("00010008deadbeef00000000000000000000000000000000");
        CHECK(!decode(to_span(badmagic)).has_value());
        auto oddlen = from_hex("000100032112a442000000000000000000000000");
        auto od = decode(to_span(oddlen));
        CHECK(!od.has_value());
    }
}

TEST_SUITE("attribute round-trips") {
    TEST_CASE("ERROR-CODE") {
        StunMessage m;
        m.method = kMethodBinding;
        m.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{401, "Unauthorized"}});
        const auto b = unwrap(encode(m));
        auto r = decode(to_span(b));
        REQUIRE(r);
        const auto& e = std::get<ErrorCode>(r.value().attrs[0].value);
        CHECK(e.code == 401);
        CHECK(e.reason == "Unauthorized");
    }
    TEST_CASE("MAPPED-ADDRESS and ALTERNATE-SERVER") {
        StunMessage m;
        m.method = kMethodBinding;
        m.attrs.push_back(
            Attr{kAttrMappedAddress, MappedAddr{TransportAddress::ipv4({198, 51, 100, 7}, 3478)}});
        m.attrs.push_back(
            Attr{kAttrAlternateServer, MappedAddr{TransportAddress::ipv4({203, 0, 113, 1}, 3478)}});
        const auto b = unwrap(encode(m));
        auto r = decode(to_span(b));
        REQUIRE(r);
        CHECK(std::get<MappedAddr>(r.value().attrs[0].value).addr ==
              TransportAddress::ipv4({198, 51, 100, 7}, 3478));
        CHECK(std::get<MappedAddr>(r.value().attrs[1].value).addr ==
              TransportAddress::ipv4({203, 0, 113, 1}, 3478));
    }
    TEST_CASE("UNKNOWN-ATTRIBUTES and PASSWORD-ALGORITHMS and raw passthrough") {
        StunMessage m;
        m.method = kMethodBinding;
        m.attrs.push_back(Attr{kAttrUnknownAttributes, UnknownAttrs{{0x8000, 0x8001}}});
        m.attrs.push_back(Attr{
            kAttrPasswordAlgorithms,
            PwdAlgorithms{{{kPwdAlgMd5, {}}, {kPwdAlgSha256, Bytes{std::byte{1}, std::byte{2}}}}}});
        m.attrs.push_back(
            Attr{0xC057, RawAttr{Bytes{std::byte{0xAA}, std::byte{0xBB}, std::byte{0xCC}}}});
        const auto b = unwrap(encode(m));
        auto r = decode(to_span(b));
        REQUIRE(r);
        const auto& ua = std::get<UnknownAttrs>(r.value().attrs[0].value);
        CHECK(ua.types == std::vector<std::uint16_t>{0x8000, 0x8001});
        const auto& pa = std::get<PwdAlgorithms>(r.value().attrs[1].value);
        REQUIRE(pa.algs.size() == 2);
        CHECK(pa.algs[0].algorithm == kPwdAlgMd5);
        CHECK(pa.algs[1].algorithm == kPwdAlgSha256);
        CHECK(pa.algs[1].parameters == Bytes{std::byte{1}, std::byte{2}});
        CHECK(r.value().attrs[2].type == 0xC057);
        CHECK(std::get<RawAttr>(r.value().attrs[2].value).value ==
              Bytes{std::byte{0xAA}, std::byte{0xBB}, std::byte{0xCC}});
    }
    TEST_CASE("PASSWORD-ALGORITHMS entries are padded to 32-bit boundaries (§14.11)") {
        // Hand-built conformant wire bytes: entry 1 has 2 parameter bytes
        // plus 2 padding bytes; entry 2 starts on the next 4-byte boundary.
        // A decoder advancing by the unpadded length desynchronizes and
        // mis-parses entry 2 as garbage.
        const Bytes wire{std::byte{0x00}, std::byte{0x01},   // algorithm 1
                         std::byte{0x00}, std::byte{0x02},   // params length 2
                         std::byte{0xAA}, std::byte{0xBB},   // params
                         std::byte{0x00}, std::byte{0x00},   // padding to 32 bits
                         std::byte{0x00}, std::byte{0x02},   // algorithm 2
                         std::byte{0x00}, std::byte{0x00}};  // params length 0
        const auto buf = stun_msg_with_attr(kAttrPasswordAlgorithms, to_span(wire));
        auto r = decode(to_span(buf));
        REQUIRE(r);
        const auto& pa = std::get<PwdAlgorithms>(r.value().attrs[0].value);
        REQUIRE(pa.algs.size() == 2);
        CHECK(pa.algs[0].algorithm == 1);
        CHECK(pa.algs[0].parameters == Bytes{std::byte{0xAA}, std::byte{0xBB}});
        CHECK(pa.algs[1].algorithm == 2);
        CHECK(pa.algs[1].parameters.empty());

        // The encoder pads the same way: one entry with 3 parameter bytes
        // occupies a value length of 8 (header + params + 1 pad byte) and
        // the padding byte on the wire is zero.
        StunMessage m;
        m.method = kMethodBinding;
        m.attrs.push_back(
            Attr{kAttrPasswordAlgorithms,
                 PwdAlgorithms{{{1, Bytes{std::byte{0x01}, std::byte{0x02}, std::byte{0x03}}}}}});
        const auto enc = unwrap(encode(m));
        REQUIRE(enc.size() >= 32);
        const auto* p = as_u8(enc.data()) + 20;
        CHECK(load_be16(p) == kAttrPasswordAlgorithms);
        CHECK(load_be16(p + 2) == 8);
        CHECK(load_be16(p + 4) == 1);
        CHECK(load_be16(p + 6) == 3);
        CHECK(enc[28] == std::byte{0x01});  // parameters
        CHECK(enc[29] == std::byte{0x02});
        CHECK(enc[30] == std::byte{0x03});
        CHECK(enc[31] == std::byte{0x00});  // zero padding byte
    }
}

TEST_CASE("default UDP policy sends seven requests and times out at 39.5 seconds") {
    RetxState state;
    const TimePoint start{};
    state.arm(start);
    for (const auto milliseconds : {500, 1500, 3500, 7500, 15500, 31500}) {
        REQUIRE(state.next_deadline());
        CHECK(*state.next_deadline() == start + std::chrono::milliseconds(milliseconds));
        CHECK(state.on_timeout(*state.next_deadline()));
    }
    REQUIRE(state.next_deadline());
    CHECK(*state.next_deadline() == start + std::chrono::milliseconds(39500));
    CHECK_FALSE(state.on_timeout(start + std::chrono::milliseconds(39499)));
    CHECK_FALSE(state.on_timeout(start + std::chrono::milliseconds(39500)));
    CHECK(state.given_up());
    CHECK_FALSE(state.next_deadline());
}
TEST_CASE("UDP deadline cap is scheduled even before first retransmit") {
    RetxPolicy policy;
    policy.max_total_time = std::chrono::milliseconds(10);
    RetxState state(policy);
    state.arm(TimePoint{});
    REQUIRE(state.next_deadline());
    CHECK(*state.next_deadline() == TimePoint{} + std::chrono::milliseconds(10));
    CHECK_FALSE(state.on_timeout(*state.next_deadline()));
    CHECK(state.given_up());
}

TEST_SUITE("shared response validator (stun/validate.hpp)") {
    namespace {
    // Build a Binding success response, optionally integrity-protected with
    // `key` and/or fingerprinted, all with the real crypto.
    byoio::core::Bytes validator_response(
        std::optional<byoio::core::Bytes> key, bool fingerprint,
        byoio::stun::MsgClass cls = byoio::stun::MsgClass::Success,
        std::uint16_t method = byoio::stun::kMethodBinding) {
        OpenSSLCrypto crypto;
        byoio::stun::StunMessage m;
        m.method = method;
        m.cls = cls;
        m.attrs.push_back(Attr{byoio::stun::kAttrXorMappedAddress,
                               XorMappedAddr{TransportAddress::ipv4({192, 0, 2, 1}, 1)}});
        auto enc = unwrap(byoio::stun::encode(m));
        if (key) REQUIRE(byoio::stun::add_message_integrity(enc, to_span(*key), crypto));
        if (fingerprint) REQUIRE(byoio::stun::add_fingerprint(enc, crypto));
        return enc;
    }
    byoio::core::Bytes validator_error(std::uint16_t code) {
        byoio::stun::StunMessage m;
        m.method = byoio::stun::kMethodBinding;
        m.cls = byoio::stun::MsgClass::Error;
        m.attrs.push_back(Attr{byoio::stun::kAttrErrorCode, ErrorCode{code, "x"}});
        return unwrap(byoio::stun::encode(m));
    }
    }  // namespace

    TEST_CASE("accepts a matching unsigned short-term success") {
        OpenSSLCrypto crypto;
        byoio::stun::ResponseCheck c;
        auto v = byoio::stun::check_response(to_span(validator_response(std::nullopt, false)), c,
                                             {}, crypto);
        REQUIRE(v);
        CHECK(v.value() == byoio::stun::ResponseVerdict::Accept);
    }

    TEST_CASE("discards a Request-class datagram and a wrong-method response") {
        OpenSSLCrypto crypto;
        byoio::stun::ResponseCheck c;
        c.response_cls = byoio::stun::MsgClass::Request;
        auto v = byoio::stun::check_response(to_span(validator_response(std::nullopt, false)), c,
                                             {}, crypto);
        REQUIRE(v);
        CHECK(v.value() == byoio::stun::ResponseVerdict::Discard);

        byoio::stun::ResponseCheck c2;
        c2.response_method = 0x0008;  // not what we asked
        auto v2 = byoio::stun::check_response(
            to_span(
                validator_response(std::nullopt, false, byoio::stun::MsgClass::Success, 0x0008)),
            c2, {}, crypto);
        REQUIRE(v2);
        CHECK(v2.value() == byoio::stun::ResponseVerdict::Discard);
    }

    TEST_CASE("discards an absent or corrupt FINGERPRINT when the extension is used") {
        OpenSSLCrypto crypto;
        byoio::stun::ResponseCheck c;
        c.require_fingerprint = true;
        auto v = byoio::stun::check_response(to_span(validator_response(std::nullopt, false)), c,
                                             {}, crypto);
        REQUIRE(v);
        CHECK(v.value() == byoio::stun::ResponseVerdict::Discard);

        auto corrupt = validator_response(std::nullopt, true);
        corrupt[corrupt.size() - 1] ^= std::byte{0xFF};
        auto v2 = byoio::stun::check_response(to_span(corrupt), c, {}, crypto);
        REQUIRE(v2);
        CHECK(v2.value() == byoio::stun::ResponseVerdict::Discard);

        auto ok = byoio::stun::check_response(to_span(validator_response(std::nullopt, true)), c,
                                              {}, crypto);
        REQUIRE(ok);
        CHECK(ok.value() == byoio::stun::ResponseVerdict::Accept);
    }

    TEST_CASE("signed request: verified response accepts, bad/missing MAC violates") {
        OpenSSLCrypto crypto;
        const auto key = byoio::stun::short_term_key("secret");
        byoio::stun::ResponseCheck c;
        c.signed_request = true;
        auto ok = byoio::stun::check_response(to_span(validator_response(key, false)), c,
                                              to_span(key), crypto);
        REQUIRE(ok);
        CHECK(ok.value() == byoio::stun::ResponseVerdict::Accept);

        // Wrong key signed the response.
        const auto wrong = byoio::stun::short_term_key("attacker");
        auto bad = byoio::stun::check_response(to_span(validator_response(wrong, false)), c,
                                               to_span(key), crypto);
        REQUIRE(bad);
        CHECK(bad.value() == byoio::stun::ResponseVerdict::IntegrityViolated);

        // No MAC at all.
        auto none = byoio::stun::check_response(to_span(validator_response(std::nullopt, false)), c,
                                                to_span(key), crypto);
        REQUIRE(none);
        CHECK(none.value() == byoio::stun::ResponseVerdict::IntegrityViolated);
    }

    TEST_CASE("unsigned 401/438 challenges stay exempt from re-authentication") {
        OpenSSLCrypto crypto;
        const auto key = byoio::stun::short_term_key("secret");
        byoio::stun::ResponseCheck c;
        c.signed_request = true;
        c.is_challenge_error = true;
        c.response_cls = byoio::stun::MsgClass::Error;
        auto v =
            byoio::stun::check_response(to_span(validator_error(401)), c, to_span(key), crypto);
        REQUIRE(v);
        CHECK(v.value() == byoio::stun::ResponseVerdict::Accept);
    }

    TEST_CASE("long-term: an unsigned Success is never trusted before the 401 dance") {
        OpenSSLCrypto crypto;
        byoio::stun::ResponseCheck c;
        c.long_term = true;
        c.signed_request = false;
        auto v = byoio::stun::check_response(to_span(validator_response(std::nullopt, false)), c,
                                             {}, crypto);
        REQUIRE(v);
        CHECK(v.value() == byoio::stun::ResponseVerdict::Discard);
    }
}

TEST_SUITE("encoder 16-bit length limits") {
    TEST_CASE("attribute values and bodies over 65535 bytes fail instead of truncating") {
        StunMessage m;
        m.method = kMethodBinding;
        m.attrs.push_back(Attr{0xC057, RawAttr{Bytes(70000, std::byte{0x00})}});
        auto r = encode(m);
        REQUIRE(!r);
        CHECK(r.error().message.value_or("").find("65535") != std::string::npos);

        // Body overflow with two individually-valid attributes.
        StunMessage m2;
        m2.method = kMethodBinding;
        m2.attrs.push_back(Attr{0xC057, RawAttr{Bytes(40000, std::byte{0x00})}});
        m2.attrs.push_back(Attr{0xC058, RawAttr{Bytes(40000, std::byte{0x00})}});
        auto r2 = encode(m2);
        REQUIRE(!r2);
        CHECK(r2.error().message.value_or("").find("body") != std::string::npos);

        // A large-but-legal single attribute still encodes.
        StunMessage m3;
        m3.method = kMethodBinding;
        m3.attrs.push_back(Attr{0xC057, RawAttr{Bytes(60000, std::byte{0x00})}});
        auto r3 = encode(m3);
        REQUIRE(r3);
        CHECK(r3.value().size() == 20 + 4 + 60000);
    }
}

TEST_SUITE("ERROR-CODE range validation (RFC 8489 §14.8)") {
    TEST_CASE("decode rejects class outside 3-6 or number above 99") {
        // Class 3, number 255: old code decoded it to 555 (non-canonical --
        // re-encodes as (5,55), so round-trips were not byte-stable).
        const Bytes bad_num{std::byte{0x00}, std::byte{0x00}, std::byte{0x03}, std::byte{0xFF}};
        auto r1 = decode_attr_value(kAttrErrorCode, to_span(bad_num), TxnId{});
        CHECK(!r1.has_value());
        const Bytes bad_cls{std::byte{0x00}, std::byte{0x00}, std::byte{0x02}, std::byte{0x05}};
        auto r2 = decode_attr_value(kAttrErrorCode, to_span(bad_cls), TxnId{});
        CHECK(!r2.has_value());
    }

    TEST_CASE("encode rejects codes outside 300-699") {
        StunMessage m;
        m.method = kMethodBinding;
        m.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{200, "too low"}});
        CHECK(!encode(m).has_value());
        StunMessage m2;
        m2.method = kMethodBinding;
        m2.attrs.push_back(Attr{kAttrErrorCode, ErrorCode{700, "too high"}});
        CHECK(!encode(m2).has_value());
    }
}

TEST_SUITE("PASSWORD-ALGORITHM length (RFC 8489 §14.12)") {
    // The value is Algorithm (2 bytes) + Algorithm Parameters Length (2
    // bytes) + the parameters. MD5 and SHA-256 take no parameters, so the
    // shortest well-formed value is 4 bytes.
    TEST_CASE("a value too short to hold the parameters length is rejected") {
        // 2 and 3 bytes used to decode as an algorithm.
        for (const std::size_t n :
             {std::size_t{0}, std::size_t{1}, std::size_t{2}, std::size_t{3}}) {
            const Bytes value(n, std::byte{0x02});
            CHECK(!decode_attr_value(kAttrPasswordAlgorithm, to_span(value), TxnId{}).has_value());
            CHECK(!decode(to_span(stun_msg_with_attr(kAttrPasswordAlgorithm, to_span(value))))
                       .has_value());
        }
    }

    TEST_CASE("4 bytes decode, with or without parameters") {
        const Bytes none{std::byte{0x00}, std::byte{0x02}, std::byte{0x00}, std::byte{0x00}};
        auto r = decode_attr_value(kAttrPasswordAlgorithm, to_span(none), TxnId{});
        REQUIRE(r);
        CHECK(std::get<PwdAlgorithm>(r.value()).algorithm == kPwdAlgSha256);
        // Algorithm 0x0042 with a parameters length of 2 and two parameter bytes.
        const Bytes with{std::byte{0x00}, std::byte{0x42}, std::byte{0x00},
                         std::byte{0x02}, std::byte{0xAA}, std::byte{0xBB}};
        auto r2 = decode_attr_value(kAttrPasswordAlgorithm, to_span(with), TxnId{});
        REQUIRE(r2);
        CHECK(std::get<PwdAlgorithm>(r2.value()).algorithm == 0x0042);
    }

    TEST_CASE("the parameters the length announces must be in the value") {
        // Used to decode whatever the length said: nothing read it. The first
        // announces 65535 parameter bytes and holds none.
        const Bytes none{std::byte{0x00}, std::byte{0x02}, std::byte{0xFF}, std::byte{0xFF}};
        // Two announced, one present.
        const Bytes part{std::byte{0x00}, std::byte{0x42}, std::byte{0x00}, std::byte{0x02},
                         std::byte{0xAA}};
        for (const auto& value : {none, part}) {
            CHECK(!decode_attr_value(kAttrPasswordAlgorithm, to_span(value), TxnId{}).has_value());
            CHECK(!decode(to_span(stun_msg_with_attr(kAttrPasswordAlgorithm, to_span(value))))
                       .has_value());
        }
    }

    TEST_CASE("padding may follow the parameters and nothing else may") {
        // RFC 8489 §14.12 has the receiver ignore the padding, so up to three
        // bytes past the parameters are read and dropped. A fourth is not
        // padding, and neither are four bytes after an algorithm that takes
        // no parameters.
        const Bytes head{std::byte{0x00}, std::byte{0x42}, std::byte{0x00}, std::byte{0x02}};
        const Bytes two{std::byte{0xAA}, std::byte{0xBB}};
        for (std::size_t pad = 0; pad <= 3; ++pad) {
            Bytes value = head;
            value.insert(value.end(), two.begin(), two.end());
            value.resize(value.size() + pad, std::byte{0});
            auto r = decode_attr_value(kAttrPasswordAlgorithm, to_span(value), TxnId{});
            REQUIRE(r);
            CHECK(std::get<PwdAlgorithm>(r.value()).algorithm == 0x0042);
        }
        Bytes beyond = head;
        beyond.insert(beyond.end(), two.begin(), two.end());
        beyond.resize(beyond.size() + 4, std::byte{0});
        CHECK(!decode_attr_value(kAttrPasswordAlgorithm, to_span(beyond), TxnId{}).has_value());
        const Bytes stray{std::byte{0x00}, std::byte{0x02}, std::byte{0x00}, std::byte{0x00},
                          std::byte{0xAA}, std::byte{0xBB}, std::byte{0xCC}, std::byte{0xDD}};
        CHECK(!decode_attr_value(kAttrPasswordAlgorithm, to_span(stray), TxnId{}).has_value());
    }
}

TEST_CASE("security attribute appends refuse to wrap the 16-bit message length") {
    OpenSSLCrypto crypto;
    // A body of 65,520 bytes leaves room for exactly 15 more: appending
    // MESSAGE-INTEGRITY (24) would need 65544 -> the old clamp reported
    // success with a wire length that had wrapped.
    auto build = [](std::size_t body) {
        StunMessage m;
        m.method = kMethodBinding;
        m.attrs.push_back(Attr{0xC057, RawAttr{Bytes(body, std::byte{0})}});
        return unwrap(encode(m));
    };
    // Capacity math: total = 20 + 4 + pad4(value); appending A more bytes
    // must keep total <= 65535, so pad4(value) <= 65511 - A.
    auto fits = build(65504);  // body 4+65504+24 = 65532
    CHECK(add_message_integrity(fits, to_span(short_term_key("k")), crypto).has_value());
    auto overflows = build(65505);  // pads to 65508 -> body 65536
    CHECK(!add_message_integrity(overflows, to_span(short_term_key("k")), crypto).has_value());
    auto sha_fits = build(65492);  // body 4+65492+36 = 65532
    CHECK(add_message_integrity_sha256(sha_fits, to_span(short_term_key("k")), crypto).has_value());
    auto sha_over = build(65493);  // pads to 65496 -> body 65536
    CHECK(
        !add_message_integrity_sha256(sha_over, to_span(short_term_key("k")), crypto).has_value());
    auto fp_fits = build(65520);  // body 4+65520+8 = 65532
    CHECK(add_fingerprint(fp_fits, crypto).has_value());
    auto fp_over = build(65521);  // pads to 65524 -> body 65536
    CHECK(!add_fingerprint(fp_over, crypto).has_value());
    // The encode->sign->fingerprint pipeline: a message that fits signing
    // exactly leaves no room for FINGERPRINT and fails there.
    auto pipeline = build(65504);
    REQUIRE(add_message_integrity(pipeline, to_span(short_term_key("k")), crypto).has_value());
    CHECK(pipeline.size() == 20 + 4 + 65504 + 24);
    CHECK(!add_fingerprint(pipeline, crypto).has_value());
}

// ---- Unknown comprehension-required attributes (RFC 8489 §6.3) ----

// What a reader may call an unknown comprehension-required attribute is decided
// in one place, is_understood_attr(). The TURN numbers and PADDING are written
// there by number, so each is pinned here to its constant, or to the registry.
TEST_CASE("is_understood_attr names every attribute the library has a constant for") {
    // A comprehension-optional attribute never has to be understood.
    CHECK(is_understood_attr(0xBEEF));
    CHECK(is_understood_attr(0xFFFF));

    // RFC 8489's and RFC 8445's comprehension-required attributes.
    for (const auto type : {kAttrMappedAddress, kAttrUsername, kAttrMessageIntegrity,
                            kAttrErrorCode, kAttrUnknownAttributes, kAttrRealm, kAttrNonce,
                            kAttrMessageIntegritySha256, kAttrPasswordAlgorithm, kAttrUserhash,
                            kAttrXorMappedAddress, kAttrPriority, kAttrUseCandidate}) {
        CAPTURE(type);
        CHECK(attr_comprehension_required(type));
        CHECK(is_understood_attr(type));
    }

    // RFC 8656's, each being the number the table names.
    for (const auto type : {byoio::turn::kAttrChannelNumber, byoio::turn::kAttrLifetime,
                            byoio::turn::kAttrXorPeerAddress, byoio::turn::kAttrData,
                            byoio::turn::kAttrXorRelayedAddress,
                            byoio::turn::kAttrRequestedAddressFamily, byoio::turn::kAttrEvenPort,
                            byoio::turn::kAttrRequestedTransport, byoio::turn::kAttrDontFragment,
                            byoio::turn::kAttrReservationToken, byoio::turn::kAttrConnectionId}) {
        CAPTURE(type);
        CHECK(attr_comprehension_required(type));
        CHECK(is_understood_attr(type));
    }

    // PADDING (RFC 5780 §7.6), which has no constant here: 0x0026.
    CHECK(is_understood_attr(0x0026));

    // What no layer understands: the last numbers of the comprehension-required
    // range; ACCESS-TOKEN (0x001B) and RESPONSE-PORT (0x0027), which go in
    // requests only; and 0x0003, which the registry holds as reserved (it was
    // CHANGE-REQUEST). The numbers are of an attribute type's type, as the
    // constants above are: a list of plain ones is a list of int, and MSVC
    // refuses its conversion to uint16_t where a function takes one (C4244,
    // an error with warnings as errors).
    constexpr std::uint16_t kNotUnderstood[] = {0x7FFE, 0x7FFF, 0x0003, 0x001B, 0x0027};
    for (const auto type : kNotUnderstood) {
        CAPTURE(type);
        CHECK(attr_comprehension_required(type));
        CHECK(!is_understood_attr(type));
    }
}

// A Binding success carrying the given attributes. XOR-MAPPED-ADDRESS and the
// two integrity attributes are made as what they are; any other type is raw
// bytes, `len` of them.
Bytes message_of(std::initializer_list<std::pair<std::uint16_t, std::size_t>> attrs) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = MsgClass::Success;
    for (const auto& [type, len] : attrs) {
        if (type == kAttrXorMappedAddress) {
            m.attrs.push_back(
                {type, AttrValue{XorMappedAddr{TransportAddress::ipv4({192, 0, 2, 1}, 1)}}});
        } else if (type == kAttrMessageIntegrity) {
            m.attrs.push_back({type, AttrValue{MsgIntegrity{}}});
        } else if (type == kAttrMessageIntegritySha256) {
            m.attrs.push_back({type, AttrValue{MsgIntegritySha256{Bytes(32, std::byte{0x02})}}});
        } else {
            m.attrs.push_back({type, AttrValue{RawAttr{Bytes(len, std::byte{0x01})}}});
        }
    }
    return unwrap(encode(m));
}

TEST_CASE("unknown_comprehension_required lists what a message carries that no layer understands") {
    constexpr std::uint16_t kUnknown = 0x7FFE;
    constexpr std::uint16_t kUnknownToo = 0x7FFF;
    const auto listed = [](const Bytes& bytes) {
        const auto found = unknown_comprehension_required(to_span(bytes));
        return std::vector<std::uint16_t>{found.begin(), found.end()};
    };

    // In the order of the message, each as often as it appears, and nothing of
    // the known attribute between them.
    CHECK(listed(message_of(
              {{kUnknown, 4}, {kAttrXorMappedAddress, 8}, {kUnknownToo, 4}, {kUnknown, 8}})) ==
          std::vector<std::uint16_t>{kUnknown, kUnknownToo, kUnknown});

    // Nothing of an unknown comprehension-optional attribute, of PADDING or of a
    // TURN attribute: a Binding response may carry the two, and a client has
    // no reason to refuse it for them.
    CHECK(listed(message_of({{0xBEEF, 4}, {0x0026, 40}, {byoio::turn::kAttrLifetime, 4}})).empty());

    // RFC 8489 §9 has an agent ignore what follows MESSAGE-INTEGRITY, and what
    // follows MESSAGE-INTEGRITY-SHA256; the walk is the decoders', so neither is
    // reported. Before either, it is.
    CHECK(listed(message_of({{kAttrMessageIntegrity, 20}, {kUnknown, 4}})).empty());
    CHECK(listed(message_of({{kAttrMessageIntegritySha256, 32}, {kUnknown, 4}})).empty());
    CHECK(listed(message_of({{kUnknown, 4}, {kAttrMessageIntegrity, 20}, {kUnknownToo, 4}})) ==
          std::vector<std::uint16_t>{kUnknown});

    // A message that is none, or whose body lies about what follows: what the
    // walk found before the fault, and nothing for the first.
    CHECK(unknown_comprehension_required(Bytes{4, std::byte{0x00}}).empty());
    auto cut = message_of({{kUnknown, 4}, {kUnknownToo, 8}});
    cut.resize(32);  // the second attribute keeps its header and two bytes of a value
    cut[2] = std::byte{0x00};
    cut[3] = std::byte{0x0C};  // the header now says twelve bytes of body
    CHECK(listed(cut) == std::vector<std::uint16_t>{kUnknown});
}

namespace {

// A Binding message of `cls` carrying one address attribute of `type` -- an
// IPv4 address, 1.2.3.4:0x1234 -- with its family byte set to `family`.
Bytes address_message(MsgClass cls, std::uint16_t type, std::uint8_t family) {
    StunMessage m;
    m.method = kMethodBinding;
    m.cls = cls;
    const auto addr = TransportAddress::ipv4({1, 2, 3, 4}, 0x1234);
    if (type == kAttrXorMappedAddress) {
        m.attrs.push_back({type, AttrValue{XorMappedAddr{addr}}});
    } else {
        m.attrs.push_back({type, AttrValue{MappedAddr{addr}}});
    }
    return with_address_family(unwrap(encode(m)), type, family);
}

std::vector<std::uint16_t> types_of(const StunMessage& m) {
    std::vector<std::uint16_t> out;
    out.reserve(m.attrs.size());
    for (const auto& a : m.attrs) out.push_back(a.type);
    return out;
}

// A family byte no RFC defines; the address attributes the STUN decoder reads,
// and the three the TURN one does.
constexpr std::uint8_t kIPv4Family = 0x01;
constexpr std::uint8_t kNoFamily = 0x04;
constexpr std::uint16_t kAddressTypes[] = {kAttrMappedAddress, kAttrXorMappedAddress,
                                           kAttrAlternateServer};
constexpr std::uint16_t kTurnAddressTypes[] = {
    byoio::turn::kAttrXorRelayedAddress, byoio::turn::kAttrXorPeerAddress, kAttrXorMappedAddress};

}  // namespace

// RFC 8489 §6.3.3, of the mapped address of a success response: "If it is an
// unsupported address family, the attribute SHOULD be ignored." The decoder
// leaves an address attribute of a family no reader reads out of a response,
// and the client that reads the response finds no address where it looked.
// Until it did, the message did not decode.
TEST_SUITE("decode: an address attribute of a family no reader reads") {
    TEST_CASE("In a response it is ignored, whichever address attribute carries it") {
        constexpr int kClasses[] = {static_cast<int>(MsgClass::Success),
                                    static_cast<int>(MsgClass::Error)};
        for (const int cls : kClasses) {
            for (const auto type : kAddressTypes) {
                CAPTURE(cls);
                CAPTURE(type);
                const auto bytes = address_message(static_cast<MsgClass>(cls), type, kNoFamily);
                const auto decoded = decode(to_span(bytes));
                REQUIRE(decoded);
                CHECK(static_cast<int>(decoded.value().cls) == cls);
                CHECK(types_of(decoded.value()).empty());
            }
        }
    }

    TEST_CASE("Beside another attribute, that one is read and it is not") {
        auto m =
            decode(to_span(address_message(MsgClass::Success, kAttrXorMappedAddress, kIPv4Family)));
        REQUIRE(m);
        m.value().attrs.push_back({kAttrSoftware, AttrValue{TextAttr{"byoio test"}}});
        const auto bytes =
            with_address_family(unwrap(encode(m.value())), kAttrXorMappedAddress, kNoFamily);
        const auto decoded = decode(to_span(bytes));
        REQUIRE(decoded);
        CHECK(types_of(decoded.value()) == std::vector<std::uint16_t>{kAttrSoftware});
    }

    // A request or an indication is not a client's to read an address out of:
    // there the attribute is one that cannot be read, and fails the message as
    // any such attribute does.
    TEST_CASE("In a request or an indication the message does not decode") {
        constexpr int kClasses[] = {static_cast<int>(MsgClass::Request),
                                    static_cast<int>(MsgClass::Indication)};
        for (const int cls : kClasses) {
            CAPTURE(cls);
            const auto bytes =
                address_message(static_cast<MsgClass>(cls), kAttrXorMappedAddress, kNoFamily);
            const auto decoded = decode(to_span(bytes));
            REQUIRE(!decoded);
            CHECK(decoded.error().message ==
                  std::optional<std::string>{"unknown address family byte"});
        }
    }

    TEST_CASE("An address of a family that is read is decoded however it comes up short") {
        const auto good = address_message(MsgClass::Success, kAttrXorMappedAddress, kIPv4Family);
        // Four bytes of an IPv4 mapped address, where the port and four address
        // bytes are due: truncated, and not ignored.
        CHECK(!decode(to_span(with_value_cut(good, kAttrXorMappedAddress, 4))).has_value());
        // One byte: no family byte to go by, and truncated too.
        CHECK(!decode(to_span(with_value_cut(good, kAttrXorMappedAddress, 1))).has_value());
        // Of a family no reader reads the length makes no difference: ignored in
        // a response all the same.
        const auto short_odd = with_value_cut(
            with_address_family(good, kAttrXorMappedAddress, kNoFamily), kAttrXorMappedAddress, 4);
        const auto decoded = decode(to_span(short_odd));
        REQUIRE(decoded);
        CHECK(decoded.value().attrs.empty());
    }

    TEST_CASE("The families a reader reads are decoded as addresses") {
        // IPv6, masked, in a response: not the family the Binding transaction
        // went over, and read all the same (RFC 8489 §6.3.3 lets a client use
        // the value).
        const auto addr = TransportAddress::ipv6(
            {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, 50000);
        StunMessage m;
        m.cls = MsgClass::Success;
        m.attrs.push_back({kAttrXorMappedAddress, AttrValue{XorMappedAddr{addr}}});
        const auto decoded = decode(to_span(unwrap(encode(m))));
        REQUIRE(decoded);
        // Required, not checked: the next line reads the first attribute.
        REQUIRE(types_of(decoded.value()) == std::vector<std::uint16_t>{kAttrXorMappedAddress});
        CHECK(std::get<XorMappedAddr>(decoded.value().attrs[0].value).addr == addr);
        // IPv4, unmasked: a port and four address bytes as they are.
        const auto plain =
            decode(to_span(address_message(MsgClass::Success, kAttrMappedAddress, kIPv4Family)));
        REQUIRE(plain);
        REQUIRE(types_of(plain.value()) == std::vector<std::uint16_t>{kAttrMappedAddress});
        CHECK(std::get<MappedAddr>(plain.value().attrs[0].value).addr ==
              TransportAddress::ipv4({1, 2, 3, 4}, 0x1234));
    }

    TEST_CASE("The two helpers say what the decoder goes by") {
        CHECK(is_address_attr(kAttrMappedAddress));
        CHECK(is_address_attr(kAttrXorMappedAddress));
        CHECK(is_address_attr(kAttrAlternateServer));
        CHECK_FALSE(is_address_attr(kAttrSoftware));
        // TURN's two are named by the TURN decoder itself.
        CHECK_FALSE(is_address_attr(byoio::turn::kAttrXorPeerAddress));
        CHECK_FALSE(is_address_attr(byoio::turn::kAttrXorRelayedAddress));

        CHECK(byoio::core::is_supported_family_byte(kIPv4Family));
        CHECK(byoio::core::is_supported_family_byte(std::uint8_t{0x02}));
        CHECK_FALSE(byoio::core::is_supported_family_byte(std::uint8_t{0x00}));
        CHECK_FALSE(byoio::core::is_supported_family_byte(kNoFamily));

        const auto names = [](std::initializer_list<std::byte> value) {
            return byoio::core::names_unsupported_address_family(Bytes{value});
        };
        CHECK_FALSE(names({std::byte{0x00}, std::byte{0x01}, std::byte{0}, std::byte{0}}));
        CHECK_FALSE(names({std::byte{0x00}, std::byte{0x02}}));
        CHECK(names({std::byte{0x00}, std::byte{kNoFamily}, std::byte{0}, std::byte{0}}));
        // Too short for a family byte: not judged here.
        CHECK_FALSE(names({std::byte{0x00}}));
        CHECK_FALSE(names({}));
    }
}

// The TURN decoder reads XOR-PEER-ADDRESS and XOR-RELAYED-ADDRESS as addresses
// too, and goes by the same rule.
TEST_SUITE("turn::decode: an address attribute of a family no reader reads") {
    TEST_CASE("Left out of a response, and failing a request") {
        const auto message = [&](MsgClass cls, std::uint16_t type) {
            byoio::turn::TurnMessage m;
            m.method = kMethodAllocate;
            m.cls = cls;
            const auto addr = TransportAddress::ipv4({1, 2, 3, 4}, 0x1234);
            if (type == byoio::turn::kAttrXorRelayedAddress) {
                m.attrs.push_back(
                    {type, byoio::turn::TurnAttrValue{byoio::turn::XorRelayedAddress{addr}}});
            } else if (type == byoio::turn::kAttrXorPeerAddress) {
                m.attrs.push_back(
                    {type, byoio::turn::TurnAttrValue{byoio::turn::XorPeerAddress{addr}}});
            } else {
                m.attrs.push_back(shared_attr(type, AttrValue{XorMappedAddr{addr}}));
            }
            return with_address_family(unwrap(byoio::turn::encode(m)), type, kNoFamily);
        };
        for (const auto type : kTurnAddressTypes) {
            CAPTURE(type);
            const auto success = byoio::turn::decode(to_span(message(MsgClass::Success, type)));
            REQUIRE(success);
            CHECK(success.value().attrs.empty());
            const auto request = byoio::turn::decode(to_span(message(MsgClass::Request, type)));
            REQUIRE(!request);
            CHECK(request.error().message ==
                  std::optional<std::string>{"unknown address family byte"});
        }
    }
}
