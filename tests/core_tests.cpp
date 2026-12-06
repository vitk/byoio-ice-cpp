#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <array>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <utility>
#include <variant>

#include "byoio/core/bytes.hpp"
#include "byoio/core/clock.hpp"
#include "byoio/core/concepts.hpp"
#include "byoio/core/cursor.hpp"
#include "byoio/core/error.hpp"
#include "byoio/core/ints.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "doctest.h"

using namespace byoio::core;

namespace {

// A minimal sans-IO Protocol implementation (mirrors the sansio README's
// uppercase example) used to prove the Protocol concept is usable.
struct UppercaseProtocol {
    using rout_type = std::string;
    using wout_type = std::string;
    using eout_type = std::monostate;
    using error_type = Error;
    using time_type = std::monostate;

    std::deque<std::string> routs;
    std::deque<std::string> wouts;

    result<void, error_type> handle_read(std::string msg) {
        std::string up;
        up.reserve(msg.size());
        for (char c : msg) {
            up.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
        }
        routs.push_back(std::move(up));
        return {};
    }
    result<void, error_type> handle_write(std::string msg) {
        wouts.push_back(std::move(msg));
        return {};
    }
    result<void, error_type> handle_event(std::monostate) { return {}; }
    result<void, error_type> handle_timeout(std::monostate) { return {}; }
    std::optional<std::string> poll_read() {
        if (routs.empty()) return std::nullopt;
        auto v = std::move(routs.front());
        routs.pop_front();
        return v;
    }
    std::optional<std::string> poll_write() {
        if (wouts.empty()) return std::nullopt;
        auto v = std::move(wouts.front());
        wouts.pop_front();
        return v;
    }
    std::optional<std::monostate> poll_event() { return std::nullopt; }
    std::optional<std::monostate> poll_timeout() { return std::nullopt; }
    result<void, error_type> close() { return {}; }
};
static_assert(Protocol<UppercaseProtocol, std::string, std::string, std::monostate>);

}  // namespace

TEST_SUITE("ints") {
    TEST_CASE("be16/be32 round-trip") {
        uint8_t b[4];
        store_be16(b, 0x1234);
        CHECK(b[0] == 0x12);
        CHECK(b[1] == 0x34);
        CHECK(load_be16(b) == 0x1234);
        store_be32(b, 0x12345678);
        CHECK(load_be32(b) == 0x12345678);
    }
    TEST_CASE("constants") {
        CHECK(kMagicCookie == 0x2112A442u);
        CHECK(kMagicCookieHi16 == 0x2112u);
        CHECK(kStunHeaderLen == 20);
        CHECK(kTxnIdLen == 12);
    }
}

TEST_SUITE("result and error") {
    TEST_CASE("result<void,Error>") {
        result<void, Error> ok;
        CHECK(ok.has_value());
        CHECK(static_cast<bool>(ok));
        result<void, Error> bad = Error{ErrorCategory::Parse, 400, "x"};
        CHECK(!bad.has_value());
        CHECK(bad.error().code == 400);
        CHECK(bad.error().category == ErrorCategory::Parse);
    }
    TEST_CASE("result<T,Error> map/and_then propagate errors") {
        result<int, Error> r = 21;
        auto r2 = std::move(r).map([](int v) { return v * 2; });
        REQUIRE(r2.has_value());
        CHECK(r2.value() == 42);
        auto r3 = std::move(r2).and_then([](int v) -> result<int, Error> {
            if (v < 0) return Error{ErrorCategory::Invalid, 0, "neg"};
            return v + 1;
        });
        REQUIRE(r3.has_value());
        CHECK(r3.value() == 43);
        result<int, Error> e = Error{ErrorCategory::Auth, 401};
        auto e2 = std::move(e).map([](int v) { return v * 2; });
        CHECK(!e2.has_value());
        CHECK(e2.error().code == 401);
    }
    TEST_CASE("error_code interop") {
        Error e{ErrorCategory::Parse, 400, "bad"};
        auto ec = make_error_code(e);
        CHECK(ec.category().name() == std::string("byoio.core"));
        CHECK(!ec.message().empty());
    }
}

TEST_SUITE("cursor") {
    TEST_CASE("reads then overrun") {
        Bytes raw = {std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78}};
        Cursor c{to_span(raw)};
        CHECK(c.read_be16().value() == 0x1234);
        CHECK(c.read_be16().value() == 0x5678);
        CHECK(!c.read_u8().has_value());
        auto over = c.read_be16();
        CHECK(!over.has_value());
        CHECK(over.error().category == ErrorCategory::Buffer);
    }
    // The overrun error owns its message: "cursor read overrun" is longer than
    // libstdc++'s 15-character small buffer, so a failing read allocates there.
    // A noexcept reader would turn an allocation failure into std::terminate()
    // instead of the std::bad_alloc every other allocation in this library
    // throws, so the readers must stay free of noexcept.
    TEST_CASE("the readers are not noexcept: an overrun error can allocate") {
        CHECK_FALSE(noexcept(std::declval<Cursor&>().read_span(1)));
        CHECK_FALSE(noexcept(std::declval<Cursor&>().read_u8()));
        CHECK_FALSE(noexcept(std::declval<Cursor&>().read_be16()));
        CHECK_FALSE(noexcept(std::declval<Cursor&>().read_be32()));
        CHECK_FALSE(noexcept(std::declval<Cursor&>().skip(1)));
    }
    TEST_CASE("writer round-trip and pad_to") {
        Writer w;
        w.write_u8(0x01);
        w.write_be16(0x0203);
        w.write_be32(0x04050607);
        const unsigned char ab[] = "AB";
        w.write_bytes(ByteSpan{as_byte(ab), 2});
        w.pad_to(4);  // 1+2+4+2 = 9 -> pad to 12
        CHECK(w.size() == 12);
        Cursor c{w.span()};
        CHECK(c.read_u8().value() == 0x01);
        CHECK(c.read_be16().value() == 0x0203);
        CHECK(c.read_be32().value() == 0x04050607);
        auto s = c.read_span(2);
        REQUIRE(s.has_value());
        CHECK(as_u8(s.value().data())[0] == 'A');
        CHECK(as_u8(s.value().data())[1] == 'B');
        CHECK(c.read_span(3).value().size() == 3);  // zero padding
    }
}

TEST_SUITE("transport address") {
    TEST_CASE("mapped v4 round-trip") {
        auto a = TransportAddress::ipv4({192, 168, 1, 10}, 5000);
        Writer w;
        CHECK(write_address_value(w, a).has_value());
        Cursor c{w.span()};
        auto r = read_address_value(c);
        REQUIRE(r.has_value());
        CHECK(r.value() == a);
    }
    TEST_CASE("mapped v6 round-trip") {
        std::array<std::uint8_t, 16> oct{};
        for (int i = 0; i < 16; ++i) oct[i] = static_cast<std::uint8_t>(i);
        auto a = TransportAddress::ipv6(oct, 65535);
        Writer w;
        CHECK(write_address_value(w, a).has_value());
        Cursor c{w.span()};
        auto r = read_address_value(c);
        REQUIRE(r.has_value());
        CHECK(r.value() == a);
    }
    TEST_CASE("xor v4 xors and round-trips") {
        auto a = TransportAddress::ipv4({10, 0, 0, 1}, 1234);
        Bytes txn(kTxnIdLen, std::byte{0});
        for (std::size_t i = 0; i < kTxnIdLen; ++i)
            txn[i] = std::byte{static_cast<std::uint8_t>(0x10 + i)};
        Writer w;
        CHECK(write_xor_address_value(w, a, kMagicCookie, to_span(txn)).has_value());
        // Verify XOR actually happened by reading raw (non-XOR) bytes.
        Cursor raw{w.span()};
        auto x = read_address_value(raw);
        REQUIRE(x.has_value());
        CHECK(x.value().port == static_cast<std::uint16_t>(1234u ^ 0x2112u));
        CHECK(std::get<Ipv4>(x.value().ip).octets[0] == static_cast<std::uint8_t>(10u ^ 0x21u));
        // Round-trip through XOR decode.
        Cursor c{w.span()};
        auto r = read_xor_address_value(c, kMagicCookie, to_span(txn));
        REQUIRE(r.has_value());
        CHECK(r.value() == a);
    }
    TEST_CASE("xor v6 round-trip") {
        std::array<std::uint8_t, 16> oct{};
        for (int i = 0; i < 16; ++i) oct[i] = static_cast<std::uint8_t>(0xF0 | i);
        auto a = TransportAddress::ipv6(oct, 3478);
        Bytes txn(kTxnIdLen, std::byte{0xAB});
        Writer w;
        CHECK(write_xor_address_value(w, a, kMagicCookie, to_span(txn)).has_value());
        Cursor c{w.span()};
        auto r = read_xor_address_value(c, kMagicCookie, to_span(txn));
        REQUIRE(r.has_value());
        CHECK(r.value() == a);
    }
}

TEST_SUITE("Protocol concept") {
    TEST_CASE("uppercase protocol behaves") {
        UppercaseProtocol p;
        CHECK(p.handle_read("hello world").has_value());
        auto out = p.poll_read();
        REQUIRE(out.has_value());
        CHECK(*out == std::string{"HELLO WORLD"});
        CHECK(!p.poll_read().has_value());
    }
    TEST_CASE("FakeClock advances") {
        static_assert(Clock<FakeClock>);
        FakeClock clk;
        CHECK(clk.now().time_since_epoch().count() == 0);
        clk.advance(std::chrono::nanoseconds{100});
        CHECK(clk.now().time_since_epoch().count() == 100);
    }
}
