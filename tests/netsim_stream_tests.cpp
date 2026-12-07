#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "byoio/netsim/stream.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/stream.hpp"
#include "doctest.h"
using namespace byoio::core;
using namespace byoio::netsim;
using namespace std::chrono_literals;
static TransportAddress addr = TransportAddress::ipv4({203, 0, 113, 1}, 3478);
TEST_CASE("stream backpressure, ordering, coalescing and half close") {
    SimStreamNetwork net;
    SimStreamSocket listener(net), client(net);
    listener.bind(addr);
    listener.listen(2);
    StreamConfig cfg;
    cfg.capacity = 5;
    cfg.max_write = 3;
    cfg.max_read = 2;
    cfg.latency = 10ms;
    client.connect(addr, cfg);
    auto accepted = listener.accept();
    REQUIRE(accepted);
    Bytes bytes{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}, std::byte{5}, std::byte{6}};
    CHECK(client.write(to_span(bytes)) == 3);
    CHECK(client.write(to_span(bytes).subspan(3)) == 2);
    CHECK(client.write(to_span(bytes)) == 0);
    CHECK(accepted->read().kind == StreamRead::Kind::WouldBlock);
    client.shutdown_write();
    net.advance(10ms);
    Bytes received;
    for (int i = 0; i < 3; ++i) {
        auto r = accepted->read();
        received.insert(received.end(), r.bytes.begin(), r.bytes.end());
    }
    CHECK(received == Bytes(bytes.begin(), bytes.begin() + 5));
    CHECK(accepted->read().kind == StreamRead::Kind::Eof);
    CHECK(accepted->write(to_span(bytes)) == 3);
    net.advance(10ms);
    CHECK(client.read().bytes.size() == 2);
    accepted->reset();
    CHECK(client.read().kind == StreamRead::Kind::Reset);
}
TEST_CASE("connect delay, refusal, blackhole, backlog and listener close") {
    SimStreamNetwork net;
    SimStreamSocket listener(net);
    listener.bind(addr);
    listener.listen(1);
    StreamConfig cfg;
    cfg.connect_delay = 20ms;
    SimStreamSocket a(net);
    a.connect(addr, cfg);
    CHECK(a.state() == StreamState::Connecting);
    REQUIRE(net.poll_timeout());
    net.advance(20ms);
    CHECK(a.state() == StreamState::Connected);
    SimStreamSocket b(net);
    b.connect(addr);
    CHECK(b.state() == StreamState::Refused);
    listener.close();
    CHECK(a.state() == StreamState::Reset);
    SimStreamSocket c(net);
    cfg.outcome = ConnectOutcome::Blackhole;
    cfg.connect_timeout = 30ms;
    c.connect(addr, cfg);
    net.advance(30ms);
    CHECK(c.state() == StreamState::TimedOut);
    SimStreamSocket d(net);
    d.connect(addr);
    CHECK(d.state() == StreamState::Refused);
    CHECK_THROWS(net.advance(-1ms));
    CHECK_THROWS(net.advance_to(TimePoint{}));
}
TEST_CASE("TURN framing handles every split, padding and coalesced reserved frames") {
    Bytes stun(20);
    stun[4] = std::byte{0x21};
    stun[5] = std::byte{0x12};
    stun[6] = std::byte{0xa4};
    stun[7] = std::byte{0x42};
    for (std::size_t split = 0; split <= stun.size(); ++split) {
        byoio::turn::StreamDecoder decoder;
        int count = 0;
        auto deliver = [&](ByteSpan b) -> result<void, Error> {
            CHECK(b.size() == 20);
            ++count;
            return {};
        };
        REQUIRE(decoder.feed(to_span(stun).first(split), deliver));
        REQUIRE(decoder.feed(to_span(stun).subspan(split), deliver));
        CHECK(count == 1);
        CHECK(decoder.buffered() == 0);
        CHECK(decoder.finish());
    }
    for (unsigned len = 0; len < 5; ++len) {
        Bytes channel((4 + len + 3) & ~3u, std::byte{0xff});
        channel[0] = std::byte{0x40};
        channel[1] = std::byte{0};
        channel[2] = std::byte{0};
        channel[3] = std::byte(len);
        Bytes reserved = channel;
        reserved[0] = std::byte{0x50};
        reserved.insert(reserved.end(), channel.begin(), channel.end());
        reserved.insert(reserved.end(), stun.begin(), stun.end());
        byoio::turn::StreamDecoder decoder;
        int count = 0;
        for (auto byte : reserved)
            REQUIRE(decoder.feed(ByteSpan(&byte, 1), [&](ByteSpan) -> result<void, Error> {
                ++count;
                return {};
            }));
        CHECK(count == 2);
        CHECK(decoder.finish());
    }
    byoio::turn::StreamDecoder truncated;
    REQUIRE(truncated.feed(to_span(stun).first(19),
                           [](ByteSpan) -> result<void, Error> { return {}; }));
    CHECK_FALSE(truncated.finish());
    stun[4] = std::byte{0};
    byoio::turn::StreamDecoder bad;
    CHECK_FALSE(bad.feed(to_span(stun), [](ByteSpan) -> result<void, Error> { return {}; }));
}
TEST_CASE("a frame in the reserved channel range is dropped whole and the stream goes on") {
    // RFC 8656 §12.6: a ChannelData message on a channel number in the
    // reserved range, 0x5000 through 0xFFFF, is "silently discarded". The
    // range reaches the top of the 16 bits, so a first byte of 0x80 or above
    // -- neither STUN nor a channel -- is dropped by the frame's padded
    // length and does not end the stream. Pinned so that a change is a
    // decision, not an accident.
    Bytes stun(20);
    stun[4] = std::byte{0x21};
    stun[5] = std::byte{0x12};
    stun[6] = std::byte{0xa4};
    stun[7] = std::byte{0x42};
    Bytes channel(8, std::byte{0xab});
    channel[0] = std::byte{0x40};
    channel[1] = std::byte{0};
    channel[2] = std::byte{0};
    channel[3] = std::byte{4};
    for (const unsigned first : {0x50u, 0x7fu, 0x80u, 0xbfu, 0xc0u, 0xffu}) {
        for (const unsigned len : {0u, 1u, 2u, 5u}) {
            CAPTURE(first);
            CAPTURE(len);
            Bytes reserved((4 + len + 3) & ~3u, std::byte{0xcc});
            reserved[0] = static_cast<std::byte>(first);
            reserved[1] = std::byte{0};
            reserved[2] = std::byte{0};
            reserved[3] = static_cast<std::byte>(len);
            Bytes stream = reserved;
            stream.insert(stream.end(), channel.begin(), channel.end());
            stream.insert(stream.end(), stun.begin(), stun.end());
            byoio::turn::StreamDecoder decoder;
            Bytes delivered_first, delivered_second;
            int delivered = 0;
            REQUIRE(decoder.feed(to_span(stream), [&](ByteSpan b) -> result<void, Error> {
                (++delivered == 1 ? delivered_first : delivered_second).assign(b.begin(), b.end());
                return {};
            }));
            // Nothing of the reserved frame reaches the callback. The
            // ChannelData frame and the STUN message behind it do, whole.
            REQUIRE(delivered == 2);
            CHECK(delivered_first == channel);
            CHECK(delivered_second == stun);
            CHECK(decoder.buffered() == 0);
            REQUIRE(decoder.finish());
        }
    }
}
TEST_CASE("write queue retains tails and bounds storage") {
    byoio::turn::StreamWriteQueue queue(4);
    REQUIRE(queue.push(Bytes(4, std::byte{1})));
    CHECK_FALSE(queue.push(Bytes(1)));
    queue.consume(3);
    CHECK(queue.front().size() == 1);
    REQUIRE(queue.push(Bytes(2, std::byte{2})));
    queue.consume(1);
    CHECK(queue.front().size() == 2);
    CHECK_THROWS(queue.consume(3));
    queue.consume(2);
    CHECK(queue.size() == 0);
}
TEST_CASE("reliable TURN does not retransmit and reports timeout and connection failure") {
    using namespace byoio::turn;
    TurnClient<> client(addr, {"alice", "realm", "secret", ""}, ReliableTransport{100ms});
    client.set_now(TimePoint{});
    TurnClientCmd cmd{};
    cmd.kind = TurnClientCmd::Kind::Allocate;
    REQUIRE(client.handle_write(cmd));
    REQUIRE(client.poll_write());
    REQUIRE(client.handle_timeout(TimePoint{} + 99ms));
    CHECK_FALSE(client.poll_write());
    CHECK_FALSE(client.poll_read());
    REQUIRE(client.handle_timeout(TimePoint{} + 100ms));
    CHECK_FALSE(client.poll_write());
    REQUIRE(client.poll_read());
    TurnClient<> failed(addr, {"alice", "realm", "secret", ""}, ReliableTransport{});
    REQUIRE(failed.handle_write(cmd));
    REQUIRE(failed.handle_event({TurnClientSignal::Kind::ConnectionFailed}));
    CHECK(failed.closed());
    CHECK_FALSE(failed.poll_write());
    REQUIRE(failed.poll_read());
    CHECK_FALSE(failed.poll_timeout());
}
TEST_CASE(
    "stream ownership, accepted connection survives listener closure, coalescing and config "
    "validation") {
    SimStreamNetwork net;
    SimStreamSocket listener(net), a(net);
    listener.bind(addr);
    listener.listen();
    a.connect(addr);
    auto b = listener.accept();
    REQUIRE(b);
    listener.close();
    Bytes one(1, std::byte{7});
    CHECK(a.write(to_span(one)) == 1);
    CHECK(a.write(to_span(one)) == 1);
    CHECK(b->read().bytes == Bytes(2, std::byte{7}));
    SimStreamSocket moved(std::move(a));
    // The socket API guarantees Closed state after move.
    // NOLINTNEXTLINE(bugprone-use-after-move)
    CHECK(a.state() == StreamState::Closed);
    SimStreamSocket assigned(net);
    assigned = std::move(moved);
    // The socket API guarantees Closed state after move.
    // NOLINTNEXTLINE(bugprone-use-after-move)
    CHECK(moved.state() == StreamState::Closed);
    assigned.close();
    CHECK(b->read().kind == StreamRead::Kind::Eof);
    SimStreamSocket invalid(net);
    StreamConfig cfg;
    cfg.capacity = 0;
    CHECK_THROWS(invalid.connect(addr, cfg));
    CHECK_THROWS((void)invalid.read());
    CHECK_THROWS((void)b->read(0));
}
TEST_CASE("jitter preserves order and connect deadline precedes a late connect") {
    SimStreamNetwork net(42);
    SimStreamSocket listener(net), client(net);
    listener.bind(addr);
    listener.listen();
    StreamConfig cfg;
    cfg.latency = 1ms;
    cfg.jitter = 100ms;
    cfg.max_write = 1;
    client.connect(addr, cfg);
    auto server = listener.accept();
    REQUIRE(server);
    Bytes expected;
    for (unsigned i = 0; i < 100; ++i) {
        std::byte b{static_cast<unsigned char>(i)};
        expected.push_back(b);
        REQUIRE(client.write(ByteSpan(&b, 1)) == 1);
    }
    net.advance(101ms);
    CHECK(server->read().bytes == expected);
    SimStreamSocket late(net);
    cfg.connect_delay = 20ms;
    cfg.connect_timeout = 10ms;
    late.connect(addr, cfg);
    net.advance(30ms);
    CHECK(late.state() == StreamState::TimedOut);
}
TEST_CASE(
    "stream decoder accepts maximum frames and rejects malformed lengths, cookie and callback "
    "errors") {
    using byoio::turn::StreamDecoder;
    Bytes maximum(65552);
    maximum[2] = std::byte{0xff};
    maximum[3] = std::byte{0xfc};
    maximum[4] = std::byte{0x21};
    maximum[5] = std::byte{0x12};
    maximum[6] = std::byte{0xa4};
    maximum[7] = std::byte{0x42};
    StreamDecoder decoder;
    int count = 0;
    REQUIRE(decoder.feed(to_span(maximum).first(maximum.size() - 1),
                         [&](ByteSpan) -> result<void, Error> {
                             ++count;
                             return {};
                         }));
    CHECK(decoder.buffered() == 65551);
    REQUIRE(decoder.feed(to_span(maximum).last(1), [&](ByteSpan b) -> result<void, Error> {
        CHECK(b.size() == 65552);
        ++count;
        return {};
    }));
    CHECK(count == 1);
    Bytes header{std::byte{0}, std::byte{0}, std::byte{0}, std::byte{1}};
    StreamDecoder bad;
    CHECK_FALSE(bad.feed(to_span(header), [](ByteSpan) -> result<void, Error> { return {}; }));
    StreamDecoder callback;
    maximum.resize(20);
    maximum[2] = maximum[3] = std::byte{0};
    CHECK_FALSE(callback.feed(to_span(maximum), [](ByteSpan) -> result<void, Error> {
        return Error{ErrorCategory::Invalid, 1};
    }));
    CHECK_FALSE(callback.feed({}, [](ByteSpan) -> result<void, Error> { return {}; }));
}
TEST_CASE("listener cleanup handles pending connections after peer shutdown") {
    SimStreamNetwork net;
    SimStreamSocket listener(net), client(net);
    listener.bind(addr);
    listener.listen();
    client.connect(addr);
    SUBCASE("peer reset before accept") {
        client.reset();
    }
    SUBCASE("peer half-close before accept") {
        client.shutdown_write();
    }
    SUBCASE("peer close before accept") {
        client.close();
    }
    const bool peer_closed = client.state() == StreamState::Closed;
    listener.close();
    listener.close();
    CHECK(listener.state() == StreamState::Closed);
    if (peer_closed) {
        CHECK(client.state() == StreamState::Closed);
    } else {
        CHECK(client.read().kind == StreamRead::Kind::Reset);
    }
    // The listener's binding must be released even when its pending peer reset.
    SimStreamSocket replacement(net);
    replacement.bind(addr);
    replacement.listen();
}
