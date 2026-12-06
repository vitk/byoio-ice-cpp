// Real TCP/TLS TURN integration using Boost.Asio sockets and the library TLS engine.
#define DOCTEST_CONFIG_IMPLEMENT
#include <openssl/x509v3.h>

#include <boost/asio.hpp>
#include <map>
#include <memory>
#include <thread>
#include <utility>

#include "byoio/transport/tls_stream.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/server.hpp"
#include "byoio/turn/stream.hpp"
#include "doctest.h"
namespace asio = boost::asio;
using tcp = asio::ip::tcp;
using udp = asio::ip::udp;
using namespace byoio::core;
using namespace byoio::turn;
using namespace std::chrono_literals;
using byoio::transport::TlsStream;
namespace {
template <class T>
void must(const T& ok) {
    if (!ok) throw std::runtime_error("integration check failed");
}
bool blocked(const boost::system::error_code& ec) {
    return ec == asio::error::would_block || ec == asio::error::try_again;
}
TransportAddress address(const asio::ip::address& ip, unsigned short port) {
    must(ip.is_v4());
    return TransportAddress::ipv4(ip.to_v4().to_bytes(), port);
}
udp::endpoint endpoint(TransportAddress a) {
    must(a.family == Family::IPv4);
    return {asio::ip::address_v4(std::get<Ipv4>(a.ip).octets), a.port};
}
struct Contexts {
    SSL_CTX* server = SSL_CTX_new(TLS_server_method());
    SSL_CTX* client = SSL_CTX_new(TLS_client_method());
    Contexts(bool trusted = true) {
        must(server);
        must(client);
        SSL_CTX_set_min_proto_version(server, TLS1_2_VERSION);
        SSL_CTX_set_min_proto_version(client, TLS1_2_VERSION);
        SSL_CTX_set_verify(client, SSL_VERIFY_PEER, nullptr);
        auto* gen = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
        must(gen);
        must(EVP_PKEY_keygen_init(gen) == 1);
        must(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(gen, NID_X9_62_prime256v1) == 1);
        EVP_PKEY* key = nullptr;
        must(EVP_PKEY_keygen(gen, &key) == 1);
        EVP_PKEY_CTX_free(gen);
        X509* cert = X509_new();
        must(cert);
        X509_set_version(cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert), -60);
        X509_gmtime_adj(X509_getm_notAfter(cert), 3600);
        must(X509_set_pubkey(cert, key) == 1);
        auto* name = X509_get_subject_name(cert);
        must(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                        reinterpret_cast<const unsigned char*>("turn.test"), -1, -1,
                                        0) == 1);
        must(X509_set_issuer_name(cert, name) == 1);
        X509V3_CTX vctx{};
        X509V3_set_ctx(&vctx, cert, cert, nullptr, nullptr, 0);
        auto* ext = X509V3_EXT_conf_nid(nullptr, &vctx, NID_subject_alt_name,
                                        const_cast<char*>("DNS:turn.test"));
        must(ext);
        must(X509_add_ext(cert, ext, -1) == 1);
        X509_EXTENSION_free(ext);
        must(X509_sign(cert, key, EVP_sha256()) > 0);
        must(SSL_CTX_use_certificate(server, cert) == 1);
        must(SSL_CTX_use_PrivateKey(server, key) == 1);
        if (trusted) must(X509_STORE_add_cert(SSL_CTX_get_cert_store(client), cert) == 1);
        X509_free(cert);
        EVP_PKEY_free(key);
    }
    ~Contexts() {
        SSL_CTX_free(client);
        SSL_CTX_free(server);
    }
};

struct Stream {
    tcp::socket socket;
    std::unique_ptr<TlsStream> tls;
    StreamWriteQueue plain, wire;
    StreamDecoder decoder;
    bool ended = false;
    explicit Stream(tcp::socket s, SSL_CTX* ctx = nullptr, bool server = false,
                    const std::string& host = "turn.test")
        : socket(std::move(s)) {
        socket.non_blocking(true);
        socket.set_option(tcp::no_delay(true));
        if (ctx) tls = std::make_unique<TlsStream>(ctx, server, server ? "" : host);
    }
    void queue(Bytes bytes) { must(plain.push(std::move(bytes))); }
    void flush() {
        if (ended && (!tls || tls->state() != TlsStream::State::Closed)) return;
        if (tls) {
            tls->handshake();
            for (int i = 0; i < 128 && !plain.front().empty(); ++i) {
                auto n = tls->write(plain.front());
                if (!n) break;
                plain.consume(n);
            }
            must(wire.push(tls->drain_ciphertext()));
        }
        auto& q = tls ? wire : plain;
        for (int i = 0; i < 128 && !q.front().empty(); ++i) {
            auto bytes = q.front().first(std::min(q.front().size(), std::size_t(7)));
            boost::system::error_code ec;
            auto n = socket.write_some(asio::buffer(bytes.data(), bytes.size()), ec);
            if (blocked(ec)) break;
            if (ec) {
                ended = true;
                break;
            }
            q.consume(n);
        }
        if (tls && tls->state() == TlsStream::State::Failed) ended = true;
    }
    template <class Deliver>
    bool receive(Deliver deliver) {
        if (ended) return false;
        std::array<std::byte, 19> buffer{};
        for (int i = 0; i < 128; ++i) {
            boost::system::error_code ec;
            auto n = socket.read_some(asio::buffer(buffer), ec);
            if (blocked(ec)) break;
            if (ec) {
                if (tls) {
                    auto bytes = tls->transport_eof();
                    must(decoder.feed(to_span(bytes), deliver));
                    for (;;) {
                        bytes = tls->read();
                        if (bytes.empty()) break;
                        must(decoder.feed(to_span(bytes), deliver));
                    }
                }
                ended = true;
                // Transport termination is reported even for a complete final frame.
                (void)decoder.finish();
                break;
            }
            if (tls) {
                must(tls->feed(ByteSpan(buffer.data(), n)));
                tls->handshake();
                if (tls->state() == TlsStream::State::Failed) {
                    ended = true;
                    break;
                }
            } else
                must(decoder.feed(ByteSpan(buffer.data(), n), deliver));
        }
        if (tls) {
            for (;;) {
                auto bytes = tls->read();
                if (bytes.empty()) break;
                must(decoder.feed(to_span(bytes), deliver));
            }
            if (tls->state() == TlsStream::State::Failed ||
                tls->state() == TlsStream::State::Closed)
                ended = true;
        }
        return !ended;
    }
};
struct Credentials : byoio::stun::CredentialPolicy {
    std::optional<Bytes> long_term_key(std::string_view user,
                                       std::string_view realm) const override {
        if (user != "alice" || realm != "example.org") return {};
        return byoio::stun::long_term_key_md5(user, realm, "secret",
                                              byoio::crypto::OpenSSLCrypto{});
    }
};
struct Relay {
    asio::io_context& io;
    std::map<TransportAddress, udp::socket> sockets;
    void execute(TurnServerAgent<>& server, const ServerAction& a) {
        if (a.kind == ServerAction::Kind::AllocateRelaySocket) {
            udp::socket socket(io, {asio::ip::address_v4::loopback(), 0});
            socket.non_blocking(true);
            const auto ep = socket.local_endpoint();
            const auto relayed = address(ep.address(), ep.port());
            sockets.emplace(relayed, std::move(socket));
            TurnServerEvent ev{};
            ev.kind = TurnServerEvent::Kind::RelaySocketBound;
            ev.client = a.client;
            ev.relayed = relayed;
            ev.operation = a.operation;
            must(server.handle_event(ev));
        } else if (a.kind == ServerAction::Kind::FreeRelaySocket)
            sockets.erase(a.relayed);
        else if (a.kind == ServerAction::Kind::SendToPeer) {
            auto it = sockets.find(a.relayed);
            must(it != sockets.end());
            it->second.send_to(asio::buffer(a.data.data(), a.data.size()), endpoint(a.peer));
        }
    }
    void receive(TurnServerAgent<>& server) {
        for (auto& [relayed, socket] : sockets)
            for (;;) {
                std::array<std::byte, 65536> bytes;
                udp::endpoint peer;
                boost::system::error_code ec;
                auto n = socket.receive_from(asio::buffer(bytes), peer, 0, ec);
                if (blocked(ec)) break;
                if (ec) throw boost::system::system_error(ec);
                TurnServerEvent ev{};
                ev.kind = TurnServerEvent::Kind::PeerDatagram;
                ev.relayed = relayed;
                ev.peer = address(peer.address(), peer.port());
                ev.data = Bytes(bytes.begin(), bytes.begin() + n);
                must(server.handle_event(std::move(ev)));
            }
    }
};
TurnClientCmd command(TurnClientCmd::Kind kind, TransportAddress peer = {},
                      std::uint16_t channel = 0, Bytes bytes = {}) {
    TurnClientCmd cmd{};
    cmd.kind = kind;
    cmd.peer = peer;
    cmd.channel = channel;
    cmd.data = std::move(bytes);
    return cmd;
}
// Optional local server; the same driver talks to coturn with no local server.
struct Driver {
    Stream& client_stream;
    TurnClient<>& client;
    udp::socket& echo;
    Stream* server_stream = nullptr;
    TurnServerAgent<>* server = nullptr;
    Relay* relay = nullptr;
    TransportAddress server_address;
    void step() {
        const auto now = Clock::now();
        client.set_now(now);
        if (server) server->set_now(now);
        must(client.handle_timeout(now));
        while (auto out = client.poll_write()) client_stream.queue(std::move(out->bytes));
        client_stream.flush();
        if (server) {
            must(server_stream->receive([&](ByteSpan bytes) {
                auto ep = server_stream->socket.remote_endpoint();
                return server->handle_read(
                    {address(ep.address(), ep.port()), Bytes(bytes.begin(), bytes.end())});
            }));
            must(server->handle_timeout(now));
            while (auto a = server->poll_read()) relay->execute(*server, *a);
            relay->receive(*server);
            while (auto out = server->poll_write()) server_stream->queue(std::move(out->bytes));
            server_stream->flush();
        }
        if (!client_stream.receive([&](ByteSpan b) {
                return client.handle_read({server_address, Bytes(b.begin(), b.end())});
            }))
            must(client.handle_event({TurnClientSignal::Kind::ConnectionFailed}));
        for (;;) {
            std::array<std::byte, 65536> bytes;
            udp::endpoint source;
            boost::system::error_code ec;
            auto n = echo.receive_from(asio::buffer(bytes), source, 0, ec);
            if (blocked(ec)) break;
            if (ec) throw boost::system::system_error(ec);
            echo.send_to(asio::buffer(bytes.data(), n), source);
        }
        std::this_thread::sleep_for(1ms);
    }
    TurnClientEvent wait(TurnClientEvent::Kind expected) {
        const auto until = Clock::now() + 10s;
        while (Clock::now() < until) {
            step();
            while (auto event = client.poll_read()) {
                if (event->kind == TurnClientEvent::Kind::Error ||
                    event->kind == TurnClientEvent::Kind::PermissionError)
                    throw std::runtime_error(event->error.message.value_or("TURN failure"));
                if (event->kind == expected) return *event;
            }
        }
        throw std::runtime_error("real stream TURN deadline waiting for event " +
                                 std::to_string(static_cast<int>(expected)) + " (TLS state " +
                                 (client_stream.tls
                                      ? std::to_string(static_cast<int>(client_stream.tls->state()))
                                      : "plain") +
                                 ")");
    }
    void send(TurnClientCmd cmd) {
        client.set_now(Clock::now());
        must(client.handle_write(std::move(cmd)));
    }
    void lifecycle() {
        const auto ep = echo.local_endpoint();
        const auto peer = address(ep.address(), ep.port());
        send(command(TurnClientCmd::Kind::Allocate));
        auto allocated = wait(TurnClientEvent::Kind::Allocated);
        must(client.allocated());
        must(allocated.relayed.port != 0);
        send(command(TurnClientCmd::Kind::CreatePermission, peer));
        wait(TurnClientEvent::Kind::PermissionOk);
        Bytes data{std::byte{1}, std::byte{2}, std::byte{3}};
        send(command(TurnClientCmd::Kind::SendTo, peer, 0, data));
        must(wait(TurnClientEvent::Kind::DataFromPeer).data == data);
        send(command(TurnClientCmd::Kind::ChannelBind, peer, 0x4100));
        wait(TurnClientEvent::Kind::ChannelBound);
        for (std::size_t n : {0u, 1u, 2u, 3u, 4u, 1023u}) {
            data.assign(n, std::byte{0xa5});
            send(command(TurnClientCmd::Kind::SendDataChannel, peer, 0x4100, data));
            must(wait(TurnClientEvent::Kind::DataFromPeer).data == data);
        }
        send(command(TurnClientCmd::Kind::Refresh));
        wait(TurnClientEvent::Kind::AllocationRefreshed);
        send(command(TurnClientCmd::Kind::Delete));
        wait(TurnClientEvent::Kind::AllocationClosed);
        must(client.closed());
    }
};
struct Pair {
    asio::io_context io;
    tcp::acceptor acceptor{io, {asio::ip::address_v4::loopback(), 0}};
    tcp::socket client{io}, server{io};
    Pair() {
        client.connect(acceptor.local_endpoint());
        acceptor.accept(server);
    }
};
}  // namespace
TEST_CASE("Boost.Asio real TCP and TLS TURN lifecycle with UDP relay") {
    for (int version : {0, TLS1_2_VERSION, TLS1_3_VERSION}) {
        CAPTURE(version);
        Pair pair;
        Contexts ctx;
        SSL_CTX_set_max_proto_version(ctx.client, version ? version : TLS1_3_VERSION);
        SSL_CTX_set_max_proto_version(ctx.server, version ? version : TLS1_3_VERSION);
        auto ep = pair.acceptor.local_endpoint();
        auto remote = address(ep.address(), ep.port());
        Stream c(std::move(pair.client), version ? ctx.client : nullptr),
            s(std::move(pair.server), version ? ctx.server : nullptr, true);
        TurnClient<> client(remote, {"alice", "example.org", "secret", ""}, ReliableTransport{});
        Credentials credentials;
        TurnServerAgent<> server(&credentials);
        Relay relay{pair.io, {}};
        udp::socket echo(pair.io, {asio::ip::address_v4::loopback(), 0});
        echo.non_blocking(true);
        Driver d{c, client, echo, &s, &server, &relay, remote};
        d.lifecycle();
        CHECK(relay.sockets.empty());
        if (version) {
            c.tls->shutdown();
            const auto until = Clock::now() + 3s;
            while (Clock::now() < until && s.tls->state() != TlsStream::State::Closed) {
                c.flush();
                s.receive([](ByteSpan) -> result<void, Error> { return {}; });
                std::this_thread::sleep_for(1ms);
            }
            CHECK(s.tls->state() == TlsStream::State::Closed);
            s.tls->shutdown();
            const auto reply_deadline = Clock::now() + 3s;
            while (Clock::now() < reply_deadline && c.tls->state() != TlsStream::State::Closed) {
                s.flush();
                c.receive([](ByteSpan) -> result<void, Error> { return {}; });
                std::this_thread::sleep_for(1ms);
            }
            CHECK(c.tls->state() == TlsStream::State::Closed);
        }
    }
}
TEST_CASE("real TLS rejects certificates and hostname; socket disconnect fails TURN request") {
    for (int scenario = 0; scenario < 5; ++scenario) {
        CAPTURE(scenario);
        Pair pair;
        Contexts ctx(scenario != 0);
        auto ep = pair.acceptor.local_endpoint();
        auto remote = address(ep.address(), ep.port());
        Stream c(std::move(pair.client), scenario == 4 ? nullptr : ctx.client, false,
                 scenario == 1 ? "wrong.test" : "turn.test"),
            s(std::move(pair.server), scenario == 4 ? nullptr : ctx.server, true);
        auto ignore = [](ByteSpan) -> result<void, Error> { return {}; };
        if (scenario != 4) {
            const auto until = Clock::now() + 3s;
            while (Clock::now() < until && !c.ended &&
                   (c.tls->state() != TlsStream::State::Open ||
                    s.tls->state() != TlsStream::State::Open)) {
                c.flush();
                s.receive(ignore);
                s.flush();
                c.receive(ignore);
                std::this_thread::sleep_for(1ms);
            }
            if (scenario < 2) {
                CHECK(c.tls->state() == TlsStream::State::Failed);
                // Why: the same ssl_error and error_code for both, and the
                // only error queued, so the cause is that too. The result of
                // the certificate verification tells them apart.
                const auto certificate_rejected =
                    ERR_PACK(ERR_LIB_SSL, 0, SSL_R_CERTIFICATE_VERIFY_FAILED);
                CHECK(c.tls->failure() ==
                      TlsStream::Failure{SSL_ERROR_SSL, certificate_rejected, certificate_rejected,
                                         scenario == 0 ? X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
                                                       : X509_V_ERR_HOSTNAME_MISMATCH});
                continue;
            }
            REQUIRE(c.tls->state() == TlsStream::State::Open);
        }
        TurnClient<> client(remote, {"alice", "example.org", "secret", ""}, ReliableTransport{});
        client.set_now(Clock::now());
        must(client.handle_write(command(TurnClientCmd::Kind::Allocate)));
        auto request = client.poll_write();
        must(request);
        c.queue(std::move(request->bytes));
        c.flush();
        // A FIN without close_notify, or an abortive TCP close (RST),
        // while an actual transmitted TURN request is awaiting its response.
        if (scenario >= 3) {
            s.socket.set_option(asio::socket_base::linger(true, 0));
            s.socket.close();
        } else {
            s.socket.shutdown(tcp::socket::shutdown_send);
        }
        const auto until = Clock::now() + 3s;
        while (Clock::now() < until && !c.ended) {
            c.receive(ignore);
            std::this_thread::sleep_for(1ms);
        }
        REQUIRE(c.ended);
        if (c.tls) CHECK(c.tls->state() == TlsStream::State::Failed);
        // A FIN without close_notify and an aborted connection are one thing
        // to TLS: the stream ended before it said so. The one error queued is
        // the SSL library's own, so it is both codes.
        if (c.tls) {
            const auto unexpected_eof =
                ERR_PACK(ERR_LIB_SSL, 0, SSL_R_UNEXPECTED_EOF_WHILE_READING);
            CHECK(c.tls->failure() ==
                  TlsStream::Failure{SSL_ERROR_SSL, unexpected_eof, unexpected_eof, 0});
        }
        must(client.handle_event({TurnClientSignal::Kind::ConnectionFailed}));
        auto event = client.poll_read();
        REQUIRE(event);
        CHECK(event->kind == TurnClientEvent::Kind::Error);
        CHECK(client.closed());
        CHECK_FALSE(client.poll_timeout());
        CHECK_FALSE(client.poll_write());
    }
}
TEST_CASE("real socket EOF during TLS handshake fails the pending request") {
    Pair pair;
    Contexts ctx;
    const auto ep = pair.acceptor.local_endpoint();
    const auto remote = address(ep.address(), ep.port());
    Stream stream(std::move(pair.client), ctx.client);
    TurnClient<> client(remote, {"alice", "example.org", "secret", ""}, ReliableTransport{});
    client.set_now(Clock::now());
    must(client.handle_write(command(TurnClientCmd::Kind::Allocate)));
    pair.server.shutdown(tcp::socket::shutdown_send);
    const auto until = Clock::now() + 3s;
    while (Clock::now() < until && !stream.ended) {
        stream.receive([](ByteSpan) -> result<void, Error> { return {}; });
        std::this_thread::sleep_for(1ms);
    }
    REQUIRE(stream.ended);
    CHECK(stream.tls->state() == TlsStream::State::Failed);
    const auto unexpected_eof = ERR_PACK(ERR_LIB_SSL, 0, SSL_R_UNEXPECTED_EOF_WHILE_READING);
    CHECK(stream.tls->failure() ==
          TlsStream::Failure{SSL_ERROR_SSL, unexpected_eof, unexpected_eof, 0});
    must(client.handle_event({TurnClientSignal::Kind::ConnectionFailed}));
    REQUIRE(client.poll_read());
    CHECK(client.closed());
    CHECK_FALSE(client.poll_write());
}
int main(int argc, char** argv) {
    if (argc == 5 && std::string_view(argv[1]) == "--coturn") {
        try {
            asio::io_context io;
            tcp::socket socket(io);
            auto port = static_cast<unsigned short>(std::stoul(argv[2]));
            socket.connect({asio::ip::address_v4::loopback(), port});
            bool tls = std::string_view(argv[3]) == "tls";
            std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> ctx(SSL_CTX_new(TLS_client_method()),
                                                                  SSL_CTX_free);
            must(ctx);
            SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
            if (tls) must(SSL_CTX_load_verify_locations(ctx.get(), argv[4], nullptr) == 1);
            Stream stream(std::move(socket), tls ? ctx.get() : nullptr);
            auto remote = TransportAddress::ipv4({127, 0, 0, 1}, port);
            TurnClient<> client(remote, {"alice", "example.org", "secret", ""},
                                ReliableTransport{});
            udp::socket echo(io, {asio::ip::address_v4::loopback(), 0});
            echo.non_blocking(true);
            Driver driver{stream, client, echo, nullptr, nullptr, nullptr, remote};
            driver.lifecycle();
            std::cout << "coturn " << (tls ? "TLS" : "TCP") << " lifecycle PASS\n";
            return 0;
        } catch (const std::exception& e) {
            std::cerr << e.what() << "\n";
            return 1;
        }
    }
    doctest::Context context(argc, argv);
    return context.run();
}
