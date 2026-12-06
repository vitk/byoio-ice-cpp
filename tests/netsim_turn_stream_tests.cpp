#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <openssl/x509v3.h>

#include <map>
#include <memory>

#include "byoio/netsim/network.hpp"
#include "byoio/netsim/socket.hpp"
#include "byoio/netsim/stream.hpp"
#include "byoio/transport/tls_stream.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/server.hpp"
#include "byoio/turn/stream.hpp"
#include "doctest.h"
using namespace byoio::core;
using namespace byoio::netsim;
using namespace byoio::stun;
using namespace byoio::turn;
using namespace std::chrono_literals;
using byoio::transport::TlsStream;
namespace {
class LoopbackCreds : public CredentialPolicy {
public:
    LoopbackCreds(std::string user, std::string realm, std::string pass)
        : user_(std::move(user)), realm_(std::move(realm)), pass_(std::move(pass)) {}
    [[nodiscard]] std::optional<Bytes> long_term_key(std::string_view username,
                                                     std::string_view realm) const override {
        if (username == user_ && realm == realm_)
            return long_term_key_md5(user_, realm_, pass_, crypto_);
        return std::nullopt;
    }

private:
    std::string user_, realm_, pass_;
    byoio::crypto::OpenSSLCrypto crypto_{};
};

// Mirrors turn_echo.cpp's RelayAdapter, substituting SimSocket for UdpSocket:
// owns one SimSocket per allocation's relay, all created on `relay_segment`
// (normally the public segment -- a real TURN deployment's relay sockets are
// just as publicly reachable as the server's own listening socket).
class SimRelayAdapter {
public:
    explicit SimRelayAdapter(SimNetwork& net, SegmentId relay_segment)
        : net_(net), relay_segment_(relay_segment) {}

    void execute(TurnServerAgent<>& agent, const ServerAction& a) {
        switch (a.kind) {
            case ServerAction::Kind::AllocateRelaySocket: {
                SimSocket sock{net_, relay_segment_};
                const TransportAddress relayed = sock.bind();
                relays_.emplace(relayed, std::move(sock));
                TurnServerEvent ev{};
                ev.kind = TurnServerEvent::Kind::RelaySocketBound;
                ev.client = a.client;
                ev.relayed = relayed;
                ev.operation = a.operation;
                (void)agent.handle_event(ev);
                break;
            }
            case ServerAction::Kind::FreeRelaySocket:
                relays_.erase(a.relayed);
                break;
            case ServerAction::Kind::SendToPeer: {
                auto it = relays_.find(a.relayed);
                if (it != relays_.end()) it->second.sendto(a.peer, to_span(a.data));
                break;
            }
            case ServerAction::Kind::InstallPermission:
            case ServerAction::Kind::RemovePermission:
            case ServerAction::Kind::BindChannel:
            case ServerAction::Kind::RefreshAllocation:
            case ServerAction::Kind::AllocationExpired:
                break;  // policy-only; enforced in core
        }
    }

    // Feeds any datagrams that arrived on relay sockets back to the agent as
    // PeerDatagram events. Call once per tick from the driving loop.
    void drain_peers(TurnServerAgent<>& agent) {
        for (auto& [relayed, sock] : relays_) {
            while (auto pkt = sock.recvfrom()) {
                TurnServerEvent ev{};
                ev.kind = TurnServerEvent::Kind::PeerDatagram;
                ev.relayed = relayed;
                ev.peer = pkt->first;
                ev.data = std::move(pkt->second);
                (void)agent.handle_event(ev);
            }
        }
    }

private:
    SimNetwork& net_;
    SegmentId relay_segment_;
    std::map<TransportAddress, SimSocket> relays_;
};

TurnClientCmd make_cmd(TurnClientCmd::Kind kind, TransportAddress peer = {},
                       std::uint16_t channel = 0, Bytes data = {}) {
    return {.kind = kind,
            .peer = peer,
            .channel = channel,
            .data = std::move(data),
            .lifetime = {},
            .requested_family = {},
            .reservation_token = {}};
}

EVP_PKEY* new_key() {
    auto* gen = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    REQUIRE(gen);
    REQUIRE(EVP_PKEY_keygen_init(gen) == 1);
    REQUIRE(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(gen, NID_X9_62_prime256v1) == 1);
    EVP_PKEY* key = nullptr;
    REQUIRE(EVP_PKEY_keygen(gen, &key) == 1);
    EVP_PKEY_CTX_free(gen);
    return key;
}

// A certificate for turn.test when `leaf`, else a CA. Self-signed unless an
// issuer is given. Signed with sign_key, which need not be the issuer's key.
X509* new_cert(bool leaf, EVP_PKEY* key, X509* issuer, EVP_PKEY* sign_key, long not_after) {
    X509* cert = X509_new();
    REQUIRE(cert);
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert), not_after);
    REQUIRE(X509_set_pubkey(cert, key) == 1);
    // Build the subject name standalone: X509_get_subject_name() returns
    // const X509_NAME* in OpenSSL 4.x, so it cannot be mutated in place.
    X509_NAME* name = X509_NAME_new();
    REQUIRE(name);
    REQUIRE(X509_NAME_add_entry_by_txt(
                name, "CN", MBSTRING_ASC,
                reinterpret_cast<const unsigned char*>(leaf ? "turn.test" : "root.test"), -1, -1,
                0) == 1);
    REQUIRE(X509_set_subject_name(cert, name) == 1);
    if (issuer) {
        auto* issuer_name = X509_NAME_dup(X509_get_subject_name(issuer));
        REQUIRE(issuer_name);
        REQUIRE(X509_set_issuer_name(cert, issuer_name) == 1);
        X509_NAME_free(issuer_name);
    } else {
        REQUIRE(X509_set_issuer_name(cert, name) == 1);
    }
    X509_NAME_free(name);
    X509V3_CTX vctx{};
    X509V3_set_ctx(&vctx, issuer ? issuer : cert, cert, nullptr, nullptr, 0);
    auto* ext =
        X509V3_EXT_conf_nid(nullptr, &vctx, leaf ? NID_subject_alt_name : NID_basic_constraints,
                            const_cast<char*>(leaf ? "DNS:turn.test" : "critical,CA:TRUE"));
    REQUIRE(ext);
    REQUIRE(X509_add_ext(cert, ext, -1) == 1);
    X509_EXTENSION_free(ext);
    REQUIRE(X509_sign(cert, sign_key, EVP_sha256()) > 0);
    return cert;
}

struct Contexts {
    SSL_CTX* server = SSL_CTX_new(TLS_server_method());
    SSL_CTX* client = SSL_CTX_new(TLS_client_method());
    // What the server presents: a valid self-signed certificate, an expired
    // one, or one issued by a root the client trusts and signed with another
    // key. The client trusts the certificate itself in the first two.
    enum class Cert { Valid, Expired, BadSignature };
    Contexts(bool trusted = true, Cert presented = Cert::Valid) {
        REQUIRE(server);
        REQUIRE(client);
        SSL_CTX_set_min_proto_version(server, TLS1_2_VERSION);
        SSL_CTX_set_min_proto_version(client, TLS1_2_VERSION);
        SSL_CTX_set_verify(client, SSL_VERIFY_PEER, nullptr);
        auto* key = new_key();
        auto* root_key = new_key();
        auto* other_key = new_key();
        // The server's certificate is self-signed, except in the last case:
        // a root is named as its issuer, and another key made the signature.
        const bool forged = presented == Cert::BadSignature;
        X509* root = forged ? new_cert(false, root_key, nullptr, root_key, 3600) : nullptr;
        X509* cert = new_cert(true, key, root, forged ? other_key : key,
                              presented == Cert::Expired ? -30 : 3600);
        REQUIRE(SSL_CTX_use_certificate(server, cert) == 1);
        REQUIRE(SSL_CTX_use_PrivateKey(server, key) == 1);
        // The client trusts the root then, the certificate itself otherwise.
        if (trusted)
            REQUIRE(X509_STORE_add_cert(SSL_CTX_get_cert_store(client),
                                        presented == Cert::BadSignature ? root : cert) == 1);
        X509_free(cert);
        X509_free(root);
        EVP_PKEY_free(key);
        EVP_PKEY_free(root_key);
        EVP_PKEY_free(other_key);
    }
    ~Contexts() {
        SSL_CTX_free(client);
        SSL_CTX_free(server);
    }
};
// An adapter retains both TLS ciphertext and TURN plaintext across partial writes.
struct Endpoint {
    SimStreamSocket& socket;
    std::unique_ptr<TlsStream> tls;
    StreamWriteQueue plain, wire;
    StreamDecoder decoder;
    Endpoint(SimStreamSocket& s, SSL_CTX* ctx = nullptr, bool server = false) : socket(s) {
        if (ctx) tls = std::make_unique<TlsStream>(ctx, server, server ? "" : "turn.test");
    }
    void flush() {
        if (tls) {
            tls->handshake();
            while (!plain.front().empty()) {
                auto n = tls->write(plain.front());
                if (!n) break;
                plain.consume(n);
            }
            REQUIRE(wire.push(tls->drain_ciphertext()));
        } else {
            while (!plain.front().empty()) {
                auto n = socket.write(plain.front());
                if (!n) break;
                plain.consume(n);
            }
        }
        while (!wire.front().empty()) {
            auto n = socket.write(wire.front());
            if (!n) break;
            wire.consume(n);
        }
    }
    template <class Deliver>
    void receive(Deliver deliver) {
        for (;;) {
            auto r = socket.read();
            if (r.kind != StreamRead::Kind::Data) break;
            if (tls) {
                REQUIRE(tls->feed(to_span(r.bytes)));
                tls->handshake();
            } else
                REQUIRE(decoder.feed(to_span(r.bytes), deliver));
        }
        if (tls)
            for (;;) {
                auto bytes = tls->read();
                if (bytes.empty()) break;
                REQUIRE(decoder.feed(to_span(bytes), deliver));
            }
    }
};
}  // namespace
TEST_CASE("TURN over simulated TCP and TLS uses actual UDP relay sockets") {
    for (int version : {0, TLS1_2_VERSION, TLS1_3_VERSION}) {
        const bool encrypted = version != 0;
        CAPTURE(encrypted);
        Contexts contexts;
        if (encrypted) {
            REQUIRE(SSL_CTX_set_max_proto_version(contexts.server, version) == 1);
            REQUIRE(SSL_CTX_set_max_proto_version(contexts.client, version) == 1);
        }
        SimStreamNetwork stream;
        SimStreamSocket listener(stream), socket(stream);
        const auto server_addr = TransportAddress::ipv4({203, 0, 113, 1}, 3478);
        listener.bind(server_addr);
        listener.listen(1);
        StreamConfig cfg;
        cfg.max_write = 7;
        cfg.max_read = 11;
        cfg.capacity = 37;
        cfg.latency = 1ms;
        cfg.jitter = 2ms;
        socket.connect(server_addr, cfg);
        auto accepted = listener.accept();
        REQUIRE(accepted);
        Endpoint c(socket, encrypted ? contexts.client : nullptr),
            s(*accepted, encrypted ? contexts.server : nullptr, true);
        SimNetwork udp;
        const auto pub = udp.add_segment("public", Ipv4{{203, 0, 113, 0}});
        SimSocket peer(udp, pub);
        const auto peer_addr = peer.bind();
        SimRelayAdapter relay(udp, pub);
        LoopbackCreds credentials("alice", "example.org", "secret");
        TurnServerAgent<> server(&credentials);
        TurnClient<> client(server_addr, {"alice", "example.org", "secret", ""},
                            ReliableTransport{});
        client.set_now(stream.now());
        server.set_now(stream.now());
        TransportAddress relayed;
        auto pump = [&](TurnClientEvent::Kind expected) {
            for (int step = 0; step < 20000; ++step) {
                stream.advance(1ms);
                udp.advance_to(stream.now());
                REQUIRE(client.handle_timeout(stream.now()));
                REQUIRE(server.handle_timeout(stream.now()));
                while (auto out = client.poll_write()) REQUIRE(c.plain.push(std::move(out->bytes)));
                c.flush();
                s.receive([&](ByteSpan b) {
                    return server.handle_read({socket.local_addr(), Bytes(b.begin(), b.end())});
                });
                while (auto action = server.poll_read()) relay.execute(server, *action);
                relay.drain_peers(server);
                while (auto out = server.poll_write()) REQUIRE(s.plain.push(std::move(out->bytes)));
                s.flush();
                c.receive([&](ByteSpan b) {
                    return client.handle_read({server_addr, Bytes(b.begin(), b.end())});
                });
                while (auto pkt = peer.recvfrom()) peer.sendto(pkt->first, to_span(pkt->second));
                if (encrypted) {
                    REQUIRE(c.tls->state() != TlsStream::State::Failed);
                    REQUIRE(s.tls->state() != TlsStream::State::Failed);
                }
                while (auto event = client.poll_read()) {
                    REQUIRE(event->kind != TurnClientEvent::Kind::Error);
                    if (event->kind == expected) return *event;
                }
            }
            FAIL("TURN event deadline");
            return TurnClientEvent{};
        };
        REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Allocate)));
        auto event = pump(TurnClientEvent::Kind::Allocated);
        relayed = event.relayed;
        CHECK(client.allocated());
        REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::CreatePermission, peer_addr)));
        pump(TurnClientEvent::Kind::PermissionOk);
        Bytes payload{std::byte{1}, std::byte{2}, std::byte{3}};
        REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::SendTo, peer_addr, 0, payload)));
        CHECK(pump(TurnClientEvent::Kind::DataFromPeer).data == payload);
        REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::ChannelBind, peer_addr, 0x4100)));
        pump(TurnClientEvent::Kind::ChannelBound);
        for (std::size_t length = 0; length < 5; ++length) {
            payload.assign(length, std::byte{0xa5});
            REQUIRE(client.handle_write(
                make_cmd(TurnClientCmd::Kind::SendDataChannel, peer_addr, 0x4100, payload)));
            CHECK(pump(TurnClientEvent::Kind::DataFromPeer).data == payload);
        }
        REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Refresh)));
        pump(TurnClientEvent::Kind::AllocationRefreshed);
        REQUIRE(client.handle_write(make_cmd(TurnClientCmd::Kind::Delete)));
        pump(TurnClientEvent::Kind::AllocationClosed);
        CHECK(client.closed());
        CHECK(relayed.port != 0);
    }
}
TEST_CASE("TLS verifies trust and hostname, distinguishes close_notify from abrupt EOF") {
    // OpenSSL's codes for the failures below, as TlsStream::failure() reports them.
    constexpr auto certificate_rejected = ERR_PACK(ERR_LIB_SSL, 0, SSL_R_CERTIFICATE_VERIFY_FAILED);
    constexpr auto unexpected_eof = ERR_PACK(ERR_LIB_SSL, 0, SSL_R_UNEXPECTED_EOF_WHILE_READING);
    constexpr auto bad_record = ERR_PACK(ERR_LIB_SSL, 0, SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC);
    // What OpenSSL 3.2 and later report for one instead. The reason is
    // SSL_R_RECORD_LAYER_FAILURE, which OpenSSL 3.0's headers do not name.
    constexpr auto record_layer_failure = ERR_PACK(ERR_LIB_SSL, 0, 313);
    // 0: a clean close. 1: a certificate that is not trusted. 2: a name that
    // does not match the certificate. 3: EOF while open. 4: a corrupt record.
    // 5: EOF after close_notify. 6: an expired certificate. 7: a certificate
    // whose signature does not verify.
    for (int scenario = 0; scenario < 8; ++scenario) {
        Contexts ctx(scenario != 1, scenario == 6   ? Contexts::Cert::Expired
                                    : scenario == 7 ? Contexts::Cert::BadSignature
                                                    : Contexts::Cert::Valid);
        TlsStream client(ctx.client, false, scenario == 2 ? "wrong.test" : "turn.test"),
            server(ctx.server, true);
        // Nothing has failed yet.
        CHECK(client.failure() == TlsStream::Failure{});
        for (int i = 0; i < 100; ++i) {
            client.handshake();
            // The error queue is left in place: code that reads it right after
            // the failing call finds the error there. Only then -- the queue
            // is the thread's, and the server's handshake below empties it.
            if (client.state() == TlsStream::State::Failed) {
                // Both ends of the queue are left in place, where failure()
                // read them.
                CHECK(client.failure().error_code == ERR_peek_last_error());
                CHECK(client.failure().cause_code == ERR_peek_error());
            }
            auto a = client.drain_ciphertext();
            if (!a.empty()) REQUIRE(server.feed(to_span(a)));
            server.handshake();
            auto b = server.drain_ciphertext();
            if (!b.empty()) REQUIRE(client.feed(to_span(b)));
            if (client.state() != TlsStream::State::Handshaking) break;
            // Waiting for the peer is not a failure either.
            CHECK(client.failure() == TlsStream::Failure{});
        }
        if (scenario == 1 || scenario == 2 || scenario == 6 || scenario == 7) {
            CHECK(client.state() == TlsStream::State::Failed);
            // Every rejected certificate gives the same ssl_error and
            // error_code, and the verification result is what tells them
            // apart. In the first the certificate is its own issuer and not
            // trusted: a self-signed certificate at depth zero, not one found
            // in a chain. In the last it is issued by a root the client
            // trusts, with a signature another key made: the check queues its
            // own errors first, and which layer they come from is the OpenSSL
            // build's. That is the failure that tells the two codes apart
            // wherever only one error is queued for a corrupt record.
            const auto failure = client.failure();
            CHECK(failure.ssl_error == SSL_ERROR_SSL);
            CHECK(failure.error_code == certificate_rejected);
            CHECK(failure.verify_result == (scenario == 1   ? X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
                                            : scenario == 2 ? X509_V_ERR_HOSTNAME_MISMATCH
                                            : scenario == 6 ? X509_V_ERR_CERT_HAS_EXPIRED
                                                            : X509_V_ERR_CERT_SIGNATURE_FAILURE));
            if (scenario == 7) {
                CHECK(ERR_GET_LIB(failure.cause_code) != ERR_LIB_SSL);
            } else {
                CHECK(failure.cause_code == certificate_rejected);
            }
            continue;
        }
        REQUIRE(client.state() == TlsStream::State::Open);
        server.handshake();
        REQUIRE(server.state() == TlsStream::State::Open);
        if (scenario == 4 || scenario == 5) {
            Bytes plaintext(32, std::byte{0x42});
            REQUIRE(server.write(to_span(plaintext)) == plaintext.size());
            auto record = server.drain_ciphertext();
            REQUIRE(!record.empty());
            if (scenario == 4) record.back() ^= std::byte{1};
            REQUIRE(client.feed(to_span(record)));
            if (scenario == 4) {
                CHECK(client.read().empty());
                CHECK(client.state() == TlsStream::State::Failed);
                // error_code is the SSL library's reason, and is the last
                // error: the corrupt record's own on OpenSSL 3.0 and 3.1, and
                // on 3.2 and later the "record layer failure" it is summed up
                // as. cause_code is the first: the corrupt record's own reason
                // where the SSL library's is the only error, otherwise a lower
                // layer's, as the provider's "bad decrypt" of OpenSSL 4.1 is.
                const auto failure = client.failure();
                CHECK(failure.ssl_error == SSL_ERROR_SSL);
                CHECK(failure.verify_result == 0);
                CHECK((failure.error_code == bad_record ||
                       failure.error_code == record_layer_failure));
                CHECK((failure.cause_code == bad_record ||
                       ERR_GET_LIB(failure.cause_code) != ERR_LIB_SSL));
                // Both ends of the queue, left in place.
                CHECK(failure.error_code == ERR_peek_last_error());
                CHECK(failure.cause_code == ERR_peek_error());
            } else {
                CHECK(client.transport_eof() == plaintext);
                CHECK(client.read().empty());
                CHECK(client.state() == TlsStream::State::Failed);
                // EOF queues the one error on every OpenSSL version.
                CHECK(client.failure() ==
                      TlsStream::Failure{SSL_ERROR_SSL, unexpected_eof, unexpected_eof, 0});
            }
        } else if (scenario == 3) {
            client.transport_eof();
            CHECK(client.state() == TlsStream::State::Failed);
            CHECK(client.failure() ==
                  TlsStream::Failure{SSL_ERROR_SSL, unexpected_eof, unexpected_eof, 0});
        } else {
            server.shutdown();
            auto bytes = server.drain_ciphertext();
            REQUIRE(client.feed(to_span(bytes)));
            (void)client.read();
            CHECK(client.state() == TlsStream::State::Closed);
            client.shutdown();
            auto reply = client.drain_ciphertext();
            REQUIRE(server.feed(to_span(reply)));
            server.shutdown();
            CHECK(server.state() == TlsStream::State::Closed);
            // A clean close is not a failure.
            CHECK(client.failure() == TlsStream::Failure{});
            CHECK(server.failure() == TlsStream::Failure{});
        }
    }
}

TEST_CASE("TLS input bounds, context validation and EOF during handshake") {
    Contexts ctx;
    CHECK_THROWS(TlsStream(nullptr, true));
    CHECK_THROWS(TlsStream(ctx.client, false));
    auto* unverified = SSL_CTX_new(TLS_client_method());
    REQUIRE(unverified);
    CHECK_THROWS(TlsStream(unverified, false, "turn.test"));
    SSL_CTX_free(unverified);
    TlsStream client(ctx.client, false, "turn.test");
    CHECK_FALSE(client.feed(to_span(Bytes(256 * 1024 + 1))));
    (void)client.transport_eof();
    CHECK(client.state() == TlsStream::State::Failed);
    constexpr auto unexpected_eof = ERR_PACK(ERR_LIB_SSL, 0, SSL_R_UNEXPECTED_EOF_WHILE_READING);
    CHECK(client.failure() == TlsStream::Failure{SSL_ERROR_SSL, unexpected_eof, unexpected_eof, 0});
}
