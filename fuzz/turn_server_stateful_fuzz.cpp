// Stateful fuzz target: drive one TurnServerAgent with arbitrary requests,
// relay events (tokened and untokened), peer datagrams and timer jumps.
//
// Exercises the server state machines the decoder fuzzers cannot reach:
// the 401/438 long-term dance, permission/channel lifecycle, allocation
// quota and expiry, pending-allocate generations, and the deferred-response
// paths (relay bound/error/expiry) -- including token-mismatched callbacks.
#include <chrono>
#include <cstddef>
#include <cstdint>

#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/turn/server.hpp"

using namespace byoio::core;
using namespace byoio::turn;

namespace {
class FuzzCreds : public CredentialPolicy {
public:
    std::optional<Bytes> long_term_key(std::string_view user,
                                       std::string_view realm) const override {
        if (user != "alice") return std::nullopt;
        return byoio::stun::long_term_key_md5(user, realm, "secret",
                                              byoio::crypto::OpenSSLCrypto{});
    }
};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 2) return 0;
    const std::uint8_t op = data[0];
    const std::uint8_t* payload = data + 1;
    const std::size_t n = size - 1;

    static FuzzCreds creds;
    static TurnServerAgent<byoio::crypto::OpenSSLCrypto> server{&creds};
    static byoio::crypto::OpenSSLCrypto crypto;

    Bytes bytes(n);
    for (std::size_t i = 0; i < n; ++i) bytes[i] = std::byte{payload[i]};

    switch (op & 7u) {
        case 0:
            // Raw datagram as a client request (hostile bytes through
            // decode, the 420 scan and authentication).
            (void)server.handle_read(
                {TransportAddress::ipv4({192, 0, 2, payload[0 % n]},
                                        static_cast<std::uint16_t>(payload[1 % n] << 8 | 1)),
                 std::move(bytes)});
            break;
        case 1: {
            // Relay-bound callback with an arbitrary token (exercises the
            // generation correlation and the untokenized rejection).
            TurnServerEvent ev{};
            ev.kind = TurnServerEvent::Kind::RelaySocketBound;
            ev.client = TransportAddress::ipv4({192, 0, 2, payload[0 % n]},
                                               static_cast<std::uint16_t>(payload[1 % n] << 8 | 1));
            ev.relayed =
                TransportAddress::ipv4({198, 51, 100, payload[2 % n]},
                                       static_cast<std::uint16_t>(payload[3 % n] << 8 | 2));
            ev.operation = static_cast<std::uint32_t>(payload[4 % n]);
            (void)server.handle_event(ev);
            break;
        }
        case 2: {
            TurnServerEvent ev{};
            ev.kind = TurnServerEvent::Kind::RelaySocketError;
            ev.client = TransportAddress::ipv4({192, 0, 2, payload[0 % n]},
                                               static_cast<std::uint16_t>(payload[1 % n] << 8 | 1));
            ev.operation = static_cast<std::uint32_t>(payload[2 % n]);
            (void)server.handle_event(ev);
            break;
        }
        case 3: {
            TurnServerEvent ev{};
            ev.kind = TurnServerEvent::Kind::PeerDatagram;
            ev.relayed =
                TransportAddress::ipv4({198, 51, 100, payload[0 % n]},
                                       static_cast<std::uint16_t>(payload[1 % n] << 8 | 2));
            ev.peer = TransportAddress::ipv4({203, 0, 113, payload[2 % n]},
                                             static_cast<std::uint16_t>(payload[3 % n] << 8 | 3));
            ev.data = std::move(bytes);
            (void)server.handle_event(ev);
            break;
        }
        case 4: {
            std::uint64_t ms = 0;
            for (std::size_t i = 0; i < 8 && i < n; ++i) ms = (ms << 8) | payload[i];
            ms %= 100'000;
            server.set_now(server.now() + std::chrono::milliseconds(ms));
            (void)server.handle_timeout(server.now());
            break;
        }
        case 5: {
            // Peer ICMP relay path.
            TurnServerEvent ev{};
            ev.kind = TurnServerEvent::Kind::PeerIcmp;
            ev.relayed =
                TransportAddress::ipv4({198, 51, 100, payload[0 % n]},
                                       static_cast<std::uint16_t>(payload[1 % n] << 8 | 2));
            ev.peer = TransportAddress::ipv4({203, 0, 113, payload[2 % n]},
                                             static_cast<std::uint16_t>(payload[3 % n] << 8 | 3));
            (void)server.handle_event(ev);
            break;
        }
        case 6:
            // Raw ChannelData from a client.
            (void)server.handle_read(
                {TransportAddress::ipv4({192, 0, 2, payload[0 % n]},
                                        static_cast<std::uint16_t>(payload[1 % n] << 8 | 1)),
                 std::move(bytes)});
            break;
        case 7: {
            // Valid authenticated Allocate built from input-derived fields,
            // then driven by later ops: real state transitions, not just
            // hostile bytes.
            TurnMessage m;
            m.method = kMethodAllocate;
            m.cls = MsgClass::Request;
            m.txn_id = byoio::stun::random_txn_id();
            m.attrs.push_back(
                {kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
            m.attrs.push_back({kAttrUsername, TurnAttrValue{TextAttr{"alice"}}});
            m.attrs.push_back({kAttrRealm, TurnAttrValue{TextAttr{"example.org"}}});
            m.attrs.push_back({kAttrNonce, TurnAttrValue{TextAttr{"fuzz-nonce"}}});
            auto enc = byoio::turn::encode(m);
            if (enc) {
                const auto key = creds.long_term_key("alice", "example.org");
                if (key && add_message_integrity(enc.value(), to_span(*key), crypto)) {
                    (void)server.handle_read({TransportAddress::ipv4({192, 0, 2, payload[0 % n]},
                                                                     static_cast<std::uint16_t>(
                                                                         payload[1 % n] << 8 | 7)),
                                              std::move(enc.value())});
                }
            }
            break;
        }
    }

    while (server.poll_write()) {
    }
    while (server.poll_read()) {
    }
    return 0;
}
