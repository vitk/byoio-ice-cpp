// A consumer of byoio-ice-cpp: the headers its README names, built and run
// against the installed package. One object of every kind the README's
// `target_link_libraries` line links; for TURN, the client and the server
// driven against each other.
//
// It checks what it computes, and exits non-zero when an expectation fails: a
// program that only prints is not a check. BYOIO_CONSUMER_EXPECT overrides
// the HMAC sum it must see, so that release-check.sh can prove this exit
// status exists.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/codec.hpp"
#include "byoio/turn/server.hpp"

namespace {

// The byte sum of HMAC-SHA256(key = "byoio", text = "byoio"), as OpenSSL's own
// command line reports it:
//   printf byoio | openssl dgst -sha256 -hmac byoio
constexpr unsigned kExpectedSum = 4418;

int failures = 0;

void expect(bool holds, const char* what) {
    if (holds) return;
    std::fprintf(stderr, "consumer: FAILED (%s)\n", what);
    ++failures;
}

unsigned expected_sum() {
    const char* env = std::getenv("BYOIO_CONSUMER_EXPECT");
    if (env == nullptr) return kExpectedSum;
    char* end = nullptr;
    const unsigned long value = std::strtoul(env, &end, 10);
    if (end != env && *end == '\0') return static_cast<unsigned>(value);
    return kExpectedSum;
}

// ---- TURN: client and server in one process ----

// The server's credential policy: one user, one password.
class Creds : public byoio::turn::CredentialPolicy {
public:
    [[nodiscard]] std::optional<byoio::core::Bytes> long_term_key(
        std::string_view username, std::string_view realm) const override {
        byoio::crypto::OpenSSLCrypto crypto;
        return byoio::stun::long_term_key_md5(username, realm, "secret", crypto);
    }
};

// The datagram a machine has queued for the wire, or empty when it has none.
template <class Machine>
byoio::core::Bytes queued_by(Machine& machine) {
    if (auto outbound = machine.poll_write()) return std::move(outbound->bytes);
    return {};
}

// The method of a datagram, or 0 when it does not decode as a TURN message.
std::uint16_t method_of(const byoio::core::Bytes& datagram) {
    const auto message = byoio::turn::decode(byoio::core::to_span(datagram));
    return message ? message.value().method : 0;
}

// Whether a datagram carries an attribute of the given type.
bool carries(const byoio::core::Bytes& datagram, std::uint16_t type) {
    const auto message = byoio::turn::decode(byoio::core::to_span(datagram));
    if (!message) return false;
    const auto& attributes = message.value().attrs;
    return std::any_of(attributes.begin(), attributes.end(),
                       [type](const auto& attribute) { return attribute.type == type; });
}

// The ERROR-CODE a datagram carries, or 0 when it carries none.
std::uint16_t error_code_of(const byoio::core::Bytes& datagram) {
    const auto message = byoio::turn::decode(byoio::core::to_span(datagram));
    if (!message) return 0;
    for (const auto& attribute : message.value().attrs) {
        if (attribute.type != byoio::turn::kAttrErrorCode) continue;
        if (const auto* stun_attribute = std::get_if<byoio::stun::AttrValue>(&attribute.value)) {
            if (const auto* error = std::get_if<byoio::stun::ErrorCode>(stun_attribute)) {
                return error->code;
            }
        }
    }
    return 0;
}

// The algorithms a datagram's PASSWORD-ALGORITHMS lists, or none.
std::vector<std::uint16_t> password_algorithms_of(const byoio::core::Bytes& datagram) {
    const auto message = byoio::turn::decode(byoio::core::to_span(datagram));
    if (!message) return {};
    if (const auto listed = byoio::stun::password_algorithms_of(message.value()))
        return byoio::stun::algorithms_of(*listed);
    return {};
}

// The algorithm a datagram's PASSWORD-ALGORITHM names, or none.
std::optional<std::uint16_t> password_algorithm_of(const byoio::core::Bytes& datagram) {
    const auto message = byoio::turn::decode(byoio::core::to_span(datagram));
    if (!message) return std::nullopt;
    return byoio::stun::password_algorithm_of(message.value());
}

// Whether a datagram's NONCE begins with the RFC 8489 §9.2 nonce cookie announcing
// password algorithms.
bool nonce_announces_algorithms(const byoio::core::Bytes& datagram) {
    const auto message = byoio::turn::decode(byoio::core::to_span(datagram));
    if (!message) return false;
    for (const auto& attribute : message.value().attrs) {
        if (attribute.type != byoio::stun::kAttrNonce) continue;
        if (const auto* stun_attribute = std::get_if<byoio::stun::AttrValue>(&attribute.value)) {
            if (const auto* nonce = std::get_if<byoio::stun::TextAttr>(stun_attribute))
                return byoio::stun::nonce_announces_password_algorithms(nonce->s);
        }
    }
    return false;
}

}  // namespace

int main() {
    // byoio::crypto::openssl: the compiled component.
    byoio::crypto::OpenSSLCrypto crypto;
    const std::string text = "byoio";
    const auto bytes = std::as_bytes(std::span(text.data(), text.size()));
    unsigned sum = 0;
    for (auto b : crypto.hmac_sha256(bytes, bytes)) sum += std::to_integer<unsigned>(b);
    expect(sum == expected_sum(), "HMAC-SHA256 sum");

    // The README's "Decode / encode a STUN message", on a 20-byte Binding
    // request: type 0x0001, length 0, magic cookie 0x2112A442.
    byoio::core::Bytes buf(20, std::byte{0x00});
    buf[1] = std::byte{0x01};
    buf[4] = std::byte{0x21};
    buf[5] = std::byte{0x12};
    buf[6] = std::byte{0xA4};
    buf[7] = std::byte{0x42};
    const auto decoded = byoio::stun::decode(byoio::core::to_span(buf));
    expect(decoded.has_value(), "STUN Binding request decodes");

    // byoio::ice: an agent with every knob at its default has nothing to wait
    // for yet.
    byoio::ice::IceAgentConfig cfg;
    byoio::ice::IceAgent<> agent{cfg};
    expect(!agent.poll_timeout().has_value(), "a default agent has no timer armed");

    // byoio::turn: an allocation. Each datagram is handed from one machine to
    // the other as an adapter would over a socket: the unsigned Allocate, the
    // server's challenge, the signed re-issue, the relay socket the server
    // asks its adapter for, and the address the client ends on.
    const auto server_address = byoio::core::TransportAddress::ipv4({203, 0, 113, 1}, 3478);
    const auto client_address = byoio::core::TransportAddress::ipv4({192, 0, 2, 1}, 40000);
    const auto relayed = byoio::core::TransportAddress::ipv4({203, 0, 113, 1}, 50000);
    Creds creds;
    byoio::turn::TurnServerAgent<> turn_server{&creds};
    byoio::turn::TurnClient<> turn_client{server_address, {"alice", "example.org", "secret", ""}};

    byoio::turn::TurnClientCmd allocate;
    allocate.kind = byoio::turn::TurnClientCmd::Kind::Allocate;
    (void)turn_client.handle_write(allocate);
    const auto first = queued_by(turn_client);
    expect(method_of(first) == byoio::turn::kMethodAllocate &&
               !carries(first, byoio::turn::kAttrMessageIntegrity),
           "the TURN client queues an unsigned Allocate");

    (void)turn_server.handle_read({client_address, first});
    const auto challenge = queued_by(turn_server);
    expect(error_code_of(challenge) == 401, "the TURN server challenges it with 401");
    // RFC 8489 §9.2: the challenge lists the password algorithms the policy
    // can derive keys for -- this one keeps H(A1), so MD5 alone -- under a
    // nonce cookie that announces them.
    expect(
        password_algorithms_of(challenge) == std::vector<std::uint16_t>{byoio::stun::kPwdAlgMd5} &&
            nonce_announces_algorithms(challenge),
        "the 401 lists PASSWORD-ALGORITHMS under a nonce cookie that announces them");

    (void)turn_client.handle_read({server_address, challenge});
    const auto signed_request = queued_by(turn_client);
    // §9.2.5: the list as it came, the first algorithm on it the client
    // supports, and MESSAGE-INTEGRITY-SHA256 from here on.
    expect(method_of(signed_request) == byoio::turn::kMethodAllocate &&
               password_algorithms_of(signed_request) == password_algorithms_of(challenge) &&
               password_algorithm_of(signed_request).value_or(0) == byoio::stun::kPwdAlgMd5 &&
               carries(signed_request, byoio::stun::kAttrMessageIntegritySha256) &&
               !carries(signed_request, byoio::turn::kAttrMessageIntegrity),
           "the TURN client re-issues the Allocate with the list, PASSWORD-ALGORITHM MD5 and "
           "MESSAGE-INTEGRITY-SHA256");

    (void)turn_server.handle_read({client_address, signed_request});
    std::uint32_t operation = 0;
    bool asks_for_a_relay_socket = false;
    if (auto action = turn_server.poll_read()) {
        asks_for_a_relay_socket =
            action->kind == byoio::turn::ServerAction::Kind::AllocateRelaySocket &&
            action->client == client_address;
        operation = action->operation;
    }
    expect(asks_for_a_relay_socket, "the TURN server asks for a relay socket");

    byoio::turn::TurnServerEvent bound{};
    bound.kind = byoio::turn::TurnServerEvent::Kind::RelaySocketBound;
    bound.client = client_address;
    bound.relayed = relayed;
    bound.operation = operation;
    (void)turn_server.handle_event(bound);
    const auto granted = queued_by(turn_server);
    expect(method_of(granted) == byoio::turn::kMethodAllocate && error_code_of(granted) == 0,
           "the TURN server grants the allocation");
    // §9.2.4: a response to a request that named an algorithm is signed
    // MESSAGE-INTEGRITY-SHA256.
    expect(carries(granted, byoio::stun::kAttrMessageIntegritySha256) &&
               !carries(granted, byoio::turn::kAttrMessageIntegrity),
           "the grant is signed MESSAGE-INTEGRITY-SHA256, as its request asked");

    (void)turn_client.handle_read({server_address, granted});
    bool allocated = false;
    if (auto event = turn_client.poll_read()) {
        allocated = event->kind == byoio::turn::TurnClientEvent::Kind::Allocated &&
                    event->relayed == relayed;
    }
    expect(allocated, "the TURN client is allocated on the relayed address");

    std::printf(
        "consumer: hmac-sha256 sum %u, stun request decodes: %s, agent timers "
        "armed: %s, turn allocation: %s\n",
        sum, decoded ? "yes" : "no", agent.poll_timeout() ? "yes" : "no",
        allocated ? "allocated" : "not allocated");
    if (failures != 0) {
        std::fprintf(stderr, "consumer: %d expectation(s) failed\n", failures);
        return 1;
    }
    return 0;
}
