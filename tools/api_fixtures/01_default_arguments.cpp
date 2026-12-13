// A consumer omits every default argument a consumer can reach, on a call.
// One function per site. The comment above each call names where the header
// declares the default -- the line and the text as tools/api_delta.py reads
// them -- and `tools/check_api_use.py defaults` holds the two together: a
// default the headers gain wants a line here, and a line here names a default
// the headers still have.
//
// Compiled, never linked or run: a fixture is an object file, and that is its
// whole claim. The functions have external linkage, so neither compiler warns
// that one is unused, and every value is handed on, so no call is left out.
#include <optional>
#include <string_view>
#include <vector>

#include "byoio/core/error.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/checklist.hpp"
#include "byoio/ice/gather.hpp"
#include "byoio/ice/sdp_candidate.hpp"
#include "byoio/netsim/nat.hpp"
#include "byoio/netsim/network.hpp"
#include "byoio/netsim/socket.hpp"
#include "byoio/netsim/stream.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/nonce.hpp"
#include "byoio/stun/server.hpp"
#include "byoio/transport/tls_stream.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/server.hpp"
#include "byoio/turn/stream.hpp"

namespace byoio_fixtures::default_arguments {

void keep(const void*) noexcept {}

// One user, one password: what a consumer's credential policy looks like.
class Passwords : public byoio::stun::CredentialPolicy {
public:
    [[nodiscard]] std::optional<byoio::core::Bytes> long_term_key(
        std::string_view username, std::string_view realm) const override {
        const byoio::crypto::OpenSSLCrypto crypto;
        return byoio::stun::long_term_key_md5(username, realm, "secret", crypto);
    }
};

void error_message() {
    // default: byoio/core/error.hpp:33 byoio::core::Error::Error [msg = {}]
    const byoio::core::Error error{byoio::core::ErrorCategory::Invalid, 7};
    keep(&error);
}

void integrity_digest_length(byoio::core::Bytes& message, byoio::core::ByteSpan key,
                             const byoio::crypto::OpenSSLCrypto& crypto) {
    // default: byoio/stun/integrity.hpp:168 byoio::stun::add_message_integrity_sha256 [digest_len =
    // 32]
    const auto added = byoio::stun::add_message_integrity_sha256(message, key, crypto);
    keep(&added);
}

void capped_pairs(const std::vector<byoio::ice::Candidate>& locals,
                  const std::vector<byoio::ice::Candidate>& remotes) {
    // default: byoio/ice/checklist.hpp:163 byoio::ice::form_capped_pairs [protected_keys = {}]
    const auto pairs =
        byoio::ice::form_capped_pairs(locals, remotes, byoio::ice::IceRole::Controlling, 4);
    keep(&pairs);
}

void gatherer() {
    // default: byoio/ice/gather.hpp:228 byoio::ice::CandidateGatherer::CandidateGatherer [cfg = {}]
    const byoio::ice::CandidateGatherer<byoio::crypto::OpenSSLCrypto> gatherer;
    keep(&gatherer);
}

void candidate_attribute() {
    // default: byoio/ice/sdp_candidate.hpp:312 byoio::ice::parse_candidate_attribute [allow_mdns =
    // false]
    const auto candidate = byoio::ice::parse_candidate_attribute(
        "candidate:1 1 udp 2130706431 192.0.2.1 1000 typ host");
    keep(&candidate);
}

void network_seed() {
    // default: byoio/netsim/network.hpp:123 byoio::netsim::SimNetwork::SimNetwork [seed = 1]
    const byoio::netsim::SimNetwork network;
    keep(&network);
}

void network_link() {
    byoio::netsim::SimNetwork network{7};
    const auto lan = network.add_segment("lan", byoio::core::Ipv4{{192, 168, 1, 0}});
    const auto wan = network.add_segment("wan", byoio::core::Ipv4{{203, 0, 113, 0}});
    // default: byoio/netsim/network.hpp:136 byoio::netsim::SimNetwork::connect [link = {}]
    network.connect(lan, wan);
}

void network_nat_link() {
    byoio::netsim::SimNetwork network{7};
    const auto lan = network.add_segment("lan", byoio::core::Ipv4{{192, 168, 1, 0}});
    const auto wan = network.add_segment("wan", byoio::core::Ipv4{{203, 0, 113, 0}});
    // default: byoio/netsim/network.hpp:161 byoio::netsim::SimNetwork::attach_nat [link = {}]
    network.attach_nat(lan, wan, byoio::netsim::NatBoxConfig{});
}

void socket_address() {
    byoio::netsim::SimNetwork network{7};
    const auto lan = network.add_segment("lan", byoio::core::Ipv4{{192, 168, 1, 0}});
    byoio::netsim::SimSocket socket{network, lan};
    // default: byoio/netsim/socket.hpp:71 byoio::netsim::SimSocket::bind [requested = std::nullopt]
    const auto local = socket.bind();
    keep(&local);
}

void stream_network_seed() {
    // default: byoio/netsim/stream.hpp:55 byoio::netsim::SimStreamNetwork::SimStreamNetwork [seed =
    // 1]
    const byoio::netsim::SimStreamNetwork network;
    keep(&network);
}

void stream_backlog() {
    byoio::netsim::SimStreamNetwork network{7};
    byoio::netsim::SimStreamSocket listener{network};
    (void)listener.bind(byoio::core::TransportAddress::ipv4({192, 0, 2, 1}, 1000));
    // default: byoio/netsim/stream.hpp:304 byoio::netsim::SimStreamSocket::listen [backlog = 16]
    listener.listen();
}

void stream_config() {
    byoio::netsim::SimStreamNetwork network{7};
    byoio::netsim::SimStreamSocket socket{network};
    // default: byoio/netsim/stream.hpp:312 byoio::netsim::SimStreamSocket::connect [config = {}]
    socket.connect(byoio::core::TransportAddress::ipv4({192, 0, 2, 1}, 1000));
}

void stream_read(byoio::netsim::SimStreamSocket& socket) {
    // default: byoio/netsim/stream.hpp:333 byoio::netsim::SimStreamSocket::read [maximum = 65536]
    const auto read = socket.read();
    keep(&read);
}

void client_transaction(const byoio::stun::StunClientCmd& command) {
    // default: byoio/stun/client.hpp:123 byoio::stun::StunClientTransaction::StunClientTransaction
    // [rp = kDefaultRetxPolicy]
    const byoio::stun::StunClientTransaction<byoio::crypto::OpenSSLCrypto> transaction{command};
    keep(&transaction);
}

void nonce(const byoio::core::TransportAddress& source, byoio::stun::TimePoint now) {
    const byoio::crypto::OpenSSLCrypto crypto;
    const byoio::stun::ServerNonces<byoio::crypto::OpenSSLCrypto> nonces{crypto};
    // default: byoio/stun/nonce.hpp:97 byoio::stun::ServerNonces::issue [offered = {}]
    const auto issued = nonces.issue(source, now, crypto);
    keep(&issued);
}

void stun_server(Passwords& passwords) {
    // default: byoio/stun/server.hpp:149 byoio::stun::StunServerAgent::StunServerAgent [realm =
    // "example.org"]
    const byoio::stun::StunServerAgent<byoio::crypto::OpenSSLCrypto> server{&passwords};
    keep(&server);
}

void tls_stream(SSL_CTX* context) {
    // default: byoio/transport/tls_stream.hpp:41 byoio::transport::TlsStream::TlsStream [hostname =
    // {}]
    const byoio::transport::TlsStream stream{context, true};
    keep(&stream);
}

void turn_client(const byoio::core::TransportAddress& server) {
    // default: byoio/turn/client.hpp:202 byoio::turn::TurnClient::TurnClient [retx =
    // byoio::stun::kDefaultRetxPolicy]
    const byoio::turn::TurnClient<byoio::crypto::OpenSSLCrypto> client{
        server, {"alice", "example.org", "secret", ""}};
    keep(&client);
}

void turn_server(Passwords& passwords) {
    // default: byoio/turn/server.hpp:183 byoio::turn::TurnServerAgent::TurnServerAgent [realm =
    // "example.org"]
    const byoio::turn::TurnServerAgent<byoio::crypto::OpenSSLCrypto> server{&passwords};
    keep(&server);
}

void write_queue() {
    // default: byoio/turn/stream.hpp:79 byoio::turn::StreamWriteQueue::StreamWriteQueue [capacity =
    // std::size_t{1024} * 1024]
    const byoio::turn::StreamWriteQueue queue;
    keep(&queue);
}

}  // namespace byoio_fixtures::default_arguments
