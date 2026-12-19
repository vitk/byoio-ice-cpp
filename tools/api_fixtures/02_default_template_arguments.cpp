// A consumer writes each class template as `X<>`, leaving its crypto provider
// to the default: the argument is OpenSSL's provider, and a consumer's own is
// given where one is wanted (04_consumer_models.cpp). One function per site,
// its comment naming where the header declares the default and the text
// tools/api_delta.py reads there, as 01_default_arguments.cpp does for a
// parameter's.
#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/check_transaction.hpp"
#include "byoio/ice/gather.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/server.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/server.hpp"

namespace byoio_fixtures::default_template_arguments {

void keep(const void*) noexcept {}

// A long built from an int goes through the converting constructor, whose
// unnamed template parameter -- the one that keeps a `result<T, E>` from being
// built from its own error type -- is left at its default.
void result_from_another_type() {
    // default: byoio/core/result.hpp:106 byoio::core::result::result [<unnamed> = 0]
    const byoio::core::result<long, byoio::core::Error> value{7};
    keep(&value);
}

void ice_agent(const byoio::ice::IceAgentConfig& config) {
    // default: byoio/ice/agent.hpp:330 byoio::ice::IceAgent [CP = byoio::crypto::OpenSSLCrypto]
    const byoio::ice::IceAgent<> agent{config};
    keep(&agent);
}

void check_transaction(const byoio::stun::RetxPolicy& policy) {
    // default: byoio/ice/check_transaction.hpp:104 byoio::ice::CheckClientTransaction [CP =
    // byoio::crypto::OpenSSLCrypto]
    const byoio::ice::CheckClientTransaction<> transaction{policy};
    keep(&transaction);
}

void gatherer(const byoio::ice::GatherConfig& config) {
    // default: byoio/ice/gather.hpp:194 byoio::ice::CandidateGatherer [CP =
    // byoio::crypto::OpenSSLCrypto]
    const byoio::ice::CandidateGatherer<> gatherer{config};
    keep(&gatherer);
}

void stun_client(const byoio::stun::StunClientCmd& command) {
    // default: byoio/stun/client.hpp:111 byoio::stun::StunClientTransaction [CP =
    // byoio::crypto::OpenSSLCrypto]
    const byoio::stun::StunClientTransaction<> transaction{command};
    keep(&transaction);
}

void stun_server(byoio::stun::CredentialPolicy& passwords) {
    // default: byoio/stun/server.hpp:137 byoio::stun::StunServerAgent [CP =
    // byoio::crypto::OpenSSLCrypto]
    const byoio::stun::StunServerAgent<> server{&passwords};
    keep(&server);
}

void turn_client(const byoio::core::TransportAddress& server) {
    // default: byoio/turn/client.hpp:192 byoio::turn::TurnClient [CP =
    // byoio::crypto::OpenSSLCrypto]
    const byoio::turn::TurnClient<> client{server, {"alice", "example.org", "secret", ""}};
    keep(&client);
}

void turn_server(byoio::stun::CredentialPolicy& passwords) {
    // default: byoio/turn/server.hpp:171 byoio::turn::TurnServerAgent [CP =
    // byoio::crypto::OpenSSLCrypto]
    const byoio::turn::TurnServerAgent<> server{&passwords};
    keep(&server);
}

}  // namespace byoio_fixtures::default_template_arguments
