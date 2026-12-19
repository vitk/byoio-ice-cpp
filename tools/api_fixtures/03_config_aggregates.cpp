// A consumer configures by fields: the configuration value is written with
// braces and nothing else, a field or two are set on it, and the rest is left
// to the header. Each of the nine configuration types is value-initialized and
// each of its fields is set on one; each is set alone in an initializer, which
// asks for the field by name and in its place -- in a command, beside the one
// field that has no default, since that field says what the command is. A
// constructor, a field renamed or reordered, a default gone from a field, or a
// field a consumer cannot reach, ends one of these lines.
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "byoio/core/transport_address.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/check.hpp"
#include "byoio/ice/gather.hpp"
#include "byoio/netsim/nat.hpp"
#include "byoio/netsim/network.hpp"
#include "byoio/netsim/stream.hpp"
#include "byoio/stun/client.hpp"
#include "byoio/stun/retx.hpp"
#include "byoio/turn/client.hpp"

namespace byoio_fixtures::config_aggregates {

void keep(const void*) noexcept {}

// One configuration with one field set in an initializer, and nothing else done with it.
template <class Config>
void alone(Config config) {
    keep(&config);
}

constexpr auto kComponentVideo = std::uint16_t{2};
const byoio::core::TransportAddress kServer =
    byoio::core::TransportAddress::ipv4({192, 0, 2, 1}, 3478);
const byoio::core::TransportAddress kPeer =
    byoio::core::TransportAddress::ipv4({192, 0, 2, 2}, 40000);
const byoio::ice::StunServerConfig kStunServer{kServer};
const byoio::ice::TurnServerConfig kTurnServer{kServer, "alice", "secret"};
// One algorithm on a challenge's list, with no parameters under it.
const byoio::stun::PwdAlgorithms kSha256Listed{
    {byoio::stun::PwdAlg{byoio::stun::kPwdAlgSha256, {}}}};

void ice_agent_config() {
    // include/byoio/ice/agent.hpp: 16 fields
    byoio::ice::IceAgentConfig config{};
    config.local = {"aufrag", "apwd"};
    config.remote = {"bufrag", "bpwd"};
    config.role = byoio::ice::IceRole::Controlled;
    config.tiebreaker = 1;
    config.components = {byoio::ice::kComponentRtp, kComponentVideo};
    config.retx_policy = {};
    config.ta = std::chrono::milliseconds(50);
    config.trickle = true;
    config.lite = true;
    config.peer_is_lite = true;
    config.consent = true;
    config.consent_period = std::chrono::seconds(5);
    config.consent_timeout = std::chrono::seconds(30);
    config.max_candidate_pairs = 8;
    config.max_candidates = 4;
    config.accelerated_clock = true;
    keep(&config);

    alone(byoio::ice::IceAgentConfig{.local = {"aufrag", "apwd"}});
    alone(byoio::ice::IceAgentConfig{.remote = {"bufrag", "bpwd"}});
    alone(byoio::ice::IceAgentConfig{.role = byoio::ice::IceRole::Controlled});
    alone(byoio::ice::IceAgentConfig{.tiebreaker = 1});
    alone(byoio::ice::IceAgentConfig{.components = {kComponentVideo}});
    alone(byoio::ice::IceAgentConfig{.retx_policy = {}});
    alone(byoio::ice::IceAgentConfig{.ta = std::chrono::milliseconds(50)});
    alone(byoio::ice::IceAgentConfig{.trickle = true});
    alone(byoio::ice::IceAgentConfig{.lite = true});
    alone(byoio::ice::IceAgentConfig{.peer_is_lite = true});
    alone(byoio::ice::IceAgentConfig{.consent = true});
    alone(byoio::ice::IceAgentConfig{.consent_period = std::chrono::seconds(5)});
    alone(byoio::ice::IceAgentConfig{.consent_timeout = std::chrono::seconds(30)});
    alone(byoio::ice::IceAgentConfig{.max_candidate_pairs = 8});
    alone(byoio::ice::IceAgentConfig{.max_candidates = 4});
    alone(byoio::ice::IceAgentConfig{.accelerated_clock = true});
}

void gather_config() {
    // include/byoio/ice/gather.hpp: 7 fields
    byoio::ice::GatherConfig config{};
    config.component = kComponentVideo;
    config.include_loopback = true;
    config.include_link_local = true;
    config.stun_servers = {kStunServer};
    config.turn_servers = {kTurnServer};
    config.retx_policy = {};
    config.mdns = true;
    keep(&config);

    alone(byoio::ice::GatherConfig{.component = kComponentVideo});
    alone(byoio::ice::GatherConfig{.include_loopback = true});
    alone(byoio::ice::GatherConfig{.include_link_local = true});
    alone(byoio::ice::GatherConfig{.stun_servers = {kStunServer}});
    alone(byoio::ice::GatherConfig{.turn_servers = {kTurnServer}});
    alone(byoio::ice::GatherConfig{.retx_policy = {}});
    alone(byoio::ice::GatherConfig{.mdns = true});
}

void retransmission_policy() {
    // include/byoio/stun/retx.hpp: 5 fields
    byoio::stun::RetxPolicy config{};
    config.rto = std::chrono::milliseconds(100);
    config.max_retrans = 3;
    config.backoff_factor = 2.0;
    config.max_total_time = std::chrono::milliseconds(800);
    config.final_wait_multiplier = 1.0;
    keep(&config);

    alone(byoio::stun::RetxPolicy{.rto = std::chrono::milliseconds(100)});
    alone(byoio::stun::RetxPolicy{.max_retrans = 3});
    alone(byoio::stun::RetxPolicy{.backoff_factor = 2.0});
    alone(byoio::stun::RetxPolicy{.max_total_time = std::chrono::milliseconds(800)});
    alone(byoio::stun::RetxPolicy{.final_wait_multiplier = 1.0});
}

void nat_box_config() {
    // include/byoio/netsim/nat.hpp: 7 fields
    byoio::netsim::NatBoxConfig config{};
    config.mapping = byoio::netsim::MappingBehavior::AddressAndPortDependent;
    config.filtering = byoio::netsim::FilteringBehavior::AddressDependent;
    config.port_assignment = byoio::netsim::PortAssignment::NoPreservationRandom;
    config.mapping_refresh = byoio::netsim::MappingRefresh::OutboundAndInbound;
    config.hairpinning = false;
    config.binding_timeout = std::chrono::minutes(2);
    config.rng_seed = 9;
    keep(&config);

    alone(byoio::netsim::NatBoxConfig{.mapping =
                                          byoio::netsim::MappingBehavior::AddressAndPortDependent});
    alone(byoio::netsim::NatBoxConfig{.filtering =
                                          byoio::netsim::FilteringBehavior::AddressDependent});
    alone(byoio::netsim::NatBoxConfig{.port_assignment =
                                          byoio::netsim::PortAssignment::NoPreservationRandom});
    alone(byoio::netsim::NatBoxConfig{.mapping_refresh =
                                          byoio::netsim::MappingRefresh::OutboundAndInbound});
    alone(byoio::netsim::NatBoxConfig{.hairpinning = false});
    alone(byoio::netsim::NatBoxConfig{.binding_timeout = std::chrono::minutes(2)});
    alone(byoio::netsim::NatBoxConfig{.rng_seed = 9});
}

void stream_config() {
    // include/byoio/netsim/stream.hpp: 8 fields
    byoio::netsim::StreamConfig config{};
    config.connect_delay = std::chrono::milliseconds(10);
    config.connect_timeout = std::chrono::seconds(5);
    config.latency = std::chrono::milliseconds(20);
    config.jitter = std::chrono::milliseconds(5);
    config.capacity = 4096;
    config.max_write = 1024;
    config.max_read = 512;
    config.outcome = byoio::netsim::ConnectOutcome::Refuse;
    keep(&config);

    alone(byoio::netsim::StreamConfig{.connect_delay = std::chrono::milliseconds(10)});
    alone(byoio::netsim::StreamConfig{.connect_timeout = std::chrono::seconds(5)});
    alone(byoio::netsim::StreamConfig{.latency = std::chrono::milliseconds(20)});
    alone(byoio::netsim::StreamConfig{.jitter = std::chrono::milliseconds(5)});
    alone(byoio::netsim::StreamConfig{.capacity = std::size_t{4096}});
    alone(byoio::netsim::StreamConfig{.max_write = std::size_t{1024}});
    alone(byoio::netsim::StreamConfig{.max_read = std::size_t{512}});
    alone(byoio::netsim::StreamConfig{.outcome = byoio::netsim::ConnectOutcome::Refuse});
}

void link_config() {
    // include/byoio/netsim/network.hpp: 4 fields
    byoio::netsim::LinkConfig config{};
    config.latency = std::chrono::milliseconds(30);
    config.jitter = std::chrono::milliseconds(5);
    config.loss_probability = 0.01;
    config.duplication_probability = 0.001;
    keep(&config);

    alone(byoio::netsim::LinkConfig{.latency = std::chrono::milliseconds(30)});
    alone(byoio::netsim::LinkConfig{.jitter = std::chrono::milliseconds(5)});
    alone(byoio::netsim::LinkConfig{.loss_probability = 0.01});
    alone(byoio::netsim::LinkConfig{.duplication_probability = 0.001});
}

void stun_client_command() {
    // include/byoio/stun/client.hpp: 9 fields
    byoio::stun::StunClientCmd config{};
    config.server = kServer;
    config.username = "alice";
    config.password = "secret";
    config.realm = "example.org";
    config.nonce = "nonce";
    config.fingerprint = true;
    config.long_term = true;
    config.password_algorithms = kSha256Listed;
    config.password_algorithm = byoio::stun::kPwdAlgSha256;
    keep(&config);

    // `server` has no default: a command is sent somewhere. The rest have one.
    alone(byoio::stun::StunClientCmd{.server = kServer});
    alone(byoio::stun::StunClientCmd{.server = kServer, .username = "alice"});
    alone(byoio::stun::StunClientCmd{.server = kServer, .password = "secret"});
    alone(byoio::stun::StunClientCmd{.server = kServer, .realm = "example.org"});
    alone(byoio::stun::StunClientCmd{.server = kServer, .nonce = "nonce"});
    alone(byoio::stun::StunClientCmd{.server = kServer, .fingerprint = true});
    alone(byoio::stun::StunClientCmd{.server = kServer, .long_term = true});
    alone(byoio::stun::StunClientCmd{.server = kServer, .password_algorithms = kSha256Listed});
    alone(byoio::stun::StunClientCmd{.server = kServer,
                                     .password_algorithm = byoio::stun::kPwdAlgSha256});
}

void turn_client_command() {
    // include/byoio/turn/client.hpp: 9 fields
    byoio::turn::TurnClientCmd config{};
    config.kind = byoio::turn::TurnClientCmd::Kind::CreatePermission;
    config.peer = kPeer;
    config.channel = 0x4000;
    config.data = {std::byte{1}, std::byte{2}};
    config.lifetime = 600;
    config.requested_family = 6;
    config.reservation_token = 42;
    config.even_port = true;
    config.reserve_pair = true;
    keep(&config);

    // `kind` has no default: it says what the command is. The rest have one,
    // each being asked for by a kind of its own.
    using Kind = byoio::turn::TurnClientCmd::Kind;
    alone(byoio::turn::TurnClientCmd{.kind = Kind::CreatePermission});
    alone(byoio::turn::TurnClientCmd{.kind = Kind::CreatePermission, .peer = kPeer});
    alone(byoio::turn::TurnClientCmd{.kind = Kind::ChannelBind, .channel = 0x4000});
    alone(byoio::turn::TurnClientCmd{.kind = Kind::SendTo, .data = {std::byte{1}, std::byte{2}}});
    alone(byoio::turn::TurnClientCmd{.kind = Kind::Refresh, .lifetime = 600});
    alone(byoio::turn::TurnClientCmd{.kind = Kind::Allocate, .requested_family = 6});
    alone(byoio::turn::TurnClientCmd{.kind = Kind::Allocate, .reservation_token = 42});
    alone(byoio::turn::TurnClientCmd{.kind = Kind::Allocate, .even_port = true});
    alone(byoio::turn::TurnClientCmd{
        .kind = Kind::Allocate, .even_port = true, .reserve_pair = true});
}

void turn_client_credentials() {
    // include/byoio/turn/client.hpp: 6 fields
    byoio::turn::TurnClient<>::Credentials config{};
    config.username = "alice";
    config.realm = "example.org";
    config.password = "secret";
    config.nonce = "nonce";
    config.password_algorithms = kSha256Listed;
    config.password_algorithm = byoio::stun::kPwdAlgSha256;
    keep(&config);

    alone(byoio::turn::TurnClient<>::Credentials{.username = "alice"});
    alone(byoio::turn::TurnClient<>::Credentials{.realm = "example.org"});
    alone(byoio::turn::TurnClient<>::Credentials{.password = "secret"});
    alone(byoio::turn::TurnClient<>::Credentials{.nonce = "nonce"});
    alone(byoio::turn::TurnClient<>::Credentials{.password_algorithms = kSha256Listed});
    alone(byoio::turn::TurnClient<>::Credentials{.password_algorithm = byoio::stun::kPwdAlgSha256});
}

}  // namespace byoio_fixtures::config_aggregates
