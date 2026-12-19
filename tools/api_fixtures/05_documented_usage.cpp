// Every C++ code block of the tree's Markdown, compiled as written. A block
// sits between a `doc:` line and `end doc`, copied line for line from the
// file it names; `tools/check_api_use.py check` holds each copy to its
// block, so a snippet that changes is compiled again here or fails the
// check, and a block the Markdown gains fails it until it is added.
//
// What a block elides -- an address, a socket, credentials -- is set up
// before it. The headers are the ones a reader includes for what a block
// names: the header the block itself shows, and where it shows none, that of
// the first type it names. Whatever else a block uses has to come through
// those, as it would for the reader.
//
// The one placeholder a block has, a `/* ... */` where its value goes, is
// where the value is put. An `#include` a block shows is at the top of this
// file, where the compiler reads it. A block is left to the formatter as
// the Markdown has it.
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

// The one include a block shows: README.md, "Decode / encode a STUN message".
#include "byoio/crypto/crypto_provider.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/ice/gather.hpp"
#include "byoio/netsim/stream.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/uri.hpp"
#include "byoio/transport/blocking_udp.hpp"
#include "byoio/turn/client.hpp"
#include "byoio/turn/server.hpp"

namespace byoio_fixtures::documented_usage {

void keep(const void*) noexcept {}

// What a reader's own code is where a snippet shows it: called, and does nothing.
template <class... Args>
void handle(const Args&...) noexcept {}

// What an adapter does with what it drains: here, nothing, but called.
void sendto(const byoio::core::TransportAddress&, const byoio::core::TransportAddress&,
            const byoio::core::Bytes&) noexcept {}
void nominated(std::uint16_t, const byoio::core::TransportAddress&,
               const byoio::core::TransportAddress&) noexcept {}

// A 20-byte STUN Binding request on the wire: no attributes.
byoio::core::Bytes binding_request() {
    return {std::byte{0x00}, std::byte{0x01}, std::byte{0x00}, std::byte{0x00}, std::byte{0x21},
            std::byte{0x12}, std::byte{0xA4}, std::byte{0x42}, std::byte{0x10}, std::byte{0x11},
            std::byte{0x12}, std::byte{0x13}, std::byte{0x14}, std::byte{0x15}, std::byte{0x16},
            std::byte{0x17}, std::byte{0x18}, std::byte{0x19}, std::byte{0x1A}, std::byte{0x1B}};
}

void readme_decode() {
    // clang-format off
    // doc: README.md block 1
    auto buf = binding_request();
    auto r = byoio::stun::decode(byoio::core::to_span(buf));
    if (r) {
      const auto& m = r.value();
      handle(m.method, m.cls, m.txn_id, m.attrs);  // what the datagram said
    }
    // end doc
    // clang-format on
    keep(&r);
}

void readme_stun_client(const byoio::core::TransportAddress& server_addr,
                        byoio::transport::UdpSocket& sock, byoio::stun::TimePoint deadline) {
    // clang-format off
    // doc: README.md block 2
    byoio::stun::StunClientTransaction<> client;
    byoio::stun::StunClientCmd cmd;
    cmd.server = server_addr;
    cmd.fingerprint = true;
    // run_blocking_client() resyncs the machine's value clock and calls
    // client.handle_write(cmd) itself (in that order, so the first request's
    // retransmit timer is armed from a fresh clock), then drains
    // client.poll_write() -> sendto(server), waits for a response ->
    // client.handle_read(), retransmits on timeout, and returns
    // std::optional<StunClientEvent> — the final event (Success/Error/
    // AlternateServer/Timeout), or nullopt if the deadline elapsed.
    run_blocking_client(client, sock, server_addr, std::move(cmd), deadline);
    // end doc
    // clang-format on
}

void readme_turn_client(const byoio::core::TransportAddress& server_addr,
                        const byoio::turn::TurnClient<>::Credentials& creds) {
    // clang-format off
    // doc: README.md block 3
    byoio::turn::TurnClient<> tc{server_addr, creds};
    tc.handle_write({.kind = byoio::turn::TurnClientCmd::Kind::Allocate});
    // adapter drains tc.poll_write() -> sendto(server)
    // adapter reads response -> tc.handle_read(dg)
    // adapter drains tc.poll_read() -> Allocated event with relayed/srflx/lifetime
    // end doc
    // clang-format on
}

void readme_turn_server(byoio::stun::CredentialPolicy& creds) {
    // clang-format off
    // doc: README.md block 4
    byoio::turn::TurnServerAgent<> server{&creds};
    // adapter reads a client datagram -> server.handle_read({from, bytes})
    // adapter drains server.poll_write() -> sendto(client)   (responses)
    // adapter drains server.poll_read()  -> execute ServerAction (AllocateRelaySocket,
    //   InstallPermission, BindChannel, SendToPeer, FreeRelaySocket, ...)
    // adapter feeds results back -> server.handle_event(RelaySocketBound{...})
    // end doc
    // clang-format on
}

void readme_stun_uri(const byoio::core::TransportAddress& resolved_addr) {
    // clang-format off
    // doc: README.md block 5
    auto uri = byoio::stun::parse_stun_uri("stun:stun.example.org").value();
    // uri.host == "stun.example.org", uri.port == 3478, uri.secure == false
    byoio::stun::StunDiscovery discovery;
    discovery.handle_write({byoio::stun::StunDiscoveryCmd::Kind::Start, uri});
    // adapter polls discovery.poll_event() -> ResolveRequest{uri}, resolves it via a
    // DnsResolver (getaddrinfo / SRV), and pushes back:
    discovery.handle_read({{resolved_addr}, byoio::core::Error{}});
    auto out = discovery.poll_read();   // -> Discovered{addresses}
    // end doc
    // clang-format on
    keep(&uri);
    keep(&out);
}

void readme_gatherer(const byoio::core::TransportAddress& stun_server_addr,
                     const byoio::core::TransportAddress& turn_server_addr,
                     const byoio::core::TransportAddress& iface_addr) {
    // clang-format off
    // doc: README.md block 6
    byoio::ice::GatherConfig gcfg;
    gcfg.stun_servers = {{stun_server_addr}};
    gcfg.turn_servers = {{turn_server_addr, "user", "pass"}};
    // gcfg.mdns = true;  // mDNS candidates draft: hide host addresses behind .local names
    byoio::ice::CandidateGatherer<> gatherer{gcfg};
    gatherer.handle_write(byoio::ice::start_gathering());
    // adapter drains gatherer.poll_event() -> EnumerateInterfaces (call getifaddrs()) /
    // RegisterMdnsName (publish "<name>.local" via mDNS), and pushes interfaces back:
    gatherer.handle_write(byoio::ice::supply_interfaces({{iface_addr}}));
    // adapter loop: drains gatherer.poll_write() -> sendto(out.local, out.to) for the
    // internal StunClientTransaction/TurnClient traffic, delivers responses via
    // gatherer.handle_read({local, from, bytes}), drives gatherer.handle_timeout(now),
    // and drains gatherer.poll_read() for GatheredCandidate{Candidate|Complete} --
    // feed each Candidate into agent.handle_write(add_local_candidate(c)), and once
    // Complete arrives, call agent.handle_write(local_candidates_done()).
    // end doc
    // clang-format on
}

void readme_ice_agent(const byoio::ice::Candidate& host_candidate,
                      const byoio::ice::Candidate& peer_candidate) {
    // clang-format off
    // doc: README.md block 7
    byoio::ice::IceAgentConfig cfg;
    cfg.local = {"aufrag", "apwd"};
    cfg.remote = {"bufrag", "bpwd"};   // learned out of band (e.g. SDP)
    cfg.role = byoio::ice::IceRole::Controlling;
    cfg.tiebreaker = /* random */ 0x1122334455667788ull;
    byoio::ice::IceAgent<> agent{cfg};
    agent.handle_write(byoio::ice::add_local_candidate(host_candidate));
    agent.handle_write(byoio::ice::add_remote_candidate(peer_candidate));
    agent.handle_write(byoio::ice::start_ice_checks());
    // adapter loop: drains agent.poll_write() -> sendto(out.local, out.to),
    // delivers received datagrams -> agent.handle_read({local, from, bytes}),
    // drives agent.handle_timeout(now) off agent.poll_timeout(), and drains
    // agent.poll_event() for Nominated{component, local, remote} / Completed / Failed.
    // end doc
    // clang-format on

    // The adapter loop the block ends by describing, written out against the
    // agent, with each name as the comment gives it.
    while (const auto out = agent.poll_write()) sendto(out->local, out->to, out->bytes);
    const byoio::core::Bytes bytes{};
    (void)agent.handle_read({host_candidate.base, peer_candidate.base, bytes});
    if (const auto at = agent.poll_timeout()) (void)agent.handle_timeout(*at);
    while (const auto event = agent.poll_event()) {
        switch (event->kind) {
            case byoio::ice::IceAgentEvent::Kind::Nominated:
                nominated(event->component, event->local, event->remote);
                break;
            case byoio::ice::IceAgentEvent::Kind::Completed:
            case byoio::ice::IceAgentEvent::Kind::Failed:
            case byoio::ice::IceAgentEvent::Kind::ConsentLost:
                keep(&event->kind);
                break;
        }
    }
}

// The README's "Sans-IO" section describes one loop for every machine, naming
// what the adapter calls: poll_timeout, handle_read, handle_write,
// handle_event, handle_timeout, poll_write, poll_read, poll_event, and
// set_now before each input, as its clock contract asks. Each is called here
// on an agent, in that order. Nothing is sent: the loop is written for the
// compiler.
void sans_io_loop(byoio::ice::IceAgent<>& agent, const byoio::ice::IceAgentCmd& cmd,
                  const byoio::core::Bytes& bytes, byoio::stun::TimePoint real_now) {
    if (const auto t = agent.poll_timeout()) keep(&*t);  // schedule a timer at t
    agent.set_now(real_now);
    (void)agent.handle_read({{}, {}, bytes});
    agent.set_now(real_now);
    (void)agent.handle_write(cmd);
    agent.set_now(real_now);
    (void)agent.handle_event({});
    (void)agent.handle_timeout(real_now);
    while (const auto out = agent.poll_write()) keep(&*out);
    while (const auto to_the_application = agent.poll_read()) keep(&*to_the_application);
    while (const auto signal = agent.poll_event()) keep(&*signal);
}

void stream_simulation() {
    // clang-format off
    // doc: docs/stream-simulation.md block 1
    byoio::netsim::SimStreamNetwork net;
    byoio::netsim::SimStreamSocket listener(net), client(net);
    auto address = byoio::core::TransportAddress::ipv4({203, 0, 113, 1}, 3478);
    listener.bind(address);
    listener.listen();
    byoio::netsim::StreamConfig cfg;
    cfg.max_write = 7;
    cfg.capacity = 37;
    client.connect(address, cfg);
    auto server = listener.accept(); // immediate for the default zero connect delay
    byoio::core::Bytes data(20, std::byte{0x42});
    auto written = client.write(byoio::core::to_span(data)); // 7, retain the tail
    net.advance(std::chrono::milliseconds(1));
    auto received = server->read(); // Data with 7 bytes
    // end doc
    // clang-format on
    keep(&written);
    keep(&received);
    keep(&server);
}

// The crypto README shows the first method of a provider as it is to be
// written -- every one `const` -- and names the other five in a comment.
// Those five follow it, and the provider is held to the concept.
class AsTheCryptoReadmeShows {
public:
    // clang-format off
    // doc: include/byoio/crypto/README.md block 1
    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan key,
                                        byoio::core::ByteSpan msg) const;
    // likewise: hmac_sha256, sha256, md5, crc32, random_bytes
    // end doc
    // clang-format on
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan key,
                                          byoio::core::ByteSpan msg) const;
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan msg) const;
    std::array<std::byte, 16> md5(byoio::core::ByteSpan msg) const;
    std::uint32_t crc32(byoio::core::ByteSpan msg) const;
    void random_bytes(byoio::core::MutByteSpan out) const;
};
static_assert(byoio::crypto::CryptoProvider<AsTheCryptoReadmeShows>);

// The STUN README writes a long-term command without the namespace's name,
// as a reader inside `byoio::stun` or with a using-declaration would.
void stun_readme_command(const byoio::core::TransportAddress& server_address) {
    using byoio::stun::StunClientCmd;
    // clang-format off
    // doc: include/byoio/stun/README.md block 1
    StunClientCmd command;
    command.server = server_address;
    command.username = "alice";
    command.password = "secret";
    command.long_term = true;
    // end doc
    // clang-format on
    keep(&command);
}

// The ICE README gives both sides of a both-lite session their commands,
// without the namespace's name: the Controlling side its report on the
// updated candidate exchange, the Controlled side the Controlling peer's
// updated candidate list.
void ice_readme_updated_list(byoio::ice::IceAgent<>& alice, byoio::ice::IceAgent<>& bob,
                             const byoio::ice::Candidate& selected_of_the_peer,
                             std::uint64_t exchange, const std::string& peer_ufrag) {
    using byoio::ice::peer_updated_candidates;
    using byoio::ice::updated_candidates_completed;
    using byoio::ice::updated_candidates_failed;
    // clang-format off
    // doc: include/byoio/ice/README.md block 1
    // Both agents lite, several pairs in a component.
    // The Controlling side: Start() reported a Nominated event for each
    // component. Those are its updated candidate list, for the application to
    // send; the agent stays Running until it hears how the exchange went. Once
    // the peer has taken the list -- or, if the exchange failed instead:
    alice.handle_write(updated_candidates_completed(exchange));
    alice.handle_write(updated_candidates_failed(exchange));
    // A Completed event follows the first; the second ends the session with
    // Failed. One of the two is sent. `exchange` is the id the agent's
    // pending_updated_exchange() gave while the exchange was pending: a report
    // that names another exchange is refused.
    // The Controlled side, which Start() left Running, completes on the list:
    // here it names one candidate, and the ufrag of the session it comes under.
    bob.handle_write(peer_updated_candidates(peer_ufrag, {selected_of_the_peer}));
    // A Nominated event names the mirrored pair for each component, then
    // Completed.
    // end doc
    // clang-format on
}

// The TURN README shows the command that deletes an allocation: the public
// dispatch, a TurnClientCmd of kind Delete through handle_write(). The client
// is the reader's, an allocated one; the block leaves it to the reader, as it
// does the address and the credentials.
void turn_readme_delete(const byoio::core::TransportAddress& server_addr,
                        const byoio::turn::TurnClient<>::Credentials& creds) {
    byoio::turn::TurnClient<> client{server_addr, creds};
    // clang-format off
    // doc: include/byoio/turn/README.md block 1
    byoio::turn::TurnClientCmd cmd{};
    cmd.kind = byoio::turn::TurnClientCmd::Kind::Delete;
    auto result = client.handle_write(cmd);  // a Refresh with LIFETIME zero goes out
    // end doc
    // clang-format on
    keep(&result);
}

}  // namespace byoio_fixtures::documented_usage
