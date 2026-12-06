// byoio::ice — a reusable sans-IO bridge between an IceAgent and the
// TurnClient behind one of its relay candidates.
//
// The README and conformance notes have long said that routing ICE traffic
// through a relay candidate "needs explicit adapter bridging", with
// tests/ice_nat_sim_tests.cpp's RelayPeer as the reference reconstruction
// every application had to redo. This header is that bridge, distilled:
//
//   - agent_outbound(dg): an IceOutboundDatagram from the agent's
//     poll_write(). Datagrams whose `local` is the relay candidate's
//     address become TURN Send indications (or ChannelData, if the
//     application bound a channel to `to`); datagrams with any other
//     local pass through untouched for direct sendto().
//   - turn_event(ev): a TurnClientEvent from the turn client's
//     poll_read(). DataFromPeer becomes an IceInboundDatagram stamped with
//     the relay base, ready for the agent's handle_read(); everything else
//     passes through for the application.
//   - permissions/channels: the application (or CandidateGatherer-driven
//     glue) still installs them on the TurnClient; this bridge only moves
//     datagrams.
//
// The bridge is pure translation: no sockets, no clock, no state beyond the
// relay address and an optional channel table, so it composes with any I/O
// adapter exactly like the protocol machines themselves.
#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <utility>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/result.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/turn/client.hpp"

namespace byoio::ice {

class RelayBridge {
public:
    RelayBridge() = default;

    // `relay` is the relay candidate's address *and* base (gathered relay
    // candidates have base == address, per RFC 8445 §4; see gather.hpp).
    explicit RelayBridge(TransportAddress relay) : relay_(relay) {}

    // Classify one agent outbound datagram. Direct datagrams (host/srflx
    // bases) pass through; relay-local ones become a TURN SendTo command
    // for the owned TurnClient.
    // Not noexcept-declared: TransportAddress's operator== is not marked
    // noexcept, and declaring this noexcept trips bugprone-exception-escape
    // for the (theoretical) throwing comparison.
    [[nodiscard]] bool is_relayed(const IceOutboundDatagram& dg) const {
        return dg.local == relay_;
    }

    // Translate an agent outbound datagram into either a passthrough
    // datagram (sendto() it directly) or a TurnClientCmd (feed it to the
    // TurnClient's handle_write). ChannelData is used when the application
    // registered a channel for the destination (bind_channel), else a Send
    // indication.
    struct Translation {
        bool direct = false;             // true: send `datagram` via sendto()
        IceOutboundDatagram datagram;    // valid when direct
        byoio::turn::TurnClientCmd cmd;  // valid when !direct
    };
    [[nodiscard]] Translation translate(IceOutboundDatagram dg) const {
        Translation t;
        if (!is_relayed(dg)) {
            t.direct = true;
            t.datagram = std::move(dg);
            return t;
        }
        t.cmd.kind = byoio::turn::TurnClientCmd::Kind::SendTo;
        t.cmd.peer = dg.to;
        t.cmd.data = std::move(dg.bytes);
        if (auto ch = channel_for(dg.to)) {
            t.cmd.kind = byoio::turn::TurnClientCmd::Kind::SendDataChannel;
            t.cmd.channel = *ch;
        }
        return t;
    }

    // Register a bound channel (from a successful ChannelBind) so relayed
    // datagrams to `peer` use ChannelData instead of Send indications.
    void bind_channel(const TransportAddress& peer, std::uint16_t channel) {
        channels_[peer] = channel;
    }

    void drop_channel(const TransportAddress& peer) { channels_.erase(peer); }

    // Translate a TurnClient DataFromPeer event into an agent inbound
    // datagram (local = the relay base, from = the peer). Returns nullopt
    // for every other event kind, which the application handles itself.
    [[nodiscard]] std::optional<IceInboundDatagram> turn_event(
        const byoio::turn::TurnClientEvent& ev) const {
        if (ev.kind != byoio::turn::TurnClientEvent::Kind::DataFromPeer) return std::nullopt;
        return IceInboundDatagram{relay_, ev.peer, ev.data};
    }

    [[nodiscard]] const TransportAddress& relay() const noexcept { return relay_; }

private:
    [[nodiscard]] std::optional<std::uint16_t> channel_for(const TransportAddress& peer) const {
        auto it = channels_.find(peer);
        if (it == channels_.end()) return std::nullopt;
        return it->second;
    }

    TransportAddress relay_{};
    std::map<TransportAddress, std::uint16_t> channels_;
};

}  // namespace byoio::ice
