// Stateful fuzz target: drive one TurnServerAgent with arbitrary requests,
// relay events (tokened and untokened), peer datagrams and timer jumps.
//
// Exercises the server state machines the decoder fuzzers cannot reach:
// the 401/438 long-term dance, permission/channel lifecycle, allocation
// quota and expiry, pending-allocate generations, and the deferred-response
// paths (relay bound/error/expiry) -- including token-mismatched callbacks.
//
// Reachability: every op agrees on one client-identity scheme (client_addr,
// fixing the v0.6 draft's mixed port schemes), and a harvested feedback
// loop maintains per-client session state -- the challenge's NONCE/REALM,
// the AllocateRelaySocket operation token, the relayed address we bound,
// the permission peer and the channel number. Case 7 walks a full
// authenticated session (401 -> signed Allocate -> tokened RelaySocketBound
// -> CreatePermission -> ChannelBind -> ChannelData -> Refresh) so the
// request/auth/permission/channel/deferred-response paths are all live
// state the raw-bytes ops then mutate around; timer jumps expire it and a
// later case 7 walks the whole dance again through fresh tokens.
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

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

FuzzCreds creds;
TurnServerAgent<byoio::crypto::OpenSSLCrypto> server{&creds};
byoio::crypto::OpenSSLCrypto crypto;

// The single client identity every op agrees on (the v0.6 draft mixed
// port schemes, so relay callbacks never matched an allocation).
std::uint16_t client_port(const std::uint8_t* p, std::size_t n) {
    return static_cast<std::uint16_t>((p[0 % n] & 0x7Fu) << 8 | (p[1 % n] & 0xFEu) | 1u);
}
TransportAddress client_addr(const std::uint8_t* p, std::size_t n) {
    return TransportAddress::ipv4({192, 0, 2, p[0 % n]}, client_port(p, n));
}
TransportAddress relay_addr(const std::uint8_t* p, std::size_t n) {
    return TransportAddress::ipv4(
        {198, 51, 100, p[2 % n]},
        static_cast<std::uint16_t>((p[3 % n] & 0x7Fu) << 8 | (p[4 % n] & 0xFEu) | 2u));
}
TransportAddress peer_addr(const std::uint8_t* p, std::size_t n) {
    return TransportAddress::ipv4(
        {203, 0, 113, p[5 % n]},
        static_cast<std::uint16_t>((p[6 % n] & 0x7Fu) << 8 | (p[7 % n] & 0xFEu) | 3u));
}

// What the fuzzer believes one client's session looks like, reconstructed
// from the server's own responses (the feedback half of the loop).
struct Session {
    std::string nonce;           // latest challenge NONCE (cleared on 438)
    std::string realm;           // latest challenge REALM
    std::uint32_t token = 0;     // harvested AllocateRelaySocket operation
    TransportAddress relayed{};  // remembered from our tokened bound event
    TransportAddress peer{};     // peer we sent CreatePermission for
    std::uint16_t channel = 0;   // channel we sent ChannelBind for
    bool alloc_sent = false;
    bool sent_data = false;  // client->peer Send indication on the permission
    bool refreshed = false;
};

// Small fixed pool: enough live allocations that timer jumps and the quota
// both have state to work on, without unbounded growth across a fuzz run.
std::map<TransportAddress, Session> sessions;

// Observable-effect counters for fuzz/reachability regression checks: the
// crash-smoke CTest gate cannot tell a do-nothing target from a real one,
// so the reachability test replays the committed seeds and asserts these.
unsigned act_allocate = 0, act_send_to_peer = 0, act_allocation_expired = 0, act_free_relay = 0;
unsigned srv_use_time_retirements = 0;  // sampled after each input below

Session& touch(const TransportAddress& client) {
    auto it = sessions.find(client);
    if (it == sessions.end()) {
        if (sessions.size() >= 8) sessions.erase(sessions.begin());
        it = sessions.emplace(client, Session{}).first;
    }
    return it->second;
}

// Drain the server's outputs, folding responses back into the sessions
// they answer (nonce/realm capture, 438/437 self-repair) and harvesting
// relay operation tokens from AllocateRelaySocket actions.
void harvest() {
    while (auto out = server.poll_write()) {
        auto m = byoio::turn::decode(to_span(out->bytes));
        if (!m) continue;
        auto it = sessions.find(out->to);
        if (it == sessions.end()) continue;
        auto& s = it->second;
        const bool error = m.value().cls == MsgClass::Error;
        std::uint16_t code = 0;
        for (const auto& a : m.value().attrs) {
            const auto* shared = std::get_if<AttrValue>(&a.value);
            if (!shared) continue;
            if (a.type == kAttrNonce) {
                if (const auto* t = std::get_if<TextAttr>(shared)) s.nonce = t->s;
            } else if (a.type == kAttrRealm) {
                if (const auto* t = std::get_if<TextAttr>(shared)) s.realm = t->s;
            } else if (a.type == kAttrErrorCode) {
                if (const auto* e = std::get_if<ErrorCode>(shared)) code = e->code;
            }
        }
        if (error && code == 438) {
            s.nonce.clear();  // stale nonce: the next allocate re-challenges
        } else if (error && code == 437) {
            // Allocation mismatch: our bookkeeping is wrong (e.g. a timer
            // jump expired the real allocation) -- restart the dance.
            s.token = 0;
            s.relayed = TransportAddress{};
            s.peer = TransportAddress{};
            s.channel = 0;
            s.alloc_sent = false;
            s.sent_data = false;
            s.refreshed = false;
        }
    }
    while (auto a = server.poll_read()) {
        switch (a->kind) {
            case ServerAction::Kind::AllocateRelaySocket:
                ++act_allocate;
                break;
            case ServerAction::Kind::SendToPeer:
                ++act_send_to_peer;
                break;
            case ServerAction::Kind::AllocationExpired:
                ++act_allocation_expired;
                break;
            case ServerAction::Kind::FreeRelaySocket:
                ++act_free_relay;
                break;
            default:
                break;
        }
        if (a->kind == ServerAction::Kind::AllocateRelaySocket) {
            auto it = sessions.find(a->client);
            if (it != sessions.end()) it->second.token = a->operation;
        }
    }
}

// One authenticated (or first-contact) request for `client`, signed with
// the session's harvested nonce/realm. Without a challenge yet it is sent
// unauthenticated, which is what draws the 401.
bool send_signed(std::uint16_t method, const TransportAddress& client, Session& s,
                 std::vector<TurnAttr> extra) {
    TurnMessage m;
    m.method = method;
    m.cls = MsgClass::Request;
    m.txn_id = byoio::stun::random_txn_id(crypto);
    if (method == kMethodAllocate) {
        m.attrs.push_back({kAttrRequestedTransport, TurnAttrValue{RequestedTransport{kProtoUdp}}});
    }
    m.attrs.push_back({kAttrUsername, TurnAttrValue{TextAttr{"alice"}}});
    if (!s.realm.empty()) m.attrs.push_back({kAttrRealm, TurnAttrValue{TextAttr{s.realm}}});
    if (!s.nonce.empty()) m.attrs.push_back({kAttrNonce, TurnAttrValue{TextAttr{s.nonce}}});
    for (auto& a : extra) m.attrs.push_back(std::move(a));
    auto enc = byoio::turn::encode(m);
    if (!enc) return false;
    if (s.realm.empty() || s.nonce.empty()) {
        (void)server.handle_read({client, std::move(enc.value())});
        return true;
    }
    const auto key = creds.long_term_key("alice", s.realm);
    if (!key || !add_message_integrity(enc.value(), to_span(*key), crypto)) return false;
    (void)server.handle_read({client, std::move(enc.value())});
    return true;
}

// Walk the authenticated session one state at a time until it is complete
// (or nothing more can progress). Each step's response is harvested before
// the next step decides, so one input can bootstrap a whole live session.
void advance_session(const TransportAddress& client, const std::uint8_t* p, std::size_t n) {
    Session& s = touch(client);
    for (int step = 0; step < 9; ++step) {
        if (s.nonce.empty() || s.realm.empty()) {
            send_signed(kMethodAllocate, client, s, {});
            harvest();
        } else if (!s.alloc_sent) {
            send_signed(kMethodAllocate, client, s, {});
            s.alloc_sent = true;
            harvest();
        } else if (s.token != 0 && s.relayed == TransportAddress{}) {
            TurnServerEvent ev{};
            ev.kind = TurnServerEvent::Kind::RelaySocketBound;
            ev.client = client;
            ev.relayed = relay_addr(p, n);
            ev.operation = s.token;
            s.relayed = ev.relayed;  // remembered at send; the server may disagree
            (void)server.handle_event(ev);
            harvest();
        } else if (s.relayed != TransportAddress{} && s.peer == TransportAddress{}) {
            s.peer = peer_addr(p, n);
            send_signed(kMethodCreatePermission, client, s,
                        {{kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{s.peer}}}});
            harvest();
        } else if (s.peer != TransportAddress{} && !s.sent_data) {
            // Client->peer data over the fresh permission (the unauthenticated
            // indication path through the use-time permission check).
            TurnMessage ind;
            ind.method = kMethodSend;
            ind.cls = MsgClass::Indication;
            ind.txn_id = byoio::stun::random_txn_id(crypto);
            ind.attrs.push_back({kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{s.peer}}});
            ind.attrs.push_back(
                {kAttrData, TurnAttrValue{Data{Bytes{std::byte{p[9 % n]}, std::byte{0x55}}}}});
            if (auto enc2 = byoio::turn::encode(ind)) {
                (void)server.handle_read({client, std::move(enc2.value())});
            }
            s.sent_data = true;
            harvest();
        } else if (s.peer != TransportAddress{} && s.channel == 0) {
            s.channel = static_cast<std::uint16_t>(0x4000 + (p[8 % n] & 0x7Fu));
            send_signed(kMethodChannelBind, client, s,
                        {{kAttrChannelNumber, TurnAttrValue{ChannelNumber{s.channel}}},
                         {kAttrXorPeerAddress, TurnAttrValue{XorPeerAddress{s.peer}}}});
            harvest();
        } else if (s.channel != 0 && !s.refreshed) {
            if (auto cd = byoio::turn::encode_channel_data(
                    ChannelData{s.channel, Bytes{std::byte{p[9 % n]}, std::byte{0x42}}})) {
                (void)server.handle_read({client, std::move(cd.value())});
            }
            send_signed(kMethodRefresh, client, s, {{kAttrLifetime, TurnAttrValue{Lifetime{60}}}});
            s.refreshed = true;
            harvest();
        } else {
            // Complete: probe with a Refresh so a server-side expiry (437,
            // e.g. after a timer jump) resets the bookkeeping above and a
            // later case 7 re-runs the whole dance.
            send_signed(kMethodRefresh, client, s, {{kAttrLifetime, TurnAttrValue{Lifetime{60}}}});
            harvest();
            break;
        }
    }
}

// A relayed/peer address from a live session when one exists (so peer
// datagrams find allocations), else an arbitrary input-derived one.
TransportAddress any_relayed(const std::uint8_t* p, std::size_t n) {
    if (!sessions.empty()) {
        auto it = std::next(sessions.begin(), p[0 % n] % sessions.size());
        if (it->second.relayed != TransportAddress{}) return it->second.relayed;
    }
    return relay_addr(p, n);
}
TransportAddress any_peer(const std::uint8_t* p, std::size_t n) {
    if (!sessions.empty()) {
        auto it = std::next(sessions.begin(), p[1 % n] % sessions.size());
        if (it->second.peer != TransportAddress{}) return it->second.peer;
    }
    return peer_addr(p, n);
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 2) return 0;
    const std::uint8_t op = data[0];
    const std::uint8_t* payload = data + 1;
    const std::size_t n = size - 1;

    Bytes bytes(n);
    for (std::size_t i = 0; i < n; ++i) bytes[i] = std::byte{payload[i]};

    // A tight quota so the multi-session pool can actually reach 486.
    static bool quota_set = false;
    if (!quota_set) {
        quota_set = true;
        server.set_allocation_quota(8);
    }

    switch (op & 7u) {
        case 0:
            // Raw datagram as a client request (hostile bytes through
            // decode, the 420 scan and authentication).
            (void)server.handle_read({client_addr(payload, n), std::move(bytes)});
            break;
        case 1: {
            // Relay-bound callback: half the time with the harvested
            // operation token (the correlated-completion path), half with
            // an arbitrary token (the stale/uncorrelated rejection).
            TurnServerEvent ev{};
            ev.kind = TurnServerEvent::Kind::RelaySocketBound;
            ev.client = client_addr(payload, n);
            ev.relayed = relay_addr(payload, n);
            Session& s = touch(ev.client);
            ev.operation = (payload[4 % n] & 1u) && s.token != 0
                               ? s.token
                               : static_cast<std::uint32_t>(payload[4 % n]);
            (void)server.handle_event(ev);
            break;
        }
        case 2: {
            TurnServerEvent ev{};
            ev.kind = TurnServerEvent::Kind::RelaySocketError;
            ev.client = client_addr(payload, n);
            Session& s = touch(ev.client);
            ev.operation = (payload[2 % n] & 1u) && s.token != 0
                               ? s.token
                               : static_cast<std::uint32_t>(payload[2 % n]);
            (void)server.handle_event(ev);
            break;
        }
        case 3: {
            TurnServerEvent ev{};
            ev.kind = TurnServerEvent::Kind::PeerDatagram;
            ev.relayed = any_relayed(payload, n);
            ev.peer = any_peer(payload, n);
            ev.data = std::move(bytes);
            (void)server.handle_event(ev);
            break;
        }
        case 4: {
            std::uint64_t ms = 0;
            for (std::size_t i = 0; i < 8 && i < n; ++i) ms = (ms << 8) | payload[i];
            ms %= 100'000;
            server.set_now(server.now() + std::chrono::milliseconds(ms));
            // Half the jumps drive the timer sweep; half only move the
            // clock. The clock-only mode leaves allocations
            // expired-but-unswept, which is exactly the state the use-time
            // gates exist for -- driving handle_timeout() on every jump
            // made that branch unreachable (v0.7.0 review item 11).
            if ((payload[8 % n] & 1u) == 0) (void)server.handle_timeout(server.now());
            break;
        }
        case 5: {
            // Peer ICMP relay path.
            TurnServerEvent ev{};
            ev.kind = TurnServerEvent::Kind::PeerIcmp;
            ev.relayed = any_relayed(payload, n);
            ev.peer = any_peer(payload, n);
            (void)server.handle_event(ev);
            break;
        }
        case 6:
            // Raw ChannelData from a client (valid channel numbers come
            // from the dance's ChannelBind; these bytes are arbitrary).
            (void)server.handle_read({client_addr(payload, n), std::move(bytes)});
            break;
        case 7:
            advance_session(client_addr(payload, n), payload, n);
            break;
    }

    harvest();
    srv_use_time_retirements = server.use_time_retirement_count();
    return 0;
}
