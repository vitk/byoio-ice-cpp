#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "byoio/core/bytes.hpp"
#include "byoio/core/transport_address.hpp"
#include "byoio/crypto/null_crypto.hpp"
#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/stun/attr.hpp"
#include "byoio/stun/auth.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/stun/integrity.hpp"
#include "byoio/stun/message.hpp"
#include "byoio/turn/attr.hpp"
#include "byoio/turn/codec.hpp"
#include "byoio/turn/server.hpp"
#include "doctest.h"
#include "turn_server_support.hpp"

using namespace byoio::core;
using namespace byoio::stun;
using namespace byoio::turn;

using namespace byoio::test;

TEST_SUITE("TurnServerAgent: Allocate") {
    TEST_CASE("Allocate success: relayed address + AllocateRelaySocket action") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA1};
        h.deliver(client, make_allocate(txn));

        const auto* a = find_action(h.actions, ServerAction::Kind::AllocateRelaySocket);
        REQUIRE(a != nullptr);
        CHECK(a->client == client);
        CHECK(a->family == kFamilyIpv4);

        // No response yet: the relay socket bind is pending.
        CHECK(!h.try_write().has_value());

        h.relay_bound(client, relayed);
        const auto out = h.drain_one();
        CHECK(out.to == client);
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.method == kMethodAllocate);
        CHECK(resp.cls == MsgClass::Success);
        CHECK(resp.txn_id == txn);
        CHECK(xor_relayed_of(resp) == relayed);
        CHECK(xor_mapped_of(resp) == client);  // srflx = client's 5-tuple addr
        CHECK(lifetime_of(resp) == 600);
    }

    TEST_CASE("Allocate 437 Allocation Mismatch on a second 5-tuple allocate") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xA2};
        h.deliver(client, make_allocate(txn));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 437);
    }

    TEST_CASE("Allocate 440 Address Family Not Supported (IPv6 requested)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA3};
        h.deliver(client, make_allocate(txn, kProtoUdp, kFamilyIpv6));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 440);
        CHECK(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) == nullptr);
    }

    TEST_CASE("Allocate 442 Unsupported Transport Protocol (TCP requested)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA4};
        h.deliver(client, make_allocate(txn, /*proto=*/6));  // 6 = TCP
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 442);
    }

    TEST_CASE("Allocate 486 Allocation Quota Reached") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent.set_allocation_quota(1);
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xA5};
        h.deliver(client2, make_allocate(txn));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 486);
    }

    // RFC 8656 §7.2 step 10: the allocation quota SHOULD be per username,
    // not global -- one heavy user must not 486-block everyone else.
    TEST_CASE("Allocate 486 quota is per username, not global") {
        using RealServer = TurnServerAgent<byoio::crypto::OpenSSLCrypto>;
        class PerUser : public CredentialPolicy {
        public:
            std::optional<Bytes> long_term_key(std::string_view user,
                                               std::string_view realm) const override {
                if (user != "alice" && user != "bob") return std::nullopt;
                return long_term_key_md5(user, realm,
                                         user == "alice" ? "alice-password" : "bob-password",
                                         byoio::crypto::OpenSSLCrypto{});
            }
        } creds;
        byoio::crypto::OpenSSLCrypto crypto;
        RealServer server{&creds};
        server.set_now(TimePoint{});
        server.set_allocation_quota(1);

        auto signed_allocate = [&](TransportAddress who, const std::string& user) {
            auto message =
                byoio::turn::decode(to_span(make_allocate(random_txn_id(test_id_crypto))));
            REQUIRE(message);
            message.value().attrs.push_back(shared_attr(kAttrUsername, AttrValue{TextAttr{user}}));
            message.value().attrs.push_back(
                shared_attr(kAttrRealm, AttrValue{TextAttr{"example.org"}}));
            message.value().attrs.push_back(
                shared_attr(kAttrNonce, AttrValue{TextAttr{issued_nonce(server, who)}}));
            auto bytes = unwrap(byoio::turn::encode(message.value()));
            const auto key = creds.long_term_key(user, "example.org");
            REQUIRE(key);
            REQUIRE(add_message_integrity(bytes, to_span(*key), crypto));
            return bytes;
        };
        auto allocate = [&](TransportAddress who, const std::string& user,
                            TransportAddress relayed_addr) {
            REQUIRE(server.handle_read({who, signed_allocate(who, user)}));
            auto action = server.poll_read();
            if (!action) {
                return error_code_of(decode_resp(to_span(server.poll_write()->bytes)));
            }
            REQUIRE(action->kind == ServerAction::Kind::AllocateRelaySocket);
            TurnServerEvent bound{};
            bound.kind = TurnServerEvent::Kind::RelaySocketBound;
            bound.client = who;
            bound.relayed = relayed_addr;
            bound.operation = action->operation;
            REQUIRE(server.handle_event(bound));
            auto out = server.poll_write();
            REQUIRE(out);
            const auto resp = decode_resp(to_span(out->bytes));
            return resp.cls == MsgClass::Success ? std::optional<std::uint16_t>{}
                                                 : error_code_of(resp);
        };

        // Quota 1: alice's allocation succeeds...
        const auto alice_code = allocate(client, "alice", relayed);
        CHECK_FALSE(alice_code.has_value());
        // ...and does NOT lock out bob (a global quota 486'd him here).
        const auto bob_relayed = TransportAddress::ipv4({198, 51, 100, 51}, 50001);
        const auto bob_code = allocate(client2, "bob", bob_relayed);
        CHECK_FALSE(bob_code.has_value());
        // But alice's own second allocation hits her per-user quota.
        const auto client3 = TransportAddress::ipv4({192, 0, 2, 3}, 32855);
        const auto alice2_code =
            allocate(client3, "alice", TransportAddress::ipv4({198, 51, 100, 52}, 50002));
        REQUIRE(alice2_code.has_value());
        CHECK(*alice2_code == 486);
    }

    TEST_CASE("Allocate 508 Insufficient Capacity on relay bind error") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xA6};
        h.deliver(client, make_allocate(txn));
        REQUIRE(find_action(h.actions, ServerAction::Kind::AllocateRelaySocket) != nullptr);

        h.relay_error(client);
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.cls == MsgClass::Error);
        CHECK(error_code_of(resp) == 508);
    }

    TEST_CASE("Allocate with IPv6 family succeeds when supported") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        h.agent.set_supports_ipv6(true);
        TxnId txn{};
        txn[0] = std::byte{0xA7};
        h.deliver(client, make_allocate(txn, kProtoUdp, kFamilyIpv6));
        const auto* a = find_action(h.actions, ServerAction::Kind::AllocateRelaySocket);
        REQUIRE(a != nullptr);
        CHECK(a->family == kFamilyIpv6);
    }
}

TEST_SUITE("TurnServerAgent: CreatePermission") {
    TEST_CASE("CreatePermission success installs permission + InstallPermission action") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(txn, peer));
        const auto* a = find_action(h.actions, ServerAction::Kind::InstallPermission);
        REQUIRE(a != nullptr);
        CHECK(a->client == client);
        CHECK(a->relayed == relayed);
        CHECK(a->peer == peer);

        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.method == kMethodCreatePermission);
        CHECK(resp.cls == MsgClass::Success);
    }

    TEST_CASE("CreatePermission 437 without an allocation") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xC2};
        h.deliver(client, make_create_permission(txn, peer));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 437);
    }

    TEST_CASE("CreatePermission 443 Peer Address Family Mismatch (IPv6 peer, IPv4 relay)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);  // relayed is IPv4

        TxnId txn{};
        txn[0] = std::byte{0xC3};
        h.deliver(client, make_create_permission(txn, peer6));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 443);
    }

    // RFC 8656 §10.2: a request MAY carry multiple XOR-PEER-ADDRESS
    // attributes and the server installs a permission for each.  Regression
    // test: the loop used to keep only the last peer's address.
    TEST_CASE("CreatePermission with multiple peers installs every permission") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);
        const TransportAddress peer2 = TransportAddress::ipv4({203, 0, 113, 6}, 4001);

        TxnId txn{};
        txn[0] = std::byte{0xC4};
        h.deliver(client, make_create_permission_multi(txn, {peer, peer2}));

        int installs = 0;
        bool got_peer = false, got_peer2 = false;
        for (const auto& a : h.actions) {
            if (a.kind != ServerAction::Kind::InstallPermission) continue;
            ++installs;
            CHECK(a.client == client);
            CHECK(a.relayed == relayed);
            got_peer |= a.peer == peer;
            got_peer2 |= a.peer == peer2;
        }
        CHECK(installs == 2);
        CHECK(got_peer);
        CHECK(got_peer2);

        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.method == kMethodCreatePermission);
        CHECK(resp.cls == MsgClass::Success);

        // Both permissions actually admit peer datagrams (the pre-fix bug
        // silently dropped traffic to all but the last peer).
        h.peer_datagram(relayed, peer, from_hex("01020304"));
        auto fwd1 = h.drain_one();
        CHECK(xor_peer_of(decode_resp(to_span(fwd1.bytes))) == peer);
        h.peer_datagram(relayed, peer2, from_hex("05060708"));
        auto fwd2 = h.drain_one();
        CHECK(xor_peer_of(decode_resp(to_span(fwd2.bytes))) == peer2);
    }

    TEST_CASE("CreatePermission with mixed families is rejected whole (443, nothing installed)") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);  // relayed is IPv4

        TxnId txn{};
        txn[0] = std::byte{0xC5};
        h.deliver(client, make_create_permission_multi(txn, {peer, peer6}));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 443);
        CHECK(find_action(h.actions, ServerAction::Kind::InstallPermission) == nullptr);
    }
}

TEST_SUITE("TurnServerAgent: ChannelBind") {
    TEST_CASE("ChannelBind success binds channel + BindChannel action") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xB1};
        h.deliver(client, make_channel_bind(txn, 0x4100, peer));
        const auto* a = find_action(h.actions, ServerAction::Kind::BindChannel);
        REQUIRE(a != nullptr);
        CHECK(a->channel == 0x4100);
        CHECK(a->peer == peer);

        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(resp.method == kMethodChannelBind);
        CHECK(resp.cls == MsgClass::Success);
    }

    TEST_CASE("ChannelBind 400 on a channel number below 0x4000") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0xB2};
        h.deliver(client, make_channel_bind(txn, 0x3000, peer));  // < 0x4000
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 400);
    }

    TEST_CASE("ChannelBind 437 without an allocation") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        TxnId txn{};
        txn[0] = std::byte{0xB3};
        h.deliver(client, make_channel_bind(txn, 0x4100, peer));
        const auto out = h.drain_one();
        const auto resp = decode_resp(to_span(out.bytes));
        CHECK(error_code_of(resp) == 437);
    }
}

TEST_SUITE("TurnServerAgent: client -> peer data") {
    TEST_CASE("Send indication with a permission emits SendToPeer") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        // Install a permission first (RFC 8656 §11.1).
        TxnId cp{};
        cp[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();
        h.actions.clear();

        TxnId txn{};
        txn[0] = std::byte{0x51};
        h.deliver(client, make_send_indication(txn, peer, from_hex("deadbeef")));
        const auto* a = find_action(h.actions, ServerAction::Kind::SendToPeer);
        REQUIRE(a != nullptr);
        CHECK(a->peer == peer);
        CHECK(a->data == from_hex("deadbeef"));
        // Indications get no response.
        CHECK(!h.try_write().has_value());
    }

    TEST_CASE("Send indication without a permission is silently discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId txn{};
        txn[0] = std::byte{0x52};
        h.deliver(client, make_send_indication(txn, peer, from_hex("deadbeef")));
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
        CHECK(!h.try_write().has_value());
    }

    // RFC 8489 §6.3.2: "If the indication contains unknown comprehension-required
    // attributes, the indication is discarded and processing ceases." One was
    // relayed, a permission standing.
    TEST_CASE(
        "Send indication with an unknown comprehension-required attribute is silently discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);
        h.deliver(client, make_create_permission(random_txn_id(test_id_crypto), peer));
        (void)h.drain_one();
        h.actions.clear();
        const auto txn = random_txn_id(test_id_crypto);
        const auto data = from_hex("deadbeef");
        // The indication with one more attribute of `type`, of one byte.
        const auto with_attr = [&](std::uint16_t type) {
            auto msg = unwrap(byoio::turn::decode(to_span(make_send_indication(txn, peer, data))));
            msg.attrs.push_back(
                {type, TurnAttrValue{byoio::stun::RawAttr{Bytes{std::byte{0x01}}}}});
            return unwrap(byoio::turn::encode(msg));
        };
        const auto relayed = [&] {
            return find_action(h.actions, ServerAction::Kind::SendToPeer) != nullptr;
        };

        // By itself the indication is relayed, and gets no answer.
        h.deliver(client, make_send_indication(txn, peer, data));
        REQUIRE(relayed());
        CHECK(!h.try_write().has_value());
        h.actions.clear();

        // With the attribute -- 0x7FFE, in the range every reader has to
        // understand and defined by nothing --: not relayed, and no answer.
        h.deliver(client, with_attr(0x7FFE));
        CHECK(h.actions.empty());
        CHECK(!h.try_write().has_value());

        // Nothing was latched: the indication by itself is relayed again.
        h.deliver(client, make_send_indication(txn, peer, data));
        REQUIRE(relayed());
        h.actions.clear();

        // An unknown comprehension-optional attribute (0xBEEF) is no reason to
        // discard one (§6.3).
        h.deliver(client, with_attr(0xBEEF));
        REQUIRE(relayed());
        h.actions.clear();
    }

    TEST_CASE("ChannelData from client maps channel to peer and emits SendToPeer") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId cb{};
        cb[0] = std::byte{0xB1};
        h.deliver(client, make_channel_bind(cb, 0x4100, peer));
        (void)h.drain_one();
        h.actions.clear();

        h.deliver(client, make_channel_data_msg(0x4100, from_hex("cafebabe")));
        const auto* a = find_action(h.actions, ServerAction::Kind::SendToPeer);
        REQUIRE(a != nullptr);
        CHECK(a->peer == peer);
        CHECK(a->data == from_hex("cafebabe"));
    }

    TEST_CASE("ChannelData on an unbound channel is silently discarded") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        h.deliver(client, make_channel_data_msg(0x4FFF, from_hex("0102")));
        CHECK(find_action(h.actions, ServerAction::Kind::SendToPeer) == nullptr);
    }
}

TEST_SUITE("TurnServerAgent: peer -> client data") {
    TEST_CASE("Peer datagram with a permission is forwarded as a Data indication") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId cp{};
        cp[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();

        h.peer_datagram(relayed, peer, from_hex("5254504f52545f"));
        const auto out = h.drain_one();
        CHECK(out.to == client);
        const auto ind = decode_resp(to_span(out.bytes));
        CHECK(ind.method == kMethodData);
        CHECK(ind.cls == MsgClass::Indication);
        CHECK(xor_peer_of(ind) == peer);
        CHECK(data_of(ind) == from_hex("5254504f52545f"));
    }

    TEST_CASE("Peer datagram with a bound channel is forwarded as ChannelData") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId cb{};
        cb[0] = std::byte{0xB1};
        h.deliver(client, make_channel_bind(cb, 0x4100, peer));
        (void)h.drain_one();

        h.peer_datagram(relayed, peer, from_hex("cafebabe"));
        const auto out = h.drain_one();
        CHECK(byoio::turn::is_channel_data(to_span(out.bytes)));
        auto cd = byoio::turn::decode_channel_data(to_span(out.bytes));
        REQUIRE(cd);
        CHECK(cd.value().channel == 0x4100);
        CHECK(cd.value().data == from_hex("cafebabe"));
    }

    // The transaction id of a server-originated Data indication comes from
    // the crypto provider, and a provider may throw there (OpenSSLCrypto
    // does when its generator fails). new_txn() was noexcept, so on this
    // path that exception terminated the process. It must reach the caller.
    TEST_CASE("A provider that fails while the server relays throws to the caller, not terminate") {
        TestAccess::set_now(TimePoint{});
        Harness<RandomFailsCrypto> h;
        complete_allocate(h, client, relayed);

        TxnId cp{};
        cp[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();

        struct Arm {  // the generator fails from here on, and only in this test
            bool was = random_fails;
            Arm() { random_fails = true; }
            ~Arm() { random_fails = was; }
        } arm;

        TurnServerEvent dg{};
        dg.kind = TurnServerEvent::Kind::PeerDatagram;
        dg.relayed = relayed;
        dg.peer = peer;
        dg.data = from_hex("5254504f52545f");
        CHECK_THROWS_AS(h.agent.handle_event(dg), std::runtime_error);

        // The ICMP path takes its transaction id from the same helper.
        TurnServerEvent ic{};
        ic.kind = TurnServerEvent::Kind::PeerIcmp;
        ic.relayed = relayed;
        ic.peer = peer;
        ic.icmp = Icmp{0x0B, 0x00, from_hex("001122334455")};
        CHECK_THROWS_AS(h.agent.handle_event(ic), std::runtime_error);

        // Neither reached the client.
        CHECK_FALSE(h.try_write().has_value());
    }

    TEST_CASE("Peer datagram without a permission/channel is silently dropped") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        h.peer_datagram(relayed, peer, from_hex("deadbeef"));
        CHECK(!h.try_write().has_value());
    }

    TEST_CASE("Peer ICMP with a permission is forwarded as a Data indication + ICMP attr") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId cp{};
        cp[0] = std::byte{0xC1};
        h.deliver(client, make_create_permission(cp, peer));
        (void)h.drain_one();

        Icmp icmp{0x0B, 0x00, from_hex("001122334455")};  // type=11 Time Exceeded
        h.peer_icmp(relayed, peer, icmp);
        const auto out = h.drain_one();
        CHECK(out.to == client);
        const auto ind = decode_resp(to_span(out.bytes));
        CHECK(ind.method == kMethodData);
        CHECK(ind.cls == MsgClass::Indication);
        CHECK(xor_peer_of(ind) == peer);
        const auto got = icmp_of(ind);
        REQUIRE(got.has_value());
        CHECK(got->type == 0x0B);
        CHECK(got->code == 0x00);
        CHECK(got->data == from_hex("001122334455"));
    }

    TEST_CASE("Peer ICMP with a bound channel is forwarded as a Data indication + ICMP attr") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        TxnId cb{};
        cb[0] = std::byte{0xB1};
        h.deliver(client, make_channel_bind(cb, 0x4100, peer));
        (void)h.drain_one();

        Icmp icmp{0x03, 0x01, from_hex("aabb")};  // type=3 Destination Unreachable
        h.peer_icmp(relayed, peer, icmp);
        const auto out = h.drain_one();
        CHECK(out.to == client);
        const auto ind = decode_resp(to_span(out.bytes));
        CHECK(ind.method == kMethodData);
        CHECK(ind.cls == MsgClass::Indication);
        CHECK(xor_peer_of(ind) == peer);
        const auto got = icmp_of(ind);
        REQUIRE(got.has_value());
        CHECK(got->type == 0x03);
        CHECK(got->code == 0x01);
    }

    TEST_CASE("Peer ICMP without a permission/channel is silently dropped") {
        TestAccess::set_now(TimePoint{});
        Harness h;
        complete_allocate(h, client, relayed);

        Icmp icmp{0x0B, 0x00, from_hex("0011")};
        h.peer_icmp(relayed, peer, icmp);
        CHECK(!h.try_write().has_value());
    }
}
