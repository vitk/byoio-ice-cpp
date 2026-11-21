// Stateful fuzz target: drive one long-lived StunClientTransaction with
// arbitrary input bytes and timer jumps.
//
// The decoder fuzzers prove a single decode() never crashes; this target
// exercises the *client* surface where attacker-controlled bytes meet the
// shared response validator (fingerprint verification, §9.2.5 integrity
// re-authentication over hostile MACs), the retransmission state machine,
// and the challenge/re-issue path -- with a short-term credentialed
// transaction whose key the input can never legitimately know.
#include <chrono>
#include <cstddef>
#include <cstdint>

#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/stun/client.hpp"

using namespace byoio::stun;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // Byte 0 steers the operation; the rest is the datagram payload (a
    // timer jump's magnitude is also taken from the payload so jumps are
    // attacker-chosen).
    if (size < 2) return 0;
    const std::uint8_t op = data[0];
    const std::uint8_t* payload = data + 1;
    const std::size_t payload_size = size - 1;

    static RetxPolicy fast{.rto = std::chrono::milliseconds(1),
                           .max_retrans = 2,
                           .backoff_factor = 1.0,
                           .final_wait_multiplier = 1.0};
    static auto make_cmd = [] {
        StunClientCmd cmd;
        cmd.server = TransportAddress::ipv4({198, 51, 100, 1}, 3478);
        cmd.username = "alice";
        cmd.password = "secret";
        cmd.fingerprint = true;
        return cmd;
    };
    static StunClientTransaction<byoio::crypto::OpenSSLCrypto> txn{make_cmd(), fast};
    static bool started = false;
    if (!started) {
        started = true;
        StunClientTransaction<byoio::crypto::OpenSSLCrypto>::default_now() = TimePoint{};
        (void)txn.handle_write(make_cmd());
    }

    if (op & 1) {
        // Feed arbitrary bytes as a response datagram (claims to be from
        // the server; everything inside is hostile).
        Bytes bytes(payload_size);
        for (std::size_t i = 0; i < payload_size; ++i) {
            bytes[i] = std::byte{payload[i]};
        }
        (void)txn.handle_read(
            RawDatagram{TransportAddress::ipv4({198, 51, 100, 1}, 3478), std::move(bytes)});
    } else {
        // Timer jump: magnitude from the payload (bounded to keep the
        // virtual clock sane across iterations).
        std::uint64_t ms = 0;
        for (std::size_t i = 0; i < 8 && i < payload_size; ++i) {
            ms = (ms << 8) | payload[i];
        }
        ms %= 10'000;
        auto& now = StunClientTransaction<byoio::crypto::OpenSSLCrypto>::default_now();
        now += std::chrono::milliseconds(ms);
        (void)txn.handle_timeout(now);
    }

    // Drain everything; a terminal event ends one transaction and the next
    // iteration re-arms a fresh one (handle_write on the done transaction
    // would no-op, so reset explicitly).
    while (txn.poll_write()) {
    }
    while (txn.poll_event()) {
    }
    if (txn.done()) {
        txn.~StunClientTransaction<byoio::crypto::OpenSSLCrypto>();
        new (&txn) StunClientTransaction<byoio::crypto::OpenSSLCrypto>{make_cmd(), fast};
        (void)txn.handle_write(make_cmd());
    }
    return 0;
}
