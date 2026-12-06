// A consumer of byoio-ice-cpp: the headers its README names, built and run
// against the installed package. One object of every kind the README's
// `target_link_libraries` line links.
//
// It checks what it computes, and exits non-zero when an expectation fails: a
// program that only prints is not a check. BYOIO_CONSUMER_EXPECT overrides
// the HMAC sum it must see, so that release-check.sh can prove this exit
// status exists.
#include <cstdio>
#include <cstdlib>
#include <span>
#include <string>
#include <vector>

#include "byoio/crypto/openssl_crypto.hpp"
#include "byoio/ice/agent.hpp"
#include "byoio/stun/codec.hpp"
#include "byoio/turn/client.hpp"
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

    std::printf(
        "consumer: hmac-sha256 sum %u, stun request decodes: %s, "
        "agent timers armed: %s\n",
        sum, decoded ? "yes" : "no", agent.poll_timeout() ? "yes" : "no");
    if (failures != 0) {
        std::fprintf(stderr, "consumer: %d expectation(s) failed\n", failures);
        return 1;
    }
    return 0;
}
