// byoio::crypto — NullCrypto: deterministic, dependency-free CryptoProvider for
// unit tests.  Returns all-zero MACs/digests and zero CRC.  All-zero MACs make
// MESSAGE-INTEGRITY checks trivially pass on both sides, which is useful when
// testing state-machine logic without real cryptography.
//
// random_bytes is the ONE deliberate exception to "all zeros": it returns a
// deterministic, strictly increasing sequence. All-zero would make every
// transaction ID identical, and the protocol layers key pending requests and
// retransmission caches by transaction ID -- so a 401-challenge reissue would
// be indistinguishable from the original request (measured: 51 of 66 TURN
// client tests fail with all-zero IDs). The sequence is NOT random and NOT
// secure; it makes test runs reproducible instead.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "byoio/core/bytes.hpp"
#include "byoio/crypto/crypto_provider.hpp"

namespace byoio::crypto {

class NullCrypto {
public:
    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan,
                                        byoio::core::ByteSpan) const noexcept {
        return {};
    }
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan,
                                          byoio::core::ByteSpan) const noexcept {
        return {};
    }
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan) const noexcept { return {}; }
    std::array<std::byte, 16> md5(byoio::core::ByteSpan) const noexcept { return {}; }
    std::uint32_t crc32(byoio::core::ByteSpan) const noexcept { return 0; }

    void random_bytes(byoio::core::MutByteSpan out) const noexcept {
        // Shared across ALL NullCrypto instances (and the per-suite test
        // stubs, which use the same scheme): two independently created
        // machines must still draw distinct ids, or a client's request
        // collides with a server-side cache entry keyed by (address, id).
        // Monotonic counter, little-endian, repeating every 8 bytes.
        static std::uint64_t seq = 0;
        const auto v = ++seq;
        for (std::size_t i = 0; i < out.size(); ++i) {
            out[i] = static_cast<std::byte>((v >> (8u * (i % 8u))) & 0xFFu);
        }
    }
};

static_assert(CryptoProvider<NullCrypto>);

}  // namespace byoio::crypto
