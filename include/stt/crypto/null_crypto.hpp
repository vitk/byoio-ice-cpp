// stt::crypto — NullCrypto: deterministic, dependency-free CryptoProvider for
// unit tests.  Returns all-zero MACs/digests and zero CRC.  All-zero MACs make
// MESSAGE-INTEGRITY checks trivially pass on both sides, which is useful when
// testing state-machine logic without real cryptography.
#pragma once

#include <array>
#include <cstdint>

#include "stt/core/bytes.hpp"
#include "stt/crypto/crypto_provider.hpp"

namespace stt::crypto {

class NullCrypto {
public:
    std::array<std::byte, 20> hmac_sha1(stt::core::ByteSpan, stt::core::ByteSpan) const noexcept {
        return {};
    }
    std::array<std::byte, 32> hmac_sha256(stt::core::ByteSpan, stt::core::ByteSpan) const noexcept {
        return {};
    }
    std::array<std::byte, 32> sha256(stt::core::ByteSpan) const noexcept { return {}; }
    std::array<std::byte, 16> md5(stt::core::ByteSpan) const noexcept { return {}; }
    std::uint32_t crc32(stt::core::ByteSpan) const noexcept { return 0; }
};

static_assert(CryptoProvider<NullCrypto>);

}  // namespace stt::crypto
