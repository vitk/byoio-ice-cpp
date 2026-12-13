// rejected because: `static assertion failed`
// include/byoio/crypto/README.md: a provider whose methods are not const fails
// the concept's static_assert. Five of the six are const here; random_bytes is
// not, as a provider written before v0.15.0 had it.
#include <array>
#include <cstddef>
#include <cstdint>

#include "byoio/crypto/crypto_provider.hpp"

class NotConst {
public:
    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan key, byoio::core::ByteSpan msg) const;
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan key,
                                          byoio::core::ByteSpan msg) const;
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan msg) const;
    std::array<std::byte, 16> md5(byoio::core::ByteSpan msg) const;
    std::uint32_t crc32(byoio::core::ByteSpan msg) const;
    void random_bytes(byoio::core::MutByteSpan out);
};
static_assert(byoio::crypto::CryptoProvider<NotConst>);
