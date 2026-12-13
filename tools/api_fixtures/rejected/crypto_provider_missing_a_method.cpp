// rejected because: `static assertion failed`
// include/byoio/crypto/README.md, and the README's "Choosing a crypto backend":
// a custom provider must define all six methods. This one has no crc32.
#include <array>
#include <cstddef>
#include <cstdint>

#include "byoio/crypto/crypto_provider.hpp"

class NoCrc {
public:
    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan key, byoio::core::ByteSpan msg) const;
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan key,
                                          byoio::core::ByteSpan msg) const;
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan msg) const;
    std::array<std::byte, 16> md5(byoio::core::ByteSpan msg) const;
    void random_bytes(byoio::core::MutByteSpan out) const;
};
static_assert(byoio::crypto::CryptoProvider<NoCrc>);
