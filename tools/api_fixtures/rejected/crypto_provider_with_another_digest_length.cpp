// rejected because: `static assertion failed`
// include/byoio/crypto/README.md: a signature mismatch is a compile error at
// the point of definition. Every method is here and const; md5 answers with
// 32 bytes where the concept asks for 16.
#include <array>
#include <cstddef>
#include <cstdint>

#include "byoio/crypto/crypto_provider.hpp"

class LongMd5 {
public:
    std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan key, byoio::core::ByteSpan msg) const;
    std::array<std::byte, 32> hmac_sha256(byoio::core::ByteSpan key,
                                          byoio::core::ByteSpan msg) const;
    std::array<std::byte, 32> sha256(byoio::core::ByteSpan msg) const;
    std::array<std::byte, 32> md5(byoio::core::ByteSpan msg) const;
    std::uint32_t crc32(byoio::core::ByteSpan msg) const;
    void random_bytes(byoio::core::MutByteSpan out) const;
};
static_assert(byoio::crypto::CryptoProvider<LongMd5>);
