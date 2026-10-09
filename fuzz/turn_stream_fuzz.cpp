#include <cstddef>
#include <cstdint>

#include "byoio/turn/codec.hpp"
#include "byoio/turn/stream.hpp"
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    byoio::turn::StreamDecoder decoder;
    auto deliver =
        [](byoio::core::ByteSpan bytes) -> byoio::core::result<void, byoio::core::Error> {
        if (std::to_integer<unsigned>(bytes[0]) >= 0x40)
            (void)byoio::turn::decode_channel_data(bytes);
        else
            (void)byoio::turn::decode(bytes);
        return {};
    };
    if (size) {
        const auto chunk = 1u + (data[0] % 64u);
        for (std::size_t pos = 0; pos < size; pos += chunk) {
            const auto n = std::min<std::size_t>(chunk, size - pos);
            auto r = decoder.feed({reinterpret_cast<const std::byte*>(data + pos), n}, deliver);
            if (!r) break;
        }
    }
    (void)decoder.finish();
    return 0;
}
