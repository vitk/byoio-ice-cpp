// The argument contract of the STUN client and server examples, blocking and
// asynchronous alike: a port is digits only, 1 to 65535, and an address family
// is "4" or "6". Anything else is a std::invalid_argument whose message the
// example prints before it exits 1.
#pragma once

#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <string_view>

#include "byoio/core/transport_address.hpp"

namespace example_args {

inline std::uint16_t port(const char* text) {
    char* end = nullptr;
    const long value = std::strtol(text, &end, 10);
    if (end == text || *end != '\0' || value <= 0 || value > 65535)
        throw std::invalid_argument("invalid port");
    return static_cast<std::uint16_t>(value);
}

inline byoio::core::Family family(std::string_view text) {
    if (text == "4") return byoio::core::Family::IPv4;
    if (text == "6") return byoio::core::Family::IPv6;
    throw std::invalid_argument("family must be 4 or 6");
}

}  // namespace example_args
