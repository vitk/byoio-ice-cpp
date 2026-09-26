// byoio::core — error model.
//
// A single `Error` value flows through every result<T, Error>.  Default
// constructed Error{} denotes success (category == Ok).  Categories map to
// std::error_code so transport adapters can surface failures uniformly.
#pragma once

#include <cstdint>
#include <iterator>
#include <optional>
#include <string>
#include <system_error>

namespace byoio::core {

enum class ErrorCategory : uint8_t {
    Ok = 0,
    Parse,
    Auth,
    Transaction,
    Turn,
    Crypto,
    Buffer,
    Invalid,
};

struct Error {
    ErrorCategory category{ErrorCategory::Ok};
    uint32_t code{0};
    std::optional<std::string> message{};

    Error() = default;
    Error(ErrorCategory c, uint32_t code, std::optional<std::string> msg = {})
        : category(c), code(code), message(std::move(msg)) {}

    bool ok() const noexcept { return category == ErrorCategory::Ok; }
    explicit operator bool() const noexcept { return ok(); }
};

inline const std::error_category& byoio_error_category() noexcept {
    static const struct : std::error_category {
        const char* name() const noexcept override { return "byoio.core"; }
        std::string message(int ev) const override {
            const auto cat = static_cast<ErrorCategory>(static_cast<uint16_t>(ev >> 16));
            const auto code = static_cast<uint16_t>(ev);
            const char* names[] = {"ok",   "parse",  "auth",   "transaction",
                                   "turn", "crypto", "buffer", "invalid"};
            const auto idx = static_cast<std::size_t>(cat);
            const char* n = idx < std::size(names) ? names[idx] : "?";
            return std::string("byoio.") + n + ":" + std::to_string(code);
        }
    } instance;
    return instance;
}

inline std::error_code make_error_code(const Error& e) noexcept {
    const int ev = (static_cast<int>(static_cast<uint16_t>(e.category)) << 16) |
                   static_cast<int>(static_cast<uint16_t>(e.code));
    return std::error_code{ev, byoio_error_category()};
}

}  // namespace byoio::core
