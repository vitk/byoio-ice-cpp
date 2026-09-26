// byoio::core — the sans-IO Protocol concept.
//
// Mirrors webrtc-rs/sansio's `Protocol<Rin, Win, Ein>` trait: a push/pull API
// where the implementation owns only in-memory state and the caller drives all
// I/O.  Associated types are exposed as nested aliases; handle_*/close return
// result<void, error_type>, poll_* return std::optional<...>.
#pragma once

#include <concepts>
#include <optional>
#include <type_traits>

#include "byoio/core/result.hpp"

namespace byoio::core {

template <class P, class Rin, class Win, class Ein>
concept Protocol = requires {
    typename P::rout_type;
    typename P::wout_type;
    typename P::eout_type;
    typename P::error_type;
    typename P::time_type;
} && requires(P& p, Rin rin, Win win, Ein ein, typename P::time_type now) {
    { p.handle_read(rin) } -> std::same_as<result<void, typename P::error_type>>;
    { p.handle_write(win) } -> std::same_as<result<void, typename P::error_type>>;
    { p.handle_event(ein) } -> std::same_as<result<void, typename P::error_type>>;
    { p.handle_timeout(now) } -> std::same_as<result<void, typename P::error_type>>;
    { p.poll_read() } -> std::same_as<std::optional<typename P::rout_type>>;
    { p.poll_write() } -> std::same_as<std::optional<typename P::wout_type>>;
    { p.poll_event() } -> std::same_as<std::optional<typename P::eout_type>>;
    { p.poll_timeout() } -> std::same_as<std::optional<typename P::time_type>>;
    { p.close() } -> std::same_as<result<void, typename P::error_type>>;
};

}  // namespace byoio::core
