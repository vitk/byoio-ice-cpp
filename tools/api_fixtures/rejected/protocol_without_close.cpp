// rejected because: `static assertion failed`
// Every sans-IO machine can be closed: the Protocol concept asks for close(),
// and a machine without it is not one.
#include <chrono>
#include <optional>

#include "byoio/core/clock.hpp"
#include "byoio/core/concepts.hpp"

class NoClose {
public:
    using rout_type = int;
    using wout_type = int;
    using eout_type = int;
    using error_type = byoio::core::Error;
    using time_type = byoio::core::FakeClock::time_point;
    byoio::core::result<void, error_type> handle_read(int);
    byoio::core::result<void, error_type> handle_write(int);
    byoio::core::result<void, error_type> handle_event(int);
    byoio::core::result<void, error_type> handle_timeout(time_type);
    std::optional<rout_type> poll_read();
    std::optional<wout_type> poll_write();
    std::optional<eout_type> poll_event();
    std::optional<time_type> poll_timeout();
};
static_assert(byoio::core::Protocol<NoClose, int, int, int>);
