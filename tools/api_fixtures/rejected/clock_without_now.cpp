// rejected because: `static assertion failed`
// A clock answers now(); one that cannot is no Clock.
#include <chrono>

#include "byoio/core/clock.hpp"

struct NoNow {
    using duration = std::chrono::seconds;
    using time_point = std::chrono::time_point<NoNow>;
};
static_assert(byoio::core::Clock<NoNow>);
