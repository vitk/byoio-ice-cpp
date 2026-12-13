// rejected because: `static assertion failed`
// A machine with no set_now() is a machine whose clock an adapter cannot
// resync before an input: HasInstanceClock says so, and the generic loops
// then leave its clock alone.
#include <chrono>

#include "byoio/transport/blocking_udp.hpp"

class NoClock {
public:
    using time_type = byoio::stun::TimePoint;
};
static_assert(byoio::transport::HasInstanceClock<NoClock>);
