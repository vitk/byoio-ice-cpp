// rejected because: `random_bytes`
// byoio/ice/mdns.hpp: generate_mdns_name() draws a name from a uniform random
// bit generator or from a provider's random_bytes. A counter is neither: the
// generator's overload is constrained away from it, and the provider's is the
// one left, which asks it for random_bytes.
#include "byoio/ice/mdns.hpp"

class Counter {
public:
    unsigned next() noexcept { return count_++; }
    unsigned count_ = 0;
};

void name_of(Counter& counter) {
    const auto name = byoio::ice::generate_mdns_name(counter);
    (void)name;
}
