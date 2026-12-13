// rejected because: `static assertion failed`
// Registering a name can fail, and the adapter is told: the answer is a result.
#include <string>

#include "byoio/ice/mdns.hpp"

class SilentRegistrar {
public:
    void register_name(const std::string& name, const byoio::core::TransportAddress& address);
};
static_assert(byoio::ice::MdnsRegistrar<SilentRegistrar>);
