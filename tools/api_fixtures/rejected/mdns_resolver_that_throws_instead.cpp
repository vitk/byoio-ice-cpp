// rejected because: `static assertion failed`
// Resolving a name can fail, and the application is told: the answer is a
// result, not an address or an exception.
#include <string>

#include "byoio/ice/mdns.hpp"

class ThrowingResolver {
public:
    byoio::core::TransportAddress resolve(const std::string& name);
};
static_assert(byoio::ice::MdnsResolver<ThrowingResolver>);
