// rejected because: `static assertion failed`
// The discovery machine hands the resolver the URI it parsed, not the string
// it parsed it from.
#include <string>
#include <vector>

#include "byoio/stun/uri.hpp"

class FromText {
public:
    byoio::core::result<std::vector<byoio::core::TransportAddress>, byoio::core::Error> resolve(
        const std::string& uri);
};
static_assert(byoio::stun::DnsResolver<FromText>);
