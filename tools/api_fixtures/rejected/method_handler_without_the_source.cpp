// rejected because: `static assertion failed`
// A method handler is given the request and where it came from, and answers
// a message or nothing. This one is not told the source.
#include <optional>

#include "byoio/stun/server.hpp"

class BlindHandler {
public:
    std::optional<byoio::stun::StunMessage> handle(const byoio::stun::StunMessage& request);
};
static_assert(byoio::stun::MethodHandler<BlindHandler>);
