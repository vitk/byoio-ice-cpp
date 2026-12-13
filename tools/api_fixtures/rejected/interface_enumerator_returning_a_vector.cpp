// rejected because: `static assertion failed`
// An interface enumerator answers a result, an empty one for no interfaces:
// a bare vector is not what the concept asks for.
#include <vector>

#include "byoio/ice/gather.hpp"

class BareList {
public:
    std::vector<byoio::ice::InterfaceAddress> enumerate();
};
static_assert(byoio::ice::InterfaceEnumerator<BareList>);
