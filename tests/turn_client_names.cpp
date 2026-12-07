// The names a consumer can use with byoio/turn/client.hpp included alone.
//
// This translation unit includes that header and nothing else of the library,
// and names what it exports into byoio::turn. It holds no case: the build is
// the test. A `using` line that leaves the header breaks such a consumer's
// build, and nothing else in the tree notices, because the library itself
// names these through byoio::stun. That happened once: 3070ee7 took two of
// the five for dead code, and a consumer lost byoio::turn::verify_message_integrity
// and byoio::turn::verify_message_integrity_sha256 until this file came.
// A using-declaration names a set of overloads as well as one function, so
// it is how each is named here.
#include "byoio/turn/client.hpp"

namespace {

using byoio::turn::kAttrUsername;
using byoio::turn::kAttrXorMappedAddress;
using byoio::turn::TextAttr;
using byoio::turn::verify_message_integrity;
using byoio::turn::verify_message_integrity_sha256;

}  // namespace
