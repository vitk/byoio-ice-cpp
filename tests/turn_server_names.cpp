// The names a consumer can use with byoio/turn/server.hpp included alone.
//
// This translation unit includes that header and nothing else of the library,
// and names what it exports into byoio::turn. It holds no case: the build is
// the test. A `using` line that leaves the header breaks such a consumer's
// build, and nothing else in the default configuration notices, because the
// library itself names these through byoio::stun. That happened twice: 3070ee7
// took two out of byoio/turn/client.hpp, and tests/turn_client_names.cpp came
// of it; and M13 took three out of this header for dead code, which only the
// fuzz configuration refused to compile (fuzz/turn_server_stateful_fuzz.cpp
// names add_message_integrity unqualified) until this file came.
// A using-declaration names a set of overloads as well as one function, so
// it is how each is named here.
#include "byoio/turn/server.hpp"

namespace {

using byoio::turn::add_fingerprint;
using byoio::turn::add_message_integrity;
using byoio::turn::attr_comprehension_required;
using byoio::turn::AttrValue;
using byoio::turn::Bytes;
using byoio::turn::ByteSpan;
using byoio::turn::Clock;
using byoio::turn::CredentialPolicy;
using byoio::turn::Duration;
using byoio::turn::Error;
using byoio::turn::ErrorCategory;
using byoio::turn::ErrorCode;
using byoio::turn::kAttrErrorCode;
using byoio::turn::kAttrFingerprint;
using byoio::turn::kAttrMessageIntegrity;
using byoio::turn::kAttrMessageIntegritySha256;
using byoio::turn::kAttrNonce;
using byoio::turn::kAttrRealm;
using byoio::turn::kAttrUsername;
using byoio::turn::kAttrXorMappedAddress;
using byoio::turn::kMethodAllocate;
using byoio::turn::kMethodChannelBind;
using byoio::turn::kMethodCreatePermission;
using byoio::turn::kMethodData;
using byoio::turn::kMethodRefresh;
using byoio::turn::kMethodSend;
using byoio::turn::MsgClass;
using byoio::turn::result;
using byoio::turn::TextAttr;
using byoio::turn::TimePoint;
using byoio::turn::to_span;
using byoio::turn::TransportAddress;
using byoio::turn::TxnId;
using byoio::turn::verify_message_integrity;
using byoio::turn::verify_message_integrity_sha256;
using byoio::turn::XorMappedAddr;

}  // namespace
