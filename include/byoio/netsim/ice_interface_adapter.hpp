// byoio::netsim — bridges a netsim interface enumerator to
// byoio::ice::InterfaceEnumerator.
//
// network.hpp/nat.hpp/socket.hpp/time.hpp deliberately depend only on
// byoio::core (see network.hpp's file comment), so the simulator stays usable
// without pulling in any protocol layer. This header is the one deliberate
// exception to that rule, and exists purely so test/application code that
// *wants* to drive a real byoio::ice::CandidateGatherer against a
// SimInterfaceEnumerator can do so.
//
// Without this adapter, that doesn't work even though it looks like it
// should: SimInterfaceEnumerator::enumerate() returns
// result<vector<netsim::InterfaceAddress>, Error>, which has the same shape
// as but is a *distinct type* from result<vector<ice::InterfaceAddress>,
// Error> -- and byoio::ice::InterfaceEnumerator is a concept that checks
// std::same_as on the return type, so it rejects SimInterfaceEnumerator
// outright at compile time despite the structural match.
//
// Nothing in network.hpp/nat.hpp/socket.hpp/time.hpp includes this header,
// and the byoio_netsim CMake target's link libraries remain byoio::core-only;
// only code that explicitly includes this file (and separately links
// byoio::ice) takes on the byoio::ice dependency.
#pragma once

#include <utility>
#include <vector>

#include "byoio/core/error.hpp"
#include "byoio/core/result.hpp"
#include "byoio/ice/gather.hpp"
#include "byoio/netsim/socket.hpp"

namespace byoio::netsim {

// Wraps any netsim-shaped interface enumerator (SimInterfaceEnumerator, or
// anything else exposing `enumerate() -> result<vector<netsim::InterfaceAddress>,
// Error>`) and converts its result to byoio::ice::InterfaceAddress, so the
// wrapper genuinely satisfies byoio::ice::InterfaceEnumerator rather than
// merely resembling it.
template <class Inner>
class IceInterfaceEnumeratorAdapter {
public:
    explicit IceInterfaceEnumeratorAdapter(Inner inner) : inner_(std::move(inner)) {}

    [[nodiscard]] byoio::core::result<std::vector<byoio::ice::InterfaceAddress>, byoio::core::Error>
    enumerate() {
        auto r = inner_.enumerate();
        if (!r) return r.error();
        std::vector<byoio::ice::InterfaceAddress> out;
        out.reserve(r.value().size());
        for (const auto& ia : r.value()) out.push_back(byoio::ice::InterfaceAddress{ia.address});
        return out;
    }

private:
    Inner inner_;
};

static_assert(
    byoio::ice::InterfaceEnumerator<IceInterfaceEnumeratorAdapter<SimInterfaceEnumerator>>);

}  // namespace byoio::netsim
