# Tests

All 25 unit/integration suites in this directory, built with
[doctest](https://github.com/doctest/doctest) (vendored under
`third_party/`). None of them touch a real socket or real wall-clock time --
the sans-IO design means every protocol object is driven entirely by canned
datagrams and a manually-advanced clock, so the suites are fast and fully
deterministic.

## Testing philosophy

- **No sockets.** Every `Protocol` object's `handle_read()` is fed canned
  bytes directly; there's nothing to mock because there's no I/O to mock.
- **No real time.** `handle_timeout(now)` is driven with a manually
  advanced `TimePoint` (`byoio::core::FakeClock`, or each protocol class's
  own injectable `static TimePoint& now()` for the handful of classes that
  predate `FakeClock`), so a multi-minute timer (TURN allocation refresh,
  NAT binding expiry, ...) takes milliseconds of real test time to exercise.
- **One executable per concern.** Each `add_executable()` in
  `CMakeLists.txt` is its own ctest entry, so a failure immediately
  identifies which layer broke without needing to filter a monolithic test
  binary's output.

## Running

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

See the root [`README.md`](../README.md)'s "Build" section for the
sanitizer (`-DBYOIO_SANITIZERS=ON`) and coverage (`-DBYOIO_COVERAGE=ON`)
build variants this project's own convention runs before considering a
change done.

## Test suites

| Test file | Module README | Covers | Milestone |
| --- | --- | --- | --- |
| `core_tests.cpp` | [`core`](../include/byoio/core/README.md) | `result`/`Error`/`Cursor`/`Writer`/`TransportAddress` round-trips | M0 |
| `crypto_tests.cpp` | [`crypto`](../include/byoio/crypto/README.md) | HMAC-SHA1/SHA256, SHA-256, MD5, CRC-32 vs. known-answer vectors | M0 |
| `stun_tests.cpp` | [`stun`](../include/byoio/stun/README.md) | Message/attribute codec round-trips, RFC 5769 + RFC 8489 App. B.1 vectors | M1 |
| `stun_client_tests.cpp` | [`stun`](../include/byoio/stun/README.md) | `StunClientTransaction`: success, 401/438 reauth, 300 alternate, timeout | M2 |
| `stun_server_tests.cpp` | [`stun`](../include/byoio/stun/README.md) | `StunServerAgent`: Binding handling, retransmission idempotency, errors | M2 |
| `stun_uri_tests.cpp` | [`stun`](../include/byoio/stun/README.md) | `parse_stun_uri()`, `StunDiscovery` with a fake `DnsResolver` | M2.5 |
| `turn_tests.cpp` | [`turn`](../include/byoio/turn/README.md) | TURN message/attribute codec, ChannelData framing | M3-prereq |
| `turn_client_tests.cpp` | [`turn`](../include/byoio/turn/README.md) | `TurnClient`: Allocate/Refresh/Delete/CreatePermission/ChannelBind/Send/Data, timers | M3 |
| `turn_server_tests.cpp` | [`turn`](../include/byoio/turn/README.md) | `TurnServerAgent`: deferred relay bind, all error codes, relay/expiry | M4 |
| `ice_candidate_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | Candidate priority/foundation math, pairing/pruning | M6 |
| `ice_check_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | Connectivity-check message build/parse, role-conflict resolution | M7 |
| `ice_check_transaction_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | `CheckClientTransaction`: success, role conflict, retransmission, timeout | M7 |
| `ice_checklist_scheduler_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | `Checklist`: frozen algorithm, triggered checks, unfreezing, state | M8 |
| `ice_agent_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | Full two-`IceAgent` convergence, role conflict, trickle, ICE-lite, consent, restart | M8-M10 |
| `ice_sdp_candidate_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | SDP candidate-attribute parse/format round-trips, mDNS `.local` support | M9a |
| `ice_gather_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | `CandidateGatherer`: host/srflx/relay sourcing, mDNS name assignment | M11a-c |
| `ice_mdns_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | `generate_mdns_name(RNG&)`/`generate_mdns_name(const CP&)`/`has_mdns_suffix()` | M11c |
| `netsim_network_tests.cpp` | [`netsim`](../include/byoio/netsim/README.md) | `SimNetwork` fabric: delivery, impairment, virtual clock, routing | M12a |
| `netsim_nat_tests.cpp` | [`netsim`](../include/byoio/netsim/README.md) | `NatBox`: every RFC 4787 axis, presets, hairpinning, double-NAT chains | M12b |
| `netsim_stun_tests.cpp` | [`netsim`](../include/byoio/netsim/README.md) | Real `StunClientTransaction`/`StunServerAgent` over `SimNetwork` | M12c |
| `netsim_turn_tests.cpp` | [`netsim`](../include/byoio/netsim/README.md) | Real `TurnClient`/`TurnServerAgent` over `SimNetwork` | M12c |
| `ice_nat_sim_tests.cpp` | [`ice`](../include/byoio/ice/README.md) / [`netsim`](../include/byoio/netsim/README.md) | Full `CandidateGatherer` + `IceAgent` over the simulated NAT-traversal scenario matrix | M12d |

With `-DBYOIO_BUILD_EXAMPLES=ON`, the build additionally registers the
integration tests under `examples/` -- see
[`examples/README.md`](../examples/README.md) for those.
