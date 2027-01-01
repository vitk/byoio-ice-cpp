# Tests

All 26 unit/integration suites in this directory are built with
[doctest](https://github.com/doctest/doctest) (vendored under
`third_party/`). None of them touch a real socket or real wall-clock time --
the sans-IO design means every protocol object is driven entirely by canned
datagrams and a manually-advanced clock, so the suites are fast and fully
deterministic. A 27th, `asio_turn_stream_tests.cpp`, is built only with
`-DBYOIO_BUILD_ASIO_TESTS=ON` and is the exception: it drives TURN over real
loopback TCP and TLS sockets. A 28th, `turn_client_interleave_tests.cpp`, is
built only with `-DBYOIO_BUILD_INTERLEAVE_TESTS=ON`: one case that explores
every sequence three events deep in a Debug build and four deep where
`NDEBUG` is defined, on a datagram transport and on a reliable one, which CI
leaves off for its time.

## Testing philosophy

- **No sockets.** Every `Protocol` object's `handle_read()` is fed canned
  bytes directly; there's nothing to mock because there's no I/O to mock.
- **No real time.** `handle_timeout(now)` is driven with a manually
  advanced `TimePoint`. Each protocol object keeps its clock as a value that
  the test sets through the object's own `set_now(t)` (`byoio::core::FakeClock`
  is the same idea for the generic `Clock` concept), so a multi-minute timer (TURN allocation refresh,
  NAT binding expiry, ...) takes milliseconds of real test time to exercise.
- **One executable per concern.** Each `add_executable()` in
  `CMakeLists.txt` is its own ctest entry, so a failure immediately
  identifies which layer broke without needing to filter a monolithic test
  binary's output. Three of them are built from several files (below).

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
| `stun_tests.cpp` | [`stun`](../include/byoio/stun/README.md) | Message/attribute codec round-trips, RFC 5769 + RFC 8489 App. B.1 vectors; which attributes count as understood and which of a message's are unknown comprehension-required (`is_understood_attr()`, `unknown_comprehension_required()`, RFC 8489 §6.3, §9); an address attribute of a family no decoder reads left out of a response and failing a request, by `decode()` and by `turn::decode()` (§6.3.3) | M1 |
| `stun_client_tests.cpp` | [`stun`](../include/byoio/stun/README.md) | `StunClientTransaction`: success, 401/438 reauth, 300 alternate, timeout; response validation, an unsigned 400 discarded under long-term credentials and the transaction ended in a timeout, and a 438 carrying another realm retried under it with the key derived from that realm (RFC 8489 §9.2.5); a success or an error response carrying an unknown comprehension-required attribute discarded, and the transaction failing at give-up by a timeout (RFC 8489 §6.3.3, §6.3.4); a success whose mapped address names a family no decoder reads ending the transaction at once with an `Error` that says so, and a 300 naming such an alternate server reported with no alternate (RFC 8489 §6.3.3); a response that does not decode dropped, and the transaction failing at give-up by a timeout | M2 |
| `stun_server_tests.cpp` | [`stun`](../include/byoio/stun/README.md) | `StunServerAgent`: Binding handling, retransmission idempotency, errors | M2 |
| `stun_auth_tests.cpp` | [`stun`](../include/byoio/stun/README.md) | Password-algorithm negotiation (RFC 8489 §9.2): the helpers in `stun/auth.hpp`, the nonce cookie, the STUN server's side and the STUN client's, and a client against a server | M13 |
| `stun_uri_tests.cpp` | [`stun`](../include/byoio/stun/README.md) | `parse_stun_uri()`, `StunDiscovery` with a fake `DnsResolver` | M2.5 |
| `turn_tests.cpp` | [`turn`](../include/byoio/turn/README.md) | TURN message/attribute codec, ChannelData framing | M3-prereq |
| `turn_client_tests.cpp` (+8 files) | [`turn`](../include/byoio/turn/README.md) | `TurnClient`: Allocate/Refresh/Delete/CreatePermission/ChannelBind/Send/Data, timers, an even relayed port asked for; and what it lets in from the server, a Data indication and a ChannelData, delivered under a live permission and then only, the indication said as what it carries; a response carrying an unknown comprehension-required attribute discarded, on UDP and on a reliable transport (RFC 8489 §6.3.3, §6.3.4); a Data indication carrying one not let in (RFC 8489 §6.3.2) | M3 |
| `turn_client_interleave_tests.cpp` | [`turn`](../include/byoio/turn/README.md) | `TurnClient` under every interleaving: each set of a Refresh, a CreatePermission, a ChannelBind and a Delete in flight together, every sequence of answers, ticks and a failed connection -- three events deep in a Debug build, four where `NDEBUG` is defined, on a datagram transport and on a reliable one -- held against fifteen invariants, peer data let in after each event and after the end among them, and three Data indications by what they carry, with floors on what a run explored, delivered and let in; `tools/turn_interleave_control.py` proves it fails on a broken client | — |
| `turn_server_tests.cpp` (+6 files) | [`turn`](../include/byoio/turn/README.md) | `TurnServerAgent`: deferred relay bind, a relay socket on an even port, all error codes, relay/expiry; a Send indication carrying an unknown comprehension-required attribute not relayed (RFC 8489 §6.3.2) | M4 |
| `ice_candidate_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | Candidate priority/foundation math, pairing/pruning | M6 |
| `ice_check_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | Connectivity-check message build/parse, role-conflict resolution | M7 |
| `ice_check_transaction_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | `CheckClientTransaction`: success, role conflict, retransmission, timeout; an unsigned 400 under short-term credentials is no discard, and the violation is reported (RFC 8489 §9.1.4); a response carrying an unknown comprehension-required attribute discarded (RFC 8489 §6.3.3, §6.3.4); a success whose mapped address names a family no decoder reads succeeding with no address (RFC 8489 §6.3.3) | M7 |
| `ice_checklist_scheduler_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | `Checklist`: frozen algorithm, triggered checks, unfreezing, state | M8 |
| `ice_agent_tests.cpp` (+4 files) | [`ice`](../include/byoio/ice/README.md) | Full two-`IceAgent` convergence, role conflict, trickle, ICE-lite (one pair per component, and both-lite with several), consent, restart | M8-M10 |
| `ice_sdp_candidate_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | SDP candidate-attribute parse/format round-trips, mDNS `.local` support | M9a |
| `ice_gather_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | `CandidateGatherer`: host/srflx/relay sourcing, mDNS name assignment | M11a-c |
| `ice_mdns_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | `generate_mdns_name(RNG&)`/`generate_mdns_name(const CP&)`/`has_mdns_suffix()` | M11c |
| `netsim_network_tests.cpp` | [`netsim`](../include/byoio/netsim/README.md) | `SimNetwork` fabric: delivery, impairment, virtual clock, routing, address allocation | M12a |
| `netsim_nat_tests.cpp` | [`netsim`](../include/byoio/netsim/README.md) | `NatBox`: every RFC 4787 axis, presets, hairpinning, double-NAT chains | M12b |
| `netsim_stun_tests.cpp` | [`netsim`](../include/byoio/netsim/README.md) | Real `StunClientTransaction`/`StunServerAgent` over `SimNetwork` | M12c |
| `netsim_turn_tests.cpp` | [`netsim`](../include/byoio/netsim/README.md) | Real `TurnClient`/`TurnServerAgent` over `SimNetwork`; the client asking that server for an even relayed port; an ICMP handed to the server for the relayed address, said by the client as the peer's | M12c |
| `ice_nat_sim_tests.cpp` | [`ice`](../include/byoio/ice/README.md) / [`netsim`](../include/byoio/netsim/README.md) | Full `CandidateGatherer` + `IceAgent` over the simulated NAT-traversal scenario matrix | M12d |
| `ice_relay_bridge_tests.cpp` | [`ice`](../include/byoio/ice/README.md) | `RelayBridge`: non-relay passthrough, relay-local datagrams to `SendTo` or ChannelData, `DataFromPeer` to an agent inbound datagram, a `PeerIcmp` event to nothing | — |
| `netsim_stream_tests.cpp` | [`netsim`](../include/byoio/netsim/README.md) | `SimStreamNetwork`/`SimStreamSocket`: backpressure, half close, connect refusal; a reliable `TurnClient` over them; `turn::StreamDecoder` framing | — |
| `netsim_turn_stream_tests.cpp` | [`turn`](../include/byoio/turn/README.md) | `TurnClient` + `TurnServerAgent` over the simulated TCP stream, plain and TLS (`TlsStream` trust and hostname checks) | — |

The "(+N files)" rows are executables built from several `.cpp` files;
they have their own section below.

## Executables built from several files

Three executables each grew past 2,400 lines in a single file. Each is now
several `.cpp` files linked into one executable -- still one ctest entry,
with the same cases -- and the fixtures the files share live in a
`*_support.hpp` header next to them:

| Executable | Files |
| --- | --- |
| `byoio_turn_client_tests` | `turn_client_tests.cpp` (Allocate; Refresh and an in-flight Delete; every failure of a CreatePermission a `PermissionError` naming the peer -- a 400, a 437, a 300, a repeated challenge, a timeout, a connection failed, an answer failing its integrity check on a reliable transport -- a ChannelBind's failures `Error`s naming the peer and the channel, and a 300 to a CreatePermission or a ChannelBind naming the request; a success or a 400 carrying an unknown comprehension-required attribute discarded, on UDP and on a reliable transport, and the Allocate failing at give-up by a timeout, RFC 8489 §6.3.3, §6.3.4), `turn_client_delete_tests.cpp` (suspended maintenance and resume around a Delete; a `Refresh` command with a lifetime of zero taken as the `Delete` command, RFC 8656 §8.1; an ordinary Refresh granted no lifetime while a Delete is in flight, RFC 8656 §8.3: no tick ends the allocation before the Delete's own outcome, the documented loop drives nothing meanwhile, a grant to another Refresh does not revive it, a success for a pending `CreatePermission` or `ChannelBind` is not applied and is said by a `PermissionError` or an `Error` naming its request and the cause, and a Delete that fails by any path closes it after its Error; a 437 answering another request while a Delete is in flight, RFC 8656 §5: the request fails by an event of its own and the Delete reports the end, for three request kinds and each outcome of the Delete, both response orders, and a 437 with no Delete in flight closing the allocation), `turn_client_relay_tests.cpp` (permissions, channels, data, their timers), `turn_client_auth_tests.cpp` (438, response validation, an unsigned 400 discarded and the request ended in a timeout, HMAC keys, password algorithms, a 438 carrying another realm retried under it and its key), `turn_client_lifecycle_tests.cpp` (reliable transport, each pending request's failure said for it when the connection fails, an unsigned 400 discarded there too, expiry, reuse after failure, 438s that change the realm bounded as the others), `turn_client_even_port_tests.cpp` (an even relayed port asked for, RFC 8656 §7.1: EVEN-PORT with either R bit, after a 401 and a 438 too; the combinations refused before the wire; the token of a success in `Allocated`; a 508 reported and the client Idle again), `turn_client_allocate_success_tests.cpp` (what a success must carry, RFC 8656 §7.2, §7.3, §8.3: an Allocate success without XOR-RELAYED-ADDRESS, without XOR-MAPPED-ADDRESS, with either of a family no decoder reads (RFC 8489 §6.3.3) or without a LIFETIME that is more than zero fails the Allocate and the client is Idle again; a Refresh success without LIFETIME fails the refresh; one with LIFETIME zero reports no renewal and closes the allocation at once, a `Delete` in flight being left to report the end by its own outcome; the relayed address's family against the one requested, IPv4 when none was; an unknown comprehension-required attribute after MESSAGE-INTEGRITY ignored and the success taken, RFC 8489 §9), `turn_client_inbound_tests.cpp` (what is let in from the server, RFC 8656 §11.4, §11.6, §12.6: a Data indication and a ChannelData delivered under a live permission and then only, in each state a client can be in; an indication with an ICMP attribute said as a `PeerIcmp` event with what it carried, one with both attributes as that and no data, one with neither as nothing; a Data indication carrying an unknown comprehension-required attribute not let in, RFC 8489 §6.3.2, and one whose XOR-PEER-ADDRESS names a family no decoder reads likewise), `turn_client_names.cpp` (no case: it includes `byoio/turn/client.hpp` alone and names what the header exports into `byoio::turn`); fixtures in `turn_client_support.hpp` |
| `byoio_turn_server_tests` | `turn_server_tests.cpp` (Allocate, CreatePermission, ChannelBind, data both ways, a Send indication carrying an unknown comprehension-required attribute not relayed), `turn_server_refresh_tests.cpp` (Refresh and timers, retransmission idempotency), `turn_server_auth_tests.cpp` (authentication, SHA1/SHA256, password algorithms, request dispatch and validation), `turn_server_validation_tests.cpp` (ownership, nonces, lifetimes, request validation), `turn_server_expiry_tests.cpp` (expiry, quotas, relay callbacks, DONT-FRAGMENT), `turn_server_even_port_tests.cpp` (a relay socket on an even port, RFC 8656 §7.2: the adapter asked with `even_port`, an odd socket released and the request refused, the R bit still refused), `turn_server_names.cpp` (no case: it includes `byoio/turn/server.hpp` alone and names what the header exports into `byoio::turn`); fixtures in `turn_server_support.hpp` |
| `byoio_ice_agent_tests` | `ice_agent_tests.cpp` (the RFC scenario suites), `ice_agent_check_tests.cpp` (checks, caps, failure; a check with an unknown comprehension-required attribute answered 420 and nothing else done with it, RFC 8489 §6.3.1), `ice_agent_nomination_tests.cpp` (nomination and the pair cap), `ice_agent_lite_tests.cpp` (ICE-lite, empty checklists, timers), `ice_agent_both_lite_tests.cpp` (both-lite with several pairs: the selection read from both ends, counting and selection before `max_candidate_pairs`, the updated candidate list, the Controlling side's conclusion on its application's report of that exchange, and the refusals of those commands); fixtures in `ice_agent_support.hpp` |

Things to know when adding a case to one of them:

- Doctest runs the cases file by file in alphabetical order
  (`--order-by=file`, its default), so the order in the table is not the run
  order, and no case may depend on another having run first.
- A function or variable defined in a `*_support.hpp` says `inline`, since
  more than one file includes it. That goes for state that looks local: an
  anonymous namespace in such a header gives every file its own copy, which
  for the fake clocks (`test_now`) would leave the fixtures disagreeing
  about the time.
- `CMakeLists.txt` lists an executable's files in the table's order.

## Helpers more than one executable needs

Two headers hold what each test file used to define for itself. Their
names are in `byoio::test`; a test file reaches them with
`using namespace byoio::test;`:

- `common_support.hpp`: `unwrap`, `from_hex`/`hexval`/`to_hex`, `sign`
  and `sign_sha256` (a MESSAGE-INTEGRITY attribute computed with
  `NullCrypto`), `shared_attr`, and `stun_txn_of` and `turn_txn_of`: the
  transaction id of an encoded message, read with the STUN decoder and
  with the TURN decoder, which also checks the lengths of TURN's own
  attributes.
  `with_address_family()` and `with_value_cut()` rewrite one attribute of
  an encoded message: its family byte, or its length.
- `netsim_support.hpp`: `make_public`, `LoopbackCreds` and
  `SimRelayAdapter`, for the files that drive the protocol machines over
  a `SimNetwork`.

The three headers above include `common_support.hpp`. Helpers that only
one executable needs stay in that executable's own files, as
`turn_tests.cpp`'s `shared()` does. None of the shared ones has a test of
its own; they are checked through the tests that use them, and breaking
any one of them fails at least one executable.

With `-DBYOIO_BUILD_EXAMPLES=ON`, the build additionally registers the
integration tests under `examples/` -- see
[`examples/README.md`](../examples/README.md) for those. With
`-DBYOIO_BUILD_ASIO_TESTS=ON`, `asio_turn_stream_tests.cpp` is built as well:
TURN over real TCP and TLS sockets on loopback, driven by Boost.Asio. It also
registers three coturn interop tests: two of streams (`run_coturn_stream.py`)
and one of the long-term credential mechanism in both roles
(`run_coturn_auth.py`, RFC 8489 §9.2). The last drives two programs that are
built wherever tests are, except with MSVC -- `interop_auth/auth_client.cpp`
and `interop_auth/auth_server.cpp`, this library's clients and servers, which
write each datagram as hex -- and reads the wire with
`interop_auth/stun_wire.py`, a reader written from the RFC that shares
nothing with the library's decoder. For the password algorithms of RFC 8489,
which coturn does not have, the same driver runs
`interop_auth/rfc8489_peer.py`, a server and a client written from the RFC's
text alone, on the standard library: the server verifies the library's
requests with its own HMAC and signs what its clients must verify, and the
client writes what its servers must verify and reads their signatures with its
own HMAC. The reader and the peer are instruments, so each one's own check
runs first, and each is proven on the test vectors of RFC 5769 and RFC 8489
Appendix B.1 before it is pointed at the library. Each test skips with exit
code 77 when coturn is not installed.

The same driver's scenarios of coturn's own client (`turnutils_uclient`)
against `auth_server.cpp` are the only ones where a relay socket is a real
one: with `-c` the client asks for an even relayed port by a coin of its own
(RFC 8656 §7.2), and the driver reads the port it was granted off the wire.
The kernel picks the port, so those scenarios repeat the client until a few
of its Allocates asked, and a server program that did not bind again for an
even port is caught all but one time in 32.

The same driver has this library's own client ask for an even relayed port
(RFC 8656 §7.1, `auth_client even`). Of coturn it is granted an even port, and
then a reserved pair whose token, sent from another socket, brings the port
above (S8, S9); of `auth_server.cpp` it is granted an even port (S10), and
gets the 508 that server answers the R bit and a token with, since it
provisions no pair (S11). No port is a coin there: each answer is held to what
the request asked for, which is read off the wire.

A relay socket of `auth_server.cpp` is never kept on a port that a listening
socket or another relay holds: no socket of that program shares a port with
another, since `UdpSocket` binds exclusively, so a bind to such a port is
refused. The server has an option that has the bind tried on purpose,
`--relay-tries=turn,stun,relay`, under which each relay is bound to the TURN
port, the STUN port and the port of the relay already held before a free one,
and each refusal is a line of its log, naming the error by its value in the
server's own words rather than in the system's. S12 runs it so: the first
relay is on neither listening port, the second on neither and not on the
first, the log names the three tries in order, each refused as taken, and the
TURN socket answers on after relays tried to bind to its port; a try the
server could not bind for any other reason fails it, by the server's own
line. The relay adapter
of `examples/turn_echo.cpp` has the same loop, without the tries.

The peer's own Allocate success carries the three attributes of RFC 8656
§7.2, and the peer's check sees to it. Made to leave XOR-MAPPED-ADDRESS out,
the peer stands for a server whose success a client is not to take for an
allocation: the driver's P13 holds this library's TURN client to refusing it,
on a real socket, as `turn_client_allocate_success_tests.cpp` holds it in
memory ([`turn`](../include/byoio/turn/README.md)).
