# Examples

Real-socket demo binaries and integration tests built on
[`byoio::transport`](../include/byoio/transport/README.md)'s blocking-UDP
adapter. Gated behind `-DBYOIO_BUILD_EXAMPLES=ON` (off by default) since
they need real sockets, unlike the suites under
[`tests/`](../tests/README.md). The asynchronous counterparts on Boost.Asio
live in [`asio/`](asio/README.md), behind `-DBYOIO_BUILD_ASIO_EXAMPLES=ON`.
The adapter and these examples use POSIX headers: CI builds and runs them
on Linux only, and they have not been verified on MSVC/Windows.

```sh
cmake -S . -B build -DBYOIO_BUILD_EXAMPLES=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

## Binaries

| Binary | Purpose | Self-contained? |
| --- | --- | --- |
| `stun_binding_client` | CLI: resolve a server, run one Binding transaction (with FINGERPRINT), print the server-reflexive address | n/a (manual use, not registered as a ctest) |
| `stun_server` | CLI: bind a UDP port, answer Binding requests with XOR-MAPPED-ADDRESS | n/a (manual use, pairs with `stun_binding_client`) |
| `stun_loopback_test` | Runs the blocking-UDP STUN server in a thread and a Binding client in the main thread over real loopback UDP | Yes |
| `blocking_udp_clock_test` | The loop driver resyncs a machine's clock before it arms a request (a long-idle machine would otherwise fire a retransmission burst) | Yes |
| `blocking_udp_socket_test` | The adapter's own checks: `open()` replaces the socket it holds and keeps it when it fails, and binds exclusively (a second socket cannot be bound to a port the first one holds); `format_address()` and `resolve()` behave | Yes |
| `turn_echo` | Runs the full `TurnServerAgent` (with a real relay adapter) + `TurnClient` over real loopback UDP: Allocate/401-reauth, CreatePermission, ChannelBind, client→peer→client ChannelData echo, Refresh, Delete | Yes |
| `turn_coturn_test` | The same TURN lifecycle against a real external coturn server | No -- needs coturn (see below) |
| `ice_echo` | Two `IceAgent`s each gather a host candidate via `CandidateGatherer` from a real loopback socket, exchange candidates/credentials in-process, and converge to `Completed` over real loopback UDP | Yes |
| `ice_nice_interop_test` | Spawns libnice's `sdp-example` binary as an external interop partner and converges with our `IceAgent` via an SDP exchange, on the host's first non-loopback IPv4 address (libnice skips loopback when gathering; loopback only if there is none) | No -- needs libnice (see below) |

## Exit status

Every example exits `0` on success and `1` on any failure, a wrong usage
included. The one exception is the `77` the two interop tests return when
their external dependency is missing, which `ctest` reports as a skip.

## Interop tests: environment and skip behavior

Both interop tests skip cleanly (`ctest` exit code 77, reported as
`SKIP_RETURN_CODE`) rather than failing when their external dependency
isn't available, so a plain `ctest` run on a machine without coturn or
libnice installed is still green.

**`turn_coturn_test`** -- needs a running coturn with long-term credentials
and loopback peers enabled:

```sh
turnserver --no-cli --no-tls --no-dtls \
  --listening-port=13478 --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
  --external-ip=127.0.0.1 --realm=example.org --user=alice:secret \
  --lt-cred-mech --min-port=49160 --max-port=49200 --allow-loopback-peers \
  --pidfile=/tmp/turnserver-test.pid
# (--pidfile keeps a userland run from warning about /var/run permissions;
#  stop the server again afterwards.)

ctest -R turn_coturn_test --output-on-failure
# or directly:
BYOIO_COTURN_PORT=13478 ./build/examples/turn_coturn_test
```

Override the endpoint/credentials via `BYOIO_COTURN_HOST`,
`BYOIO_COTURN_PORT`, `BYOIO_COTURN_USER`, `BYOIO_COTURN_PASS`, and
`BYOIO_COTURN_REALM`.

**`ice_nice_interop_test`** -- needs a libnice build with the `sdp-example`
binary; point `BYOIO_NICE_AGENT` at it to run the test for real:

```sh
BYOIO_NICE_AGENT=/path/to/sdp-example ctest -R ice_nice_interop_test --output-on-failure
```

libnice is only ever used as an external test partner here, spawned as a
subprocess -- never a build dependency. See the root
[`README.md`](../README.md)'s Conformance notes for why (its GLib-mainloop
I/O model doesn't fit this library's sans-IO `Protocol` concept) and the
real FINGERPRINT conformance gap this interop test caught.

## Why examples live outside `byoio::core`/`stun`/`turn`/`ice`

Every binary here is adapter + sans-IO-core glue, not protocol logic --
the same protocol objects these examples drive are exercised with zero
sockets in [`tests/`](../tests/README.md). See each protocol layer's own
README for what it implements, and
[`include/byoio/netsim/README.md`](../include/byoio/netsim/README.md) for
the *other* adapter in this codebase (a simulated network instead of real
sockets), used exclusively by `tests/netsim_*`/`ice_nat_sim_tests.cpp`.
