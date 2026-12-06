# Asynchronous STUN examples with Boost.Asio

These examples use actual `async_receive_from`, `async_send_to`,
`async_resolve`, and `steady_timer::async_wait` operations. There is no polling
loop or thread wrapping the blocking adapter. The protocol remains sans-IO;
Boost.Asio is an optional dependency, needed only here and by the test suite
built with `-DBYOIO_BUILD_ASIO_TESTS=ON`.

Requires C++20, Boost headers (tested with 1.90), and OpenSSL 3.0 or newer.
Build independently of the POSIX blocking examples and the unit-test suite:

```sh
cmake -S . -B build-async -DBYOIO_BUILD_TESTS=OFF -DBYOIO_BUILD_ASIO_EXAMPLES=ON
cmake --build build-async -j
ctest --test-dir build-async --output-on-failure
```

In one terminal, start the server:

```sh
./build-async/examples/asio/stun_server_async 3478 4
```

In another, run the client:

```sh
./build-async/examples/asio/stun_binding_client_async localhost 3478 4
```

The client prints its server-reflexive address and exits. Its five-second
application deadline includes DNS resolution. The server runs until SIGINT or
SIGTERM, then cancels outstanding operations and exits. Use `6` in both commands
for IPv6. Scoped IPv6 addresses are unsupported by the library's address model.
The server is an unauthenticated Binding demonstration; the client reports
alternate-server responses without following the redirect.

## Adapter responsibilities

[`async_udp.hpp`](async_udp.hpp) supplies the example-layer `AsyncUdp<Machine>`:

| Asio completion | Protocol operation |
| --- | --- |
| Datagram received | Refresh `Machine::now()`, then `handle_read({from, bytes})` |
| Application command | Refresh the clock, then `handle_write(command)` |
| Protocol output | Drain `poll_write()` into an ordered async send queue |
| Protocol deadline | Arm a steady timer from `poll_timeout()`, then call `handle_timeout(now)` |
| Protocol result | Drain `poll_read()` into the application's completion callback |
| Stop or transport failure | Call `close()`, cancel timers, close the socket |

The callback returns `true` when the operation is complete. The client supplies
its destination separately because its outbound messages contain only bytes;
the server's outbound messages carry their own destination.

Handlers capture shared ownership of the adapter. Each send also owns its
packet buffer through completion, including when cancellation clears the queue.
Only one receive and one send are outstanding. The send queue is capped at 256
packets and 1 MiB; exceeding either limit stops the adapter. Malformed datagrams
reported as parse errors are dropped. Transport and other protocol errors reach
the failure callback once. Timer generations reject stale completions that were
already queued when a deadline changed. Stop is idempotent; canceled handlers
check the stopped flag before accessing queues or invoking callbacks.

Run `io_context::run()` on **one thread**, and make all adapter calls on that
thread (initial setup before `run()` is also allowed). That is this adapter's
simplification: neither it nor a protocol machine synchronises its state. The
protocol clocks stopped being shared statics in v0.6 -- each machine owns its
own -- so the reason is the adapter, not the clocks.
This is a readable adapter example, not an installed production asynchronous
API: it does not provide completion tokens, coroutine interfaces, cross-thread
entry points, or TURN/TCP/TLS stream adaptation. A stream adapter additionally
needs framing, partial writes, connection state, and TLS handshake/shutdown;
one exists as a test, `tests/asio_turn_stream_tests.cpp`, built with
`-DBYOIO_BUILD_ASIO_TESTS=ON`.

`stun_async_loopback_test` exercises real IPv4 and IPv6 sockets, retransmission
after a dropped first request, protocol and application deadlines, cancellation
with read/send/timers outstanding, and lifetime management after the caller
releases its owner. It requires local socket access and IPv6 loopback.

## Optional real NAT test on Linux

Enable the namespace integration fixture separately:

```sh
cmake -S . -B build-async -DBYOIO_BUILD_TESTS=OFF -DBYOIO_BUILD_ASIO_EXAMPLES=ON -DBYOIO_BUILD_NETNS_TESTS=ON
cmake --build build-async -j
ctest --test-dir build-async -R stun_netns_nat_test --output-on-failure
```

`tests/run_netns_stun.py` creates this topology using real kernel networking:

```text
async client          router namespace          async server
10.77.0.2 ---- 10.77.0.1 | 198.18.0.1 ---- 198.18.0.2
                         UDP SNAT
```

It checks the reported mapped address against `198.18.0.1` and the configured
external port pool, then tests 100 ms reply delay, 100% reply loss (bounded
application deadline), and successful recovery. The router blocks unsolicited
inbound forwarding and allows connection-tracked replies. All addresses are
local to the fixture; no Internet service is contacted.

Requires Linux, Python 3, `ip`, `nft`, `tc`, and `sysctl`. When run without root,
the harness uses `unshare` with private user/mount/network namespaces and a
private `/run/netns` overlay (`mount`/`umount` required). Missing prerequisites
or prohibited unprivileged namespace creation produce CTest SKIP (exit 77).
Setup and protocol failures otherwise fail the test. Check the result for a
skip: it does not constitute NAT verification. On hosts prohibiting user
namespaces, an administrator can run the harness directly:

```sh
sudo python3 tests/run_netns_stun.py \
  build-async/examples/asio/stun_binding_client_async \
  build-async/examples/asio/stun_server_async
```

Namespace names and links are unique per run. Processes and namespace resources
are cleaned up on success, failure, and handled interruption. Routing, firewall,
and traffic-control changes are confined to fixture namespaces. The direct-root
mode briefly creates fixture veth links before moving them into namespaces.

This validates one Linux SNAT/conntrack configuration, not a cone/symmetric NAT
classification. It currently covers IPv4 STUN, not two-NAT ICE connectivity or
TURN relaying; the deterministic netsim suites cover the broader behavior matrix.
