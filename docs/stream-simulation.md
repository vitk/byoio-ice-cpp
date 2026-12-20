# Stream simulation and TURN over reliable transports

This feature adds socket-level ordered streams alongside the existing UDP/NAT
fabric. `SimStreamNetwork` has its own virtual clock; tests advance it and
`SimNetwork` to the same instant. It does not reuse UDP NAT rules for TCP, model
TCP congestion control, or implement ICE-TCP/RFC 6062 TCP relay allocations.

## Behaviour and validation contract

- Move-only stream sockets support bind/listen/connect/accept, delayed connection
  establishment, refusal, black-hole timeout, and a bounded accept backlog.
- Writes can be partial or would-block. Capacity includes in-flight and unread
  bytes. Reads fragment or coalesce writes, always preserving byte order.
- Latency/jitter delay bytes without loss or duplication. Connection reset is
  explicit. Half-close delivers queued bytes before EOF and preserves reverse
  traffic. Closing a listener aborts its unaccepted connections.
- Shared TURN stream framing handles fragmented/coalesced STUN and padded
  ChannelData, bounded incomplete frames, reserved-channel discard, malformed
  headers, and truncated EOF. It has no network or TLS dependency.
- `TurnClient` reliable mode disables retransmission, retains a configurable
  transaction deadline (default 39.5 seconds), and reports transport failure.
  Server instances used by stream tests are scoped to a connection; the existing
  address-keyed agent is not a mixed UDP/TCP listener multiplexer.
- TLS is an adapter concern. An OpenSSL memory-BIO adapter exchanges ciphertext
  over simulated streams; plaintext still goes through the same TURN framer.
  Its context supplies credentials and trust configuration. No TLS algorithms
  are simulated or reimplemented.
- End-to-end tests exercise real crypto, Allocate/challenge, permission/channel,
  both data directions, Refresh/Delete, and UDP relay sockets. TLS 1.2 and TLS 1.3 lifecycle tests verify
  trusted and rejected certificates and orderly/abrupt closure.

Tests cover connection lifecycle, moves/ownership, every frame split, coalescing,
backpressure, stream errors, reliable timeouts, encrypted TURN traffic, and the
existing UDP suites. A stream-decoder fuzz target covers arbitrary bytes and read
boundaries. The optional Boost.Asio suite below provides real-socket and coturn checks.

## Minimal stream example

Link `byoio::netsim` and include `byoio/netsim/stream.hpp`:

```cpp
byoio::netsim::SimStreamNetwork net;
byoio::netsim::SimStreamSocket listener(net), client(net);
auto address = byoio::core::TransportAddress::ipv4({203, 0, 113, 1}, 3478);
listener.bind(address);
listener.listen();
byoio::netsim::StreamConfig cfg;
cfg.max_write = 7;
cfg.capacity = 37;
client.connect(address, cfg);
auto server = listener.accept(); // immediate for the default zero connect delay
byoio::core::Bytes data(20, std::byte{0x42});
auto written = client.write(byoio::core::to_span(data)); // 7, retain the tail
net.advance(std::chrono::milliseconds(1));
auto received = server->read(); // Data with 7 bytes
```

For delayed connects, advance virtual time until `state()` leaves `Connecting`,
then check for `Connected` before using I/O. `poll_timeout()` returns the next
future connect/delivery deadline; already-ready reads/accepts must be drained.
A zero write result means backpressure. Reads return `Data`, `WouldBlock`, `Eof`,
or `Reset`; invalid operations/configuration throw. Sockets are move-only and
borrow the network, which must outlive them. Endpoint bookkeeping is retained
for the lifetime of a network; create a fresh network for each test scenario.

## Connecting TURN and TLS

Construct `TurnClient` with `ReliableTransport{}` (or a positive custom deadline).
Queue `poll_write()->bytes` in `StreamWriteQueue`. Retry the unsent tail after a
partial write; advance the queue only by the accepted byte count. Feed each read
into `StreamDecoder::feed`, whose callback receives one complete frame and calls
`handle_read({remote_address, Bytes(frame.begin(), frame.end())})`. The callback
returns `result<void, Error>`; its error terminates decoding. Frames are borrowed
only during the callback. Call `finish()` at EOF to reject truncated messages.
The largest incomplete frame is bounded by the 16-bit wire length (65,552 bytes
for STUN). Reserved channels are consumed and silently discarded. A full write
queue returns a Buffer error: retain/retry that outbound message or terminate the
connection rather than dropping it.

Report failed connection establishment, reset, framing/TLS errors, or EOF to the
client using `handle_event({TurnClientSignal::Kind::ConnectionFailed})`. This
fails every pending transaction, clears allocation/permission/channel timers and
queued output, and closes the client. It emits an Error even when no request is
pending. `Cancel` remains a silent application cancellation. Reliable response
integrity failures end the affected transaction immediately. An unsigned 400
response is not one of them: RFC 8489 §9.2.5 has it discarded, and the
transaction ends in a timeout when nothing else answers it.

For TLS, link `byoio::transport::tls` (available with `BYOIO_CRYPTO=openssl`) and
include `byoio/transport/tls_stream.hpp` (OpenSSL 3 or newer with the bundled crypto backend). Supply an `SSL_CTX` with server
certificate/private key or client trust store and `SSL_VERIFY_PEER`; configure
its minimum protocol version (the engine enforces at least TLS 1.2). A client `TlsStream` requires a
DNS hostname and configures both SNI and certificate hostname verification.
The context must outlive the engine; the engine cannot be copied.

Drive `handshake()`, transfer `drain_ciphertext()` through the same partial-write
queue, and `feed()` received ciphertext. Once `state()==Open`, `write()` accepts
plaintext and `read()` yields plaintext for the TURN decoder. A zero plaintext
write means retry with the same bytes after pumping input/output. The engine
bounds retained input to 256 KiB and limits each plaintext write to 16 KiB;
`feed()` returning false requires draining/retrying or terminating. Drain output
after each operation, including failed handshakes (TLS alerts). `shutdown()`
sends close_notify; keep pumping to complete the reciprocal shutdown. At socket
EOF, `transport_eof()` returns any remaining plaintext; process it and keep
calling `read()` until empty. Absence of close_notify produces `Failed`.

`failure()` says why a stream is `Failed`: OpenSSL's own values, as it
reported them when the stream turned so -- `ssl_error` from `SSL_get_error()`,
`error_code`, `cause_code`, and `verify_result` from `SSL_get_verify_result()`
-- all zero before any failure. Decode the codes with `ERR_error_string()`
and `verify_result` with `X509_verify_cert_error_string()`. A failing call
can queue several errors. `error_code` is the newest, the SSL library's own
reason, and `cause_code` the oldest, the deepest cause; the same when only
one was queued. For a corrupt record the reason is `record layer failure` on
OpenSSL 3.2 and later, and on 4.1 the cause is a provider's `bad decrypt`,
queued ahead of the library's own reason. It takes `verify_result` to tell an
untrusted certificate from a hostname that does not match it: every rejected
certificate is `certificate verify failed`.

`tests/netsim_turn_stream_tests.cpp` contains the complete adapter/pump, including
UDP relay sockets. Use one `TurnServerAgent` per stream connection; do not share
an address-keyed agent across UDP/TCP connections. The adapter owns relay sockets
and must release them when its connection-scoped server is destroyed. This is a
simulated transport integration, not a production TCP accept loop, discovery
transport selection, or automatic reconnect implementation. TLS schedules and
TURN results are repeatable; certificate keys and TLS ciphertext use OpenSSL's
real randomness.

## Real sockets and coturn interoperability (Boost.Asio)

The optional `BYOIO_BUILD_ASIO_TESTS` suite uses Boost.Asio TCP/UDP sockets and
feeds real socket bytes through the same `StreamDecoder`, `StreamWriteQueue`,
`TlsStream`, and reliable `TurnClient` used by the simulator tests. Boost remains
a test-only dependency; no Boost requirement is added to the protocol libraries.
The adapter is a bounded, nonblocking polling test driver, not an asynchronous
production transport API.

Requirements: Boost with its CMake package, OpenSSL, Python 3, and (for external
interoperability) `turnserver` from coturn and the `openssl` executable on PATH.

```sh
cmake -S . -B build-asio -DBYOIO_BUILD_ASIO_TESTS=ON
cmake --build build-asio -j
ctest --test-dir build-asio --output-on-failure
```

- `byoio_asio_turn_stream_tests`: private loopback TCP listener with the real
  `TurnServerAgent` and Boost.Asio UDP relay sockets. Runs the authenticated
  Allocate/Permission/Send/ChannelBind/ChannelData/Refresh/Delete lifecycle over
  TCP, TLS 1.2 and TLS 1.3. Reads/writes deliberately slice messages into small
  pieces. Verifies untrusted certificates, hostname mismatch, TCP reset, missing
  TLS close_notify, EOF during handshake, pending-request failure, and orderly
  reciprocal TLS shutdown.
- `byoio_coturn_tcp_interop` and `byoio_coturn_tls_interop`: start their own coturn
  process with dedicated TCP-only or TLS-only listeners on loopback, temporary
  ports, a temporary certificate trusted only
  by the test client, a private user database, and fixed public test credentials.
  Exercise the same UDP relay lifecycle against the external implementation,
  including zero-length payloads and every ChannelData padding case. Each runner
  terminates its server and removes temporary files on success or failure.
- `byoio_coturn_auth_interop` is registered with them and is no stream test:
  the long-term credential mechanism (RFC 8489 §9.2) against coturn over
  loopback UDP, in both roles, and the even relayed port that coturn's own
  client is granted (RFC 8656 §7.2), in `tests/run_coturn_auth.py`; and, in
  thirteen scenarios of the same driver, against a peer scripted from the
  RFC: twelve for the password algorithms coturn does not have, and one for
  what an Allocate success must carry (RFC 8656 §7.2). What it verifies is
  in `docs/conformance.md`: under Interoperability with coturn and under The
  password algorithms against a scripted peer, and the last scenario in the
  TURN matrix's row on what an Allocate success must carry.

Coturn tests return CTest skip code 77 only if `turnserver` or `openssl` is absent
(`turnutils_uclient` too, for `byoio_coturn_auth_interop`, and no certificate).
A server startup error, TLS failure, protocol error, or deadline is a failure.
CTest limits each stream test to 60 seconds, and the authentication test to 180; fixture startup and client operations also
have deadlines. These tests require permission to open loopback sockets. Coturn's
`allow-loopback-peers` is confined to the private fixture and is not a production
configuration recommendation. Ephemeral port selection has a small bind race;
if a concurrent process takes a selected port, fixture startup fails explicitly.

External TCP/TLS interoperability is now covered by these executable tests;
ICE-TCP and RFC 6062 TCP relay allocations remain outside this feature.

Verification on coturn 4.6.1 observed intermittent handshake stalls when a mixed
TCP/TLS listener received the deliberately fragmented ClientHello. The fixture
uses a TLS-only listener, which passed repeated runs with the same tiny writes.
Mixed-listener interoperability is not claimed by this suite; fragmented TLS is
also exercised against the connection-scoped local server without demultiplexing.
