# byoio-ice-cpp

[![CI](https://github.com/vitk/byoio-ice-cpp/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/vitk/byoio-ice-cpp/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

A sans-IO implementation of **STUN** (RFC 8489), **TURN** (RFC 8656), and
**ICE** (RFC 8445 / RFC 8838 / RFC 7675) in modern C++20, built on the sans-IO
protocol pattern from [webrtc-rs/sansio](https://github.com/webrtc-rs/sansio).

The protocol codecs, state machines, candidate gatherer, and checklist
orchestration are pure, I/O-free C++20: the same logic is deterministically
unit-testable without sockets and runnable under sync, async, or embedded I/O
backends. A small sans-IO core (`Protocol` concept, pluggable `CryptoProvider`)
sits underneath; separate, swappable adapters own all sockets, DNS, and timers.
TURN builds on the STUN message codec, and ICE builds on both.

## Try it

Three of the examples under [`examples/`](examples/README.md) run over real
loopback UDP with nothing else installed (a C++20 compiler, CMake 3.22+ and
OpenSSL 3). They need POSIX: they go through the bundled blocking-UDP
adapter, which uses POSIX headers and has not been verified on Windows
([Build](#build)):

```sh
cmake -S . -B build -DBYOIO_BUILD_EXAMPLES=ON
cmake --build build -j
build/examples/stun_loopback_test   # a STUN Binding client and server
build/examples/turn_echo            # a full TURN allocation, relayed
build/examples/ice_echo             # two ICE agents that converge
```

Each prints what it did and ends in `PASS` (ports vary):

```text
stun-loopback-test PASS: srflx = 127.0.0.1:45535
turn-echo: client->peer->client echo OK (cafebabe)
turn-echo PASS: full TURN echo lifecycle over loopback
ice-echo: Alice Completed
ice-echo PASS: both agents completed ICE over loopback
```

Without sockets, and on every platform the library builds on (both of these
run in the Windows CI job too), two tests exercise the same protocol code.
The first drives the same ICE agents across a NAT on the simulated network
in `tests/ice_nat_sim_tests.cpp`: the case 'the same scenario, rescued by
TURN' puts both peers behind NATs where host and server-reflexive
candidates cannot reach each other, and ICE completes through a relay. The
second, `tests/netsim_turn_tests.cpp`, runs a client's whole TURN
allocation through a simulated relay: Allocate, CreatePermission, a
channel-bound echo, Refresh and Delete.

```sh
cmake -S . -B build && cmake --build build -j
build/tests/byoio_ice_nat_sim_tests -tc="*rescued by TURN*"
build/tests/byoio_netsim_turn_tests
```

How the pieces fit, and every protocol state machine in use, is in
[Usage](#usage). The per-feature status against each RFC is in
[`docs/conformance.md`](docs/conformance.md).

## Capabilities

- **STUN codec + auth (RFC 8489)**:
  - 20-byte header, message-type encoding (App. A parity)
  - Full attribute set: MAPPED/XOR-MAPPED-ADDRESS, USERNAME, REALM, NONCE, ERROR-CODE,
    MESSAGE-INTEGRITY / -SHA256, FINGERPRINT, USERHASH, PASSWORD-ALGORITHMS,
    ALTERNATE-SERVER, …
  - Short- and long-term credential key derivation, RFC 7983 demux
  - Verified byte-exact against RFC 5769 and RFC 8489 Appendix B.1 (erratum-corrected)
- **STUN client + server state machines**: `StunClientTransaction` (one Binding
  transaction with retransmission, 401/438 re-auth, 300 alternate, timeout) and
  `StunServerAgent` (Binding handler, 40 s transaction-id cache for retransmission
  idempotency, 420/400 error responses, injectable `CredentialPolicy`).
- **STUN URI + DNS discovery (RFC 7064 / RFC 8489 §8)**: `parse_stun_uri()` for
  `stun:`/`stuns:` URIs and a sans-IO `StunDiscovery` machine + `DnsResolver` concept
  so a hostname resolves to server addresses without the core touching DNS.
- **TURN codec + ChannelData (RFC 8656)**: TURN message structures, all TURN attributes
  (CHANNEL-NUMBER, LIFETIME, XOR-PEER-ADDRESS, DATA, XOR-RELAYED-ADDRESS,
  REQUESTED-TRANSPORT, REQUESTED-ADDRESS-FAMILY, EVEN-PORT, DONT-FRAGMENT,
  RESERVATION-TOKEN, CONNECTION-ID, ICMP, …), and the non-STUN ChannelData framing.
- **TURN client (RFC 8656)**: `TurnClient` owns one allocation's client state —
  Allocate/Refresh/Delete/CreatePermission/ChannelBind/Send/Data, long-term auth
  retry, and permission/channel/allocation refresh + expiry timers.
  - Asks for an even relayed port (EVEN-PORT, with the R bit for a reserved
    pair), reports the RESERVATION-TOKEN of a success, and refuses the
    attribute combinations RFC 8656 §7.1 rules out before anything is sent
- **TURN server (RFC 8656)**: `TurnServerAgent` processes TURN requests for many
  5-tuples and emits relay `ServerAction`s for the adapter to execute:
  - Relay actions: open/free relay sockets, install/remove permissions, bind channels,
    send to peers
  - Error codes enforced: 401/437/440/441/442/443/486/508, plus allocation quota
  - Allocation/permission/channel expiry; the Allocate success response is deferred
    until the adapter reports the relay socket bind
  - A relay socket on an even port when an Allocate asks for one (EVEN-PORT with
    R = 0): the action's `even_port` tells the adapter, which binds again while the
    system hands it an odd one. A reserved pair (the R bit) is refused with 508
- **ICE (RFC 8445), core + orchestration + gathering (M6-M11)**:
  - Candidate model + RFC 8445 §5.1.2 priority/foundation math; pairing + pruning (§6.1.2)
  - The `Checklist` scheduler (§6.1.4 frozen algorithm + §7.2.5.4 triggered checks)
  - PRIORITY/USE-CANDIDATE/ICE-CONTROL(LED|LING) STUN attributes
  - `CheckClientTransaction` (per-pair connectivity check with retransmission)
  - `IceAgent` -- Ta-paced checks, inbound-check (server-side) handling,
    peer-reflexive candidate learning, role-conflict detection/repair, and regular
    nomination + concluding ICE
  - Trickle ICE (RFC 8838) and SDP candidate-attribute strings (RFC 8839 §5.1)
  - ICE-lite mode (RFC 8445 §2.5); consent freshness (RFC 7675); ICE restart (RFC 8445 §9)
  - `CandidateGatherer` -- host (adapter-supplied interface list), server-reflexive
    (`StunClientTransaction`), and relay (`TurnClient`) candidate gathering, decoupled
    from `IceAgent` and pairing naturally with a trickle-enabled agent
  - mDNS-obfuscated host candidates (opt-in `CandidateGatherer::mdns`,
    `MdnsRegistrar`/`MdnsResolver` adapter concepts; mDNS candidates draft)

  See [`docs/conformance.md`](docs/conformance.md) for the full per-feature status,
  and [`include/byoio/ice/README.md`](include/byoio/ice/README.md) for the
  architecture diagrams.
- **Pluggable crypto**: `CryptoProvider` concept (HMAC-SHA1/SHA256, SHA-256, MD5,
  CRC-32, `random_bytes`); `OpenSSLCrypto` default backend, `NullCrypto`/stub for
  tests. Every provider method must be `const` (since v0.15.0) — a provider
  with a non-`const` method does not satisfy the concept.
- **Simulated-network NAT-traversal testing (`byoio::netsim`, M12)**: a configurable
  fake UDP fabric:
  - Segments with their own address pools; a `NatBox` modeling every RFC 4787 axis
    independently (mapping/filtering behavior, port assignment, mapping refresh,
    hairpinning, binding timeout), plus the RFC 3489 Full/Restricted/Port-Restricted
    Cone and Symmetric presets
  - Per-link impairment: latency, jitter, loss, duplication
  - `StunClientTransaction`/`StunServerAgent`, `TurnClient`/`TurnServerAgent`, and
    `CandidateGatherer`/`IceAgent` all run over it completely unmodified via
    `SimSocket`/`SimInterfaceEnumerator` adapters
  - Turns the full NAT-traversal scenario matrix (works and correctly-doesn't-work
    cases alike) into fast, deterministic, in-process unit tests

  See [`docs/conformance.md`](docs/conformance.md)'s RFC 4787 section for the two
  technical findings this surfaced, and
  [`include/byoio/netsim/README.md`](include/byoio/netsim/README.md) for the
  architecture diagrams.
- **TURN over reliable streams**: `SimStreamNetwork`/`SimStreamSocket` model
  connection setup, partial writes, backpressure, ordered reads, half-close and
  reset. `TurnClient` reliable mode and incremental TURN framing are tested over
  simulated TCP and real OpenSSL TLS, while relayed peer traffic remains UDP.
  Optional Boost.Asio tests verify real TCP/TLS sockets and interoperability with
  isolated coturn servers (`-DBYOIO_BUILD_ASIO_TESTS=ON`).
  See [stream usage and scope](docs/stream-simulation.md). ICE-TCP and RFC 6062
  TCP relay allocations remain unimplemented; no real TCP socket driver is shipped.
- **Blocking-UDP adapter + examples**: `byoio::transport` ships a header-only blocking
  UDP adapter and example STUN client/server plus a loopback integration test.
- **Hardening**: libFuzzer targets, ASan/UBSan build option, clang-tidy config, CMake
  install + pkg-config.

## Sans-IO

Protocol logic is a pure state machine: push bytes/events in, poll bytes/events out —
no sockets, threads, or async runtime. The `byoio::core::Protocol` concept mirrors
sansio's `Protocol<Rin, Win, Ein>` trait; I/O is provided by a separate, swappable
adapter that runs the loop:

```
loop:
  t = poll_timeout(); schedule timer at t
  on socket-readable: read datagram -> set_now(real_now); handle_read(bytes)
  on app-wants-send:          set_now(real_now); handle_write(cmd)
  on adapter-event (relay bound/error, peer datagram):
                             set_now(real_now); handle_event(ev)
  on timer fire:              handle_timeout(now)   # advances the clock itself
  drain poll_write()  -> sendto()
  drain poll_read()   -> deliver to app
  drain poll_event()  -> execute server Actions
```

**Clock contract (v0.6+):** every machine owns its time as a value,
advanced by `handle_timeout(now)`. Inputs that can arm timers
(`handle_write`, and `handle_read` for challenge/response re-issues) use
the machine's current time, so an adapter must call `set_now(real_now)`
before *every* input — reads, writes *and* events (a relay-bound event
arms allocation expiry) — not just before timeouts. A machine idle since
its last drive otherwise arms new deadlines from a stale baseline (e.g.
an idle TURN server expiring a just-created allocation on the next
timeout). The stock drivers in `byoio::transport` do this; copy them.
Note `handle_timeout(now)` itself advances the clock, so timer fires
need no separate `set_now`.

The composite machines follow the same contract: `IceAgent` and
`CandidateGatherer` expose `set_now(t)`, which sets their own clock and
propagates it to every embedded STUN/TURN/check transaction — so one
call before each input covers the whole tree.

### Event-driven output (why `Event`, not `Result`)

The `Protocol` trait has two application-facing pull channels: `poll_read()`
(`rout_type`, the decoded app result) and `poll_event()` (`eout_type`, a
protocol-side signal). For the client machines both channels carry the same
thing — a terminal transaction outcome — so `rout_type` and `eout_type` are
the *same* type (`StunClientEvent` / `TurnClientEvent`), and `poll_event()`
directly delegates to `poll_read()`. Naming that type `Event` (rather than
`Result`) fits both channels uniformly; `Result` would describe `poll_read()`
but mislabel `poll_event()`. It also avoids confusion with the library's own
`result<T, Error>` error-handling type used throughout the codecs — at a call
site `auto r = client.poll_read()`, `StunClientEvent` keeps `r`'s meaning
unambiguous.

## Architecture

```mermaid
flowchart LR
  subgraph "sans-IO core (no sockets)"
    CORE["byoio::core<br/>Protocol concept, result/Error,<br/>Cursor/Writer, TransportAddress, Clock"]
    CRYPTO["byoio::crypto<br/>CryptoProvider concept<br/>NullCrypto · OpenSSLCrypto"]
  end
  subgraph "protocol layers"
    STUN["byoio::stun<br/>RFC 8489<br/>codec + auth + demux + URI/discovery"]
    TURN["byoio::turn<br/>RFC 8656<br/>codec + TurnClient + TurnServer"]
    ICE["byoio::ice<br/>RFC 8445 (M6-M11)<br/>Checklist + CheckClientTransaction + IceAgent"]
  end
  CORE --> CRYPTO
  CRYPTO --> STUN
  STUN --> TURN
  STUN --> ICE
  TURN --> ICE
  subgraph "adapter (owns sockets)"
    ADP["I/O adapter<br/>sync · async · embedded"]
  end
  TURN -.push/pull.-> ADP
  ICE -.push/pull.-> ADP
  ADP -.datagrams.-> TURN
  ADP -.datagrams.-> ICE
```

Dependencies flow `core` ← `crypto` ← `stun` ← `turn`, with `ice` depending on both `stun`
(connectivity checks) and `turn` (relay candidates, via `CandidateGatherer`); nothing in
core or the protocol layers includes OS socket headers — all I/O is an adapter concern.
`byoio::transport` (the blocking-UDP adapter and `TlsStream`) is header-only too; it
depends on the protocol layers, and nothing depends on it.

## Namespaces

All code lives under the `byoio::` root namespace (short for **B**ring **Y**our **O**wn **I**/**O**,
the sans-IO design principle this library follows). The namespaces mirror the dependency layers:

| Namespace | Role |
| --- | --- |
| `byoio::core` | Sans-IO primitives: `Protocol` concept, `result`/`Error`, byte spans, bounds-checked `Cursor`/`Writer`, big-endian codec, `TransportAddress`, `Clock` |
| `byoio::crypto` | `CryptoProvider` concept (HMAC-SHA1/SHA256, SHA-256, MD5, CRC-32, `random_bytes`; every method `const`); `NullCrypto` for tests, `OpenSSLCrypto` default backend |
| `byoio::stun` | STUN (RFC 8489): message/attribute codec, message-type encoding, MESSAGE-INTEGRITY / -SHA256 / FINGERPRINT, short- and long-term auth key derivation, RFC 7983 demux, `stun:`/`stuns:` URI parsing + sans-IO `StunDiscovery`/`DnsResolver` |
| `byoio::turn` | TURN (RFC 8656):<br/>• message + attribute codec, ChannelData framing<br/>• sans-IO `TurnClient`/`TurnServer` state machines (Allocate/Refresh/Delete/CreatePermission/ChannelBind/Send/Data)<br/>• server enforces 401/437/440/441/442/443/486/508 + allocation/permission/channel expiry; a relay socket on an even port on request |
| `byoio::ice` | ICE (RFC 8445, M6-M11):<br/>• candidate model + priority/foundation (§5.1), pairing/pruning (§6.1.2)<br/>• `Checklist` scheduler (§6.1.4 frozen algorithm + §7.2.5.4 triggered checks)<br/>• new STUN attributes (PRIORITY/USE-CANDIDATE/ICE-CONTROL(LED\|LING)) added to `byoio::stun::attr`<br/>• `CheckClientTransaction` (per-pair check with retransmission)<br/>• `IceAgent` (Ta pacing, inbound checks, peer-reflexive learning, role conflict, nomination, trickle, ICE-lite, consent freshness, ICE restart)<br/>• `CandidateGatherer` (host/srflx/relay gathering, mDNS candidates draft opt-in)<br/>• SDP candidate-attribute parse/format (RFC 8839 §5.1, with opt-in mDNS `.local` support) |
| `byoio::transport` | Optional `TlsStream` memory-BIO engine (`byoio::transport::tls` CMake target); Blocking-UDP I/O adapter (examples/integration only): `UdpSocket`, `TransportAddress`↔`sockaddr`, `getaddrinfo` resolve, and `run_blocking_client`/`run_blocking_server` loop drivers that run a sans-IO machine over a real socket with retransmission timers via `poll_timeout` + `poll(2)` |
| `byoio::netsim` | `SimStreamNetwork`/`SimStreamSocket` ordered byte streams; Simulated-network NAT-traversal test fabric (M12: an adapter for tests, installed like every other target): `SimNetwork` (segments, address pools, virtual clock, link impairment, NAT-aware routing), `NatBox` (RFC 4787 mapping/filtering/port-assignment/refresh/hairpinning + RFC 3489 presets), `SimSocket`/`SimInterfaceEnumerator` adapters mirroring `byoio::transport`'s shape so every protocol layer above runs over it unmodified |

## Supported RFCs

| RFC | Title | Coverage |
| --- | --- | --- |
| 8489 | Session Traversal Utilities for NAT (STUN) | full codec (short- and long-term credentials, MESSAGE-INTEGRITY/SHA256, USERHASH, PASSWORD-ALGORITHMS, FINGERPRINT — sent and verified where the RFC requires); client + server state machines, with password-algorithm negotiation (§9.2) in both. Username anonymity (`USERHASH` in requests) is not negotiated — see conformance |
| 8656 | Traversal Using Relays around NAT (TURN) | codec + `TurnClient` + `TurnServer` (Allocate/Refresh/Permissions/Channels/Send/Data; 401/437/440/441/442/443/486/508; allocation/permission/channel expiry; an even relayed port on request, asked for by `TurnClient` (§7.1) and granted by `TurnServer` (§7.2)). The server provisions no reserved pair and honours no RESERVATION-TOKEN; the client asks for a pair and sends a token — see conformance |
| 7983 | Multiplexing Scheme Updates for SRTP/DTLS | demux `classify(first byte)` — STUN vs ChannelData vs DTLS/SRTP/ZRTP |
| 7064 | STUN URI | `stun:`/`stuns:` parsing (default ports 3478/5349, IPv4/bracketed IPv6) + sans-IO `StunDiscovery`/`DnsResolver` |
| 5769 | STUN Test Vectors | conformance (RFC 5769 vectors decoded + verified byte-exact) |
| 6062 | TURN TCP allocations | parsed by the codec; client/server flow not implemented |
| 8445 | Interactive Connectivity Establishment (ICE) | core algorithms + orchestration + gathering (M6-M11):<br/>• candidate model/priority/foundation, pairing/pruning<br/>• `Checklist` frozen/triggered-check scheduling<br/>• connectivity checks (client+server), role conflict, peer-reflexive learning<br/>• regular nomination (§8.1.1, the only nomination procedure RFC 8445 defines), concluding ICE<br/>• ICE-lite (§2.5/§6.2/§7.3.2, and §8.2's updated candidate list when both agents are lite and a component has several pairs: `peer_updated_candidates()` on the Controlled side, and on the Controlling side `updated_candidates_completed()` or `updated_candidates_failed()` once its application has reported the exchange), ICE restart (§9)<br/>• `CandidateGatherer` (host/srflx/relay, §5.1.1)<br/>Not yet: multi-stream sessions (one `IceAgent` per checklist today). "Aggressive nomination" is deliberately *not* a gap: RFC 8445 §8.1.1 deprecates it as legacy RFC 5245 behavior ("there is no longer a need" for it) and forbids nominating more than one pair per component outside an ICE restart |
| 6724 | Default Address Selection for IPv6 | cited by RFC 8445 §8.2 for a lite agent with several pairs for a component: `IceAgent` selects by the longest matching prefix (its Rule 8 of §5 and Rule 9 of §6, the prefix counted over the whole address), then by the pair priority, then by the two addresses sorted -- the part an agent with neither a policy table nor a routing table can apply |
| 8838 | Trickle ICE | `IceAgent` supports post-`Start()` incremental candidate addition + pairing/pruning and local/remote end-of-candidates signaling (M9b), opt-in via `IceAgentConfig::trickle`; `CandidateGatherer` is a natural trickle producer |
| 8839 | SDP Offer/Answer for ICE | `parse_candidate_attribute()`/`format_candidate_attribute()` for the `a=candidate:...` line grammar (§5.1, M9a), with opt-in mDNS `.local` name support (mDNS candidates draft, M11c); no SDP document parsing |
| 7675 | STUN Usage for Consent Freshness | `IceAgent` sends periodic post-completion Binding checks per component and reports `ConsentLost` after 30s (configurable) without a valid response, opt-in via `IceAgentConfig::consent` |
| (I-D) | mDNS candidates in ICE: `draft-ietf-mmusic-mdns-ice-candidates-03` (an Internet-Draft that expired in June 2022 without becoming an RFC; RFC 8828 is often cited for this, as earlier versions of this README did, but defines no mechanism) | `CandidateGatherer::mdns` opt-in assigns a random `<uuid>.local` name per host candidate + `MdnsRegistrar` adapter concept; `MdnsResolver` concept + `parse_candidate_attribute(..., allow_mdns=true)` for the receiving side (resolution itself is the application's job, M11c) |
| 4787 | NAT Behavioral Requirements for Unicast UDP | simulated (`byoio::netsim::NatBox`, M12): mapping/filtering behavior, port assignment, mapping refresh, hairpinning, binding timeout, all independently configurable, plus RFC 3489-style presets; used to drive `StunClientTransaction`/`TurnClient`/`CandidateGatherer`/`IceAgent` through the full NAT-traversal scenario matrix in-process |

A per-feature checklist with covered/partial/gap status lives in
[`docs/conformance.md`](docs/conformance.md).

## Layout

- `include/byoio/core/` — `Protocol` concept, `result`/`Error`, byte spans,
  bounds-checked `Cursor`/`Writer`, big-endian codec, `TransportAddress` with
  MAPPED-ADDRESS / XOR-MAPPED-ADDRESS value codecs and `operator<=>`, `Clock`.
- `include/byoio/crypto/` — `CryptoProvider` concept, `NullCrypto` (tests),
  `OpenSSLCrypto` (default backend).
- `include/byoio/stun/` — STUN message/attribute codec, message-type encoding
  (RFC 8489 App. A), MESSAGE-INTEGRITY / -SHA256 / FINGERPRINT helpers, short- and
  long-term auth key derivation, RFC 7983 demux, `uri.hpp` (STUN URI parsing +
  `StunDiscovery`/`DnsResolver`). Exposes `decode_header` + `for_each_attr` so TURN
  reuses them.
- `include/byoio/turn/` — TURN message + attribute codec, ChannelData framing, and the
  sans-IO `TurnClient` and `TurnServer` state machines; reuses the STUN header/TLV codec
  (`TurnClient`'s and `TurnServerAgent`'s larger private members are defined in `turn/detail/`).
- `include/byoio/ice/` — ICE (RFC 8445, M6-M11): `candidate.hpp` (`Candidate`,
  priority/foundation, optional `mdns_name`), `candidate_pair.hpp` (`CandidatePair`,
  pair priority, `IceRole`), `checklist.hpp` (`form_pairs`/`prune_pairs` + the stateful
  `Checklist` scheduler; `IceAgent` selects every check through its `next_check()`),
  `check.hpp` (connectivity-check message building/parsing + role-conflict resolution),
  `check_transaction.hpp` (`CheckClientTransaction`, per-pair check with
  retransmission), `agent.hpp` (`IceAgent`, the orchestration layer: trickle
  (RFC 8838), ICE-lite (§2.5), consent freshness (RFC 7675), and ICE restart (§9);
  the definitions of its larger private members are in `ice/detail/agent_*.hpp`),
  `gather.hpp` (`CandidateGatherer`: host/srflx/relay candidate gathering,
  `InterfaceEnumerator` adapter concept, mDNS candidates draft opt-in), `mdns.hpp`
  (`MdnsRegistrar`/`MdnsResolver` adapter concepts + `generate_mdns_name(crypto)`),
  `sdp_candidate.hpp` (RFC 8839 §5.1 `a=candidate:...` string parse/format, with
  opt-in mDNS `.local` name support), `relay_bridge.hpp` (`RelayBridge`: an
  `IceAgent`'s relay-local outbound datagrams to `TurnClient` commands, and
  `DataFromPeer` events back to agent inbound datagrams). New PRIORITY/USE-CANDIDATE/
  ICE-CONTROL(LED|LING) attributes live in `byoio/stun/attr.hpp` alongside the existing
  STUN attributes, since ICE checks are plain STUN Binding messages.
- `include/byoio/transport/` — `blocking_udp.hpp`: the blocking-UDP adapter (`UdpSocket`,
  address conversions, `run_blocking_client`/`run_blocking_server`), and
  `tls_stream.hpp`: `TlsStream`, TLS over OpenSSL memory BIOs
  (`byoio::transport::tls`, when `BYOIO_CRYPTO=openssl`).
- `include/byoio/netsim/` — simulated-network NAT-traversal test fabric (M12;
  installed like every other target): `network.hpp` (`SimNetwork`: segments,
  address pools, virtual clock, link impairment, NAT-aware two-phase
  ascend/search-downward routing), `nat.hpp`
  (`NatBox`: RFC 4787 mapping/filtering/port-assignment/mapping-refresh/hairpinning,
  `NatPresets::{full_cone,restricted_cone,port_restricted_cone,symmetric}`),
  `socket.hpp` (`SimSocket`/`SimInterfaceEnumerator`, mirroring `byoio::transport`'s
  shape and `byoio::ice::InterfaceEnumerator` respectively), `stream.hpp`
  (`SimStreamNetwork`/`SimStreamSocket`: ordered byte streams, for TURN over TCP/TLS;
  see `docs/stream-simulation.md`), `ice_interface_adapter.hpp`
  (`IceInterfaceEnumeratorAdapter`, the one file here that includes `byoio::ice`),
  `time.hpp`/`detail/xorshift64.hpp` (shared virtual-clock aliases + deterministic
  PRNG). The target links only `byoio::core` -- deliberately protocol-agnostic, like
  `byoio::transport`; a user of `ice_interface_adapter.hpp` adds `byoio::ice`.
- `src/openssl_crypto.cpp` — OpenSSL 3.0 backend: HMAC-SHA1/SHA256 and SHA-256/MD5 via
  libcrypto, plus in-house CRC-32 (poly 0xEDB88320).
- `tests/` — doctest unit + integration tests (doctest is vendored under `third_party/`),
  including the M12 `byoio::netsim` fabric/NAT-box tests (`netsim_network_tests`,
  `netsim_nat_tests`), protocol-over-NAT tests (`netsim_stun_tests`,
  `netsim_turn_tests`), the full ICE NAT-traversal scenario matrix
  (`ice_nat_sim_tests`), and TURN over simulated and real TCP/TLS streams
  (`netsim_stream_tests`, `netsim_turn_stream_tests`, and
  `asio_turn_stream_tests` with `-DBYOIO_BUILD_ASIO_TESTS=ON`).
- `fuzz/` — libFuzzer targets: decoders (`stun_decode_fuzz`,
  `turn_decode_fuzz`, `channel_data_fuzz`, `turn_stream_fuzz`) and stateful
  drivers (`stun_client_stateful_fuzz`, `ice_agent_stateful_fuzz`,
  `turn_server_stateful_fuzz`); gated behind `-DBYOIO_BUILD_FUZZ=ON`
  (Clang only).
- `examples/` — blocking-UDP STUN binding client + server + a loopback integration test
  (`stun_loopback_test`), a self-contained TURN echo loopback test (`turn_echo`) that
  runs the full client+server stack with no external server, a coturn TURN
  integration test (`turn_coturn_test`), a self-contained ICE echo loopback test
  (`ice_echo`: `CandidateGatherer` + two `IceAgent`s over real loopback UDP), and a
  libnice interop test (`ice_nice_interop_test`, skips if libnice isn't available),
  all driven by `byoio::transport`; `examples/asio/` holds asynchronous STUN
  counterparts on Boost.Asio (`-DBYOIO_BUILD_ASIO_EXAMPLES=ON`).
- `docs/` — `conformance.md`: the RFC conformance matrix checklist;
  `stream-simulation.md`: the simulated TCP/TLS streams TURN is tested over.

## Build

Requires C++20, CMake 3.22+, and OpenSSL 3.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### Options

| Option | Default | Description |
| --- | --- | --- |
| `BYOIO_WARNINGS_AS_ERRORS` | `ON` | `-Wall -Wextra -Wpedantic -Werror` |
| `BYOIO_BUILD_TESTS` | `ON` | doctest unit + integration suites |
| `BYOIO_BUILD_EXAMPLES` | `OFF` | blocking-UDP STUN client/server + loopback test |
| `BYOIO_BUILD_ASIO_TESTS` | `OFF` | real TCP/TLS stream tests via Boost.Asio and the coturn interop tests; requires `BYOIO_BUILD_TESTS` |
| `BYOIO_BUILD_INTERLEAVE_TESTS` | `OFF` | the TURN client's interleaving test: one case, about twenty-two seconds in Debug and about eighty-three seconds under the sanitizers; requires `BYOIO_BUILD_TESTS` |
| `BYOIO_BUILD_ASIO_EXAMPLES` | `OFF` | asynchronous Boost.Asio STUN client/server + loopback test |
| `BYOIO_BUILD_NETNS_TESTS` | `OFF` | Linux namespace NAT/netem integration; requires ASIO examples |
| `BYOIO_BUILD_FUZZ` | `OFF` | libFuzzer targets (Clang only; ASan+UBSan folded in) |
| `BYOIO_SANITIZERS` | `OFF` | whole-build ASan + UBSan |
| `BYOIO_COVERAGE` | `OFF` | code coverage instrumentation + `byoio-coverage` report target |
| `BYOIO_CRYPTO` | `openssl` | crypto backend; `none` disables the OpenSSL backend |

Build and run everything (unit tests + loopback integration):

```sh
cmake -S . -B build -DBYOIO_BUILD_EXAMPLES=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Fuzz + sanitizers (Clang):

```sh
cmake -S . -B build-clang -DCMAKE_CXX_COMPILER=clang++ \
      -DBYOIO_BUILD_FUZZ=ON -DBYOIO_SANITIZERS=ON
cmake --build build-clang -j
ctest --test-dir build-clang --output-on-failure   # includes short fuzz regression runs
```

Code coverage report (Clang source-based; GCC gcov fallback):

```sh
cmake -S . -B build-cov -DCMAKE_CXX_COMPILER=clang++ -DBYOIO_COVERAGE=ON
cmake --build build-cov -j
cmake --build build-cov --target byoio-coverage   # ctest + llvm-profdata merge + llvm-cov report
# HTML report: build-cov/coverage-report/index.html
```

Supported toolchains: GCC 13+ and Clang 17+ for the full build. The header-only
core/crypto/stun/turn/ice/netsim libraries are portable C++20 and are expected to build
with MSVC 2022 17.6 and later (CI builds and tests the suites with the
`windows-latest` MSVC toolchain, currently VS 2026), but `byoio::transport`'s
blocking-UDP adapter (and the examples
that use it, gated behind `BYOIO_BUILD_EXAMPLES`) use POSIX-only headers
(`arpa/inet.h`, `sys/socket.h`, `poll.h`, `unistd.h`) and have not been verified on
MSVC/Windows. On MSVC a translation unit that instantiates these headers as
heavily as the tests do needs `/bigobj` (the compiler's remedy for its
`C1128`, more sections than an object file holds by default); the tree's CMake
scripts set it for everything they build.

Where that is checked: CI builds with the compilers `ubuntu-latest` ships (GCC
15.2 and Clang 21.1 in December 2026) and with MSVC. The two lower bounds are not
in CI. They were last checked by hand on 2026-12-05: GCC 13.3 on Ubuntu 24.04,
and Clang 17.0.6, which built the full tree, examples included, with no warnings
and every test passing that needs no external fixture.

### Install + pkg-config

```sh
cmake -S . -B build && cmake --build build -j
cmake --install build          # installs headers + exported byoio:: targets + byoio.pc
pkg-config --cflags --libs byoio
```

Consuming via CMake `find_package`:

```cmake
find_package(byoio CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE byoio::stun byoio::turn byoio::ice byoio::crypto::openssl)
```

## Using this as a dependency

This is a `0.25.2`, pre-1.0 library:

- No API/ABI stability guarantees yet -- expect breaking changes between minor versions.
- Pin an exact tag or commit for anything beyond local experimentation; don't float on `master`.

Three ways to consume it, depending on your build setup:

### FetchContent

```cmake
include(FetchContent)
FetchContent_Declare(byoio
  GIT_REPOSITORY https://github.com/vitk/byoio-ice-cpp.git
  GIT_TAG        <commit-or-tag>)   # pin, per the versioning note above
set(BYOIO_BUILD_TESTS OFF CACHE BOOL "" FORCE)   # see footgun below
FetchContent_MakeAvailable(byoio)

target_link_libraries(my_app PRIVATE byoio::stun byoio::turn byoio::ice byoio::crypto::openssl)
```

### Vendored submodule + `add_subdirectory`

```cmake
set(BYOIO_BUILD_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/byoio-ice-cpp)
```

- **Footgun**: `BYOIO_BUILD_TESTS` defaults `ON` (it's meant for this repo's own
  development builds). A plain `add_subdirectory()` without overriding it also runs
  this library's `enable_testing()` + `add_subdirectory(tests)`, registering all 25 of
  its own doctest suites inside *your* build. Set `BYOIO_BUILD_TESTS=OFF` (as above)
  before vendoring it. `BYOIO_BUILD_EXAMPLES` already defaults `OFF`, so no action is
  needed there.

### Installed package (`find_package` / pkg-config)

Build once, install, then consume from any CMake or pkg-config-based project -- see
[Install + pkg-config](#install--pkg-config) above for the exact commands.

### Choosing a crypto backend

- Default (`-DBYOIO_CRYPTO=openssl`): adds `byoio::crypto::openssl`, a *compiled* target
  that links real OpenSSL 3 (`libcrypto`) -- a genuine build/link dependency, unlike the
  header-only protocol targets.
- `-DBYOIO_CRYPTO=none`: skips the OpenSSL backend entirely. Bring your own
  `CryptoProvider`-concept type instead (see
  [`include/byoio/crypto/README.md`](include/byoio/crypto/README.md)) if you want to
  avoid an OpenSSL dependency altogether. A custom provider must define all six
  methods, including `random_bytes` (added in v0.14.0), **and every method must be
  `const`** (required since v0.15.0; before that the concept accepted non-`const`
  methods, so a provider written for an earlier release fails
  `static_assert(CryptoProvider<...>)` until `const` is added).
  - Requires `-DBYOIO_BUILD_TESTS=OFF`: every test target links `byoio::crypto::openssl`
    directly, so configuring `BYOIO_CRYPTO=none` with tests on (the default) fails fast
    with an explicit error rather than a cryptic missing-target one.

## Usage

Except where noted otherwise (e.g. the `stun_binding_client`/`stun_server` examples, which
are real, runnable programs under `examples/`), the snippets below are illustrative
fragments excerpted to show each API's shape -- some elide setup (e.g. `server_addr`,
`creds`) or use placeholder comments for wire bytes -- not standalone, compilable
programs.

They are compiled, though. Every C++ code block in this README, in
`docs/stream-simulation.md` and in the headers' READMEs is copied line for line
into `tools/api_fixtures/05_documented_usage.cpp` and compiled against the
public headers on every push, with `-Wall -Wextra -Werror` and with g++ and
clang++ (`tools/check_api_use.py check`, which fails if a snippet changes
without its copy, or a block is added without one). What a snippet elides is
set up around the copy. The headers are the ones a reader includes for what
the snippet names: the include it shows, and where it shows none, that of the
first type it names; whatever else it uses has to come through those. So this
covers what the snippets use and nothing more: that each public header
compiles when it is included alone is the header check's, below.

### Decode / encode a STUN message

```cpp
#include "byoio/stun/codec.hpp"

auto buf = /* 20-byte STUN datagram from the wire */;
auto r = byoio::stun::decode(byoio::core::to_span(buf));
if (r) {
  const auto& m = r.value();
  handle(m.method, m.cls, m.txn_id, m.attrs);  // what the datagram said
}
```

### STUN Binding client over blocking UDP

`examples/stun_binding_client.cpp` resolves a server, runs one Binding transaction
(with FINGERPRINT) over the blocking-UDP loop, and prints the server-reflexive address:

```sh
./build/examples/stun_binding_client stun.l.google.com 19302   # -> srflx = <your-addr>:<port>
```

The sans-IO core + adapter split:

```cpp
byoio::stun::StunClientTransaction<> client;
byoio::stun::StunClientCmd cmd;
cmd.server = server_addr;
cmd.fingerprint = true;
// run_blocking_client() resyncs the machine's value clock and calls
// client.handle_write(cmd) itself (in that order, so the first request's
// retransmit timer is armed from a fresh clock), then drains
// client.poll_write() -> sendto(server), waits for a response ->
// client.handle_read(), retransmits on timeout, and returns
// std::optional<StunClientEvent> — the final event (Success/Error/
// AlternateServer/Timeout), or nullopt if the deadline elapsed.
run_blocking_client(client, sock, server_addr, std::move(cmd), deadline);
```

### STUN Binding server over blocking UDP

`examples/stun_server.cpp` binds a UDP port and answers Binding requests with
XOR-MAPPED-ADDRESS (idempotent via the agent's 40 s transaction cache):

```sh
./build/examples/stun_server 3478 &
./build/examples/stun_binding_client 127.0.0.1 3478   # -> srflx = 127.0.0.1:<port>
```

### STUN Binding with asynchronous Boost.Asio

[`examples/asio`](examples/asio/README.md) contains an async client and server,
plus a shared adapter demonstrating packet ownership, queued sends, protocol
timers, and cancellation. Enable `BYOIO_BUILD_ASIO_EXAMPLES=ON`; Boost is only
required for this optional build. These examples run on one event-loop thread.

### TURN client (sans-IO; adapter drives handle_*/poll_*)

```cpp
byoio::turn::TurnClient<> tc{server_addr, creds};

tc.handle_write({.kind = byoio::turn::TurnClientCmd::Kind::Allocate});
// adapter drains tc.poll_write() -> sendto(server)
// adapter reads response -> tc.handle_read(dg)
// adapter drains tc.poll_read() -> Allocated event with relayed/srflx/lifetime
```

### TURN server (sans-IO; adapter executes ServerActions)

```cpp
byoio::turn::TurnServerAgent<> server{&creds};
// adapter reads a client datagram -> server.handle_read({from, bytes})
// adapter drains server.poll_write() -> sendto(client)   (responses)
// adapter drains server.poll_read()  -> execute ServerAction (AllocateRelaySocket,
//   InstallPermission, BindChannel, SendToPeer, FreeRelaySocket, ...)
// adapter feeds results back -> server.handle_event(RelaySocketBound{...})
```

### STUN URI + DNS discovery

```cpp
auto uri = byoio::stun::parse_stun_uri("stun:stun.example.org").value();
// uri.host == "stun.example.org", uri.port == 3478, uri.secure == false

byoio::stun::StunDiscovery discovery;
discovery.handle_write({byoio::stun::StunDiscoveryCmd::Kind::Start, uri});
// adapter polls discovery.poll_event() -> ResolveRequest{uri}, resolves it via a
// DnsResolver (getaddrinfo / SRV), and pushes back:
discovery.handle_read({{resolved_addr}, byoio::core::Error{}});
auto out = discovery.poll_read();   // -> Discovered{addresses}
```

### Candidate gathering (sans-IO; adapter drives handle_*/poll_*)

`CandidateGatherer` turns an adapter-supplied interface list (and, if
configured, STUN/TURN servers) into `Candidate`s, decoupled from `IceAgent`:
the application drains its output and feeds `IceAgent` itself.

```cpp
byoio::ice::GatherConfig gcfg;
gcfg.stun_servers = {{stun_server_addr}};
gcfg.turn_servers = {{turn_server_addr, "user", "pass"}};
// gcfg.mdns = true;  // mDNS candidates draft: hide host addresses behind .local names

byoio::ice::CandidateGatherer<> gatherer{gcfg};
gatherer.handle_write(byoio::ice::start_gathering());
// adapter drains gatherer.poll_event() -> EnumerateInterfaces (call getifaddrs()) /
// RegisterMdnsName (publish "<name>.local" via mDNS), and pushes interfaces back:
gatherer.handle_write(byoio::ice::supply_interfaces({{iface_addr}}));

// adapter loop: drains gatherer.poll_write() -> sendto(out.local, out.to) for the
// internal StunClientTransaction/TurnClient traffic, delivers responses via
// gatherer.handle_read({local, from, bytes}), drives gatherer.handle_timeout(now),
// and drains gatherer.poll_read() for GatheredCandidate{Candidate|Complete} --
// feed each Candidate into agent.handle_write(add_local_candidate(c)), and once
// Complete arrives, call agent.handle_write(local_candidates_done()).
```

### ICE agent (sans-IO; adapter drives handle_*/poll_*)

By default all candidates are added before `Start`; set
`IceAgentConfig::trickle = true` to keep adding candidates afterward (the
natural pairing for `CandidateGatherer`, which produces candidates
incrementally) and signal `local_candidates_done()`/`remote_candidates_done()`
once each side's generation is complete (RFC 8838). Set
`IceAgentConfig::lite = true` for an ICE-lite agent, `consent = true` for
RFC 7675 consent freshness, and send `restart_ice(new_local, new_remote)` for
an RFC 8445 §9 ICE restart:

```cpp
byoio::ice::IceAgentConfig cfg;
cfg.local = {"aufrag", "apwd"};
cfg.remote = {"bufrag", "bpwd"};   // learned out of band (e.g. SDP)
cfg.role = byoio::ice::IceRole::Controlling;
cfg.tiebreaker = /* random */ 0x1122334455667788ull;

byoio::ice::IceAgent<> agent{cfg};
agent.handle_write(byoio::ice::add_local_candidate(host_candidate));
agent.handle_write(byoio::ice::add_remote_candidate(peer_candidate));
agent.handle_write(byoio::ice::start_ice_checks());

// adapter loop: drains agent.poll_write() -> sendto(out.local, out.to),
// delivers received datagrams -> agent.handle_read({local, from, bytes}),
// drives agent.handle_timeout(now) off agent.poll_timeout(), and drains
// agent.poll_event() for Nominated{component, local, remote} / Completed / Failed.
```

## Testing

Sans-IO makes the protocol logic trivially testable, so tests are first-class and run
with no sockets under a fake clock:

- **Codec round-trips**: `encode(decode(x)) == x` across the attribute set and both
  address families.
- **RFC conformance vectors**: RFC 5769 (STUN) and RFC 8489 Appendix B.1 (long-term auth
  with MESSAGE-INTEGRITY-SHA256 + USERHASH) decoded and re-encoded byte-exact. The B.1
  vector uses the erratum-corrected form (verified erratum EID 6268: the original had a
  wrong message-length field and was missing the required PASSWORD-ALGORITHM attribute).
- **State-machine integration**: `TurnClient` driven with canned server datagrams and a fake clock:
  - Allocate success/401-reauth/300-alternate/403-forbidden/timeout
  - Refresh+Delete, CreatePermission success+440, ChannelBind, Send/Data, ChannelData send+receive
  - The permission/channel/allocation refresh/expiry timers
  - Generic errors carry the server's REASON-PHRASE (e.g. a 403 "Forbidden IP") into `Error::message`
  - An even relayed port asked for: EVEN-PORT with either R bit, after a 401
    and a 438 too; the combinations refused; the token of a success in
    `Allocated`; a 508 reported and the client Idle again
- **TURN server integration**: `TurnServerAgent` driven with canned client messages, a
  fake relay adapter (records `ServerAction`s, replays `TurnServerEvent`s), and a fake clock:
  - Allocate success with XOR-RELAYED-ADDRESS + deferred relay bind, on an even port
    when EVEN-PORT with R = 0 asks for one
  - Error codes 437/440/441/442/443/486/508
  - CreatePermission/ChannelBind, Send indication → SendToPeer, ChannelData
  - Peer Data indication / ChannelData relay
  - Retransmission idempotency, 401/441 long-term auth, allocation/permission expiry
- **STUN URI + discovery**: parser cases and the `StunDiscovery` machine driven with a
  `FakeDnsResolver`.
- **ICE**: covers the full stack from pure data structures to full-agent convergence:
  - Candidate priority/foundation worked examples, pair-priority formula checks, checklist forming/pruning
  - `Checklist` scheduler: frozen-algorithm initial states, ordinary/triggered check
    selection (including `next_triggered_check()` never falling back
    to Waiting/Frozen), success-triggered unfreezing, state transitions
  - `CheckClientTransaction` driven with canned peer responses and a fake clock:
    success, role conflict vs. generic error, retransmission, timeout
  - Full two-`IceAgent` (controlling+controlled) end-to-end convergence, including a
    both-sides-Controlling role-conflict scenario and a responder learning its peer as
    a peer-reflexive candidate
  - Trickle ICE: candidates added after `Start()`, deferred Failed detection until both
    sides signal end-of-candidates, redundant-pair pruning on trickled candidates
  - SDP candidate-attribute parser/formatter: round-trips, IPv4/IPv6 literals with `::`
    compression, malformed input rejection
  - ICE-lite: Controlled role (peer_is_lite opts into the §6.2 both-lite Controlling side), host-only candidate restriction, no generated checks (§2.5), §7.3.2 nomination acceptance, convergence
    against a full peer; both-lite with several pairs: the selection by the longest shared
    prefix from both ends, the Controlled side completing on the Controlling side's
    updated candidate list (§8.2), and the Controlling side on its application's report
    of that exchange; each list names the ufrag of its session and each report the id
    of its exchange, so that one of a session before a restart is refused
  - Consent freshness: healthy periodic checks vs. `ConsentLost` once the peer goes
    silent past the timeout
  - ICE restart: state reset under fresh credentials followed by a second convergence,
    including resetting an in-flight ordinary/consent check without crashing
  - Robustness to malformed/unexpected input at the `IceAgent` level (non-STUN/undecodable
    datagrams, an unrecognized transaction id, a non-role-conflict error response, a
    check that times out with no response) -- each correctly ignored or failing just
    the affected pair without disrupting the rest of the checklist
  - A Succeeded-but-unnominated pair correctly reports Running rather than a premature
    Failed (the controlled side never self-nominates, so the checklist can't yet tell
    "waiting for the peer's nomination" from "nothing left to try")
- **Candidate gathering**: `CandidateGatherer` driven with a fake interface list and a fake clock:
  - Host candidates from adapter-supplied interfaces (loopback/link-local filtering, opt-in)
  - Server-reflexive candidates from canned STUN Binding responses: success, error, a
    server that never responds still lets `Complete` fire once given up, multiple
    interfaces each getting their own candidate
  - Relay candidates from canned TURN Allocate responses: success with srflx as the
    related address, error, a slow TURN server not blocking a STUN server's candidate
  - mDNS name assignment (mDNS candidates draft; opt-in, distinct names per
    interface, no `RegisterMdnsName` request when disabled)
  - Separately: `generate_mdns_name()`/`has_mdns_suffix()` tested directly for
    format/determinism/uniqueness; `sdp_candidate.hpp`'s mDNS parsing/formatting tested
    for round-trips and correct rejection of non-`.local` FQDNs
- **Loopback integration**: `stun_loopback_test` runs the blocking-UDP STUN server in a
  thread and a Binding client in the main thread over real loopback UDP with OpenSSL
  crypto, asserting the server-reflexive address matches the client's local address.
- **TURN echo loopback**: `turn_echo` runs the full TURN client+server stack over real
  loopback UDP with OpenSSL — a `TurnServerAgent` with a real relay adapter (binds UDP
  relay sockets, relays client<->peer data) in a server thread, and a `TurnClient` in the
  main thread that allocates, ChannelBinds to a local echo peer, sends ChannelData
  "cafebabe", and asserts the echo round-trips back as a `DataFromPeer` event, then
  Refreshes and Deletes. Self-contained — no external coturn required.
- **coturn interop**: `turn_coturn_test` exercises the full TURN allocation lifecycle
  (Allocate/401-reauth, CreatePermission, ChannelBind, client→peer ChannelData,
  peer→client DataFromPeer, Refresh, Delete) against a real coturn server with real
  OpenSSL HMAC.  Env-configurable (`BYOIO_COTURN_HOST/PORT/USER/PASS/REALM`); skips
  (ctest exit 77) if coturn is not reachable.
  See [Running the coturn interop test](#running-the-coturn-interop-test) below.
- **coturn authentication interop** (`byoio_coturn_auth_interop`, with `BYOIO_BUILD_ASIO_TESTS=ON`):
  `tests/run_coturn_auth.py` starts a private coturn on a free loopback port and checks the
  long-term credential mechanism (RFC 8489 §9.2) against it in both roles -- this library's
  Binding and TURN clients against a coturn server, and coturn's own `turnutils_uclient`
  against this library's server, which it asks for an even relayed port (RFC 8656 §7.2) and
  then uses the allocation of. For the password algorithms, which no third-party
  implementation was found to have, it runs a peer written from the RFC's text alone
  (`tests/interop_auth/rfc8489_peer.py`), in both roles too. It reads every datagram from the
  wire with a reader written from the RFC (`tests/interop_auth/`), never through the library's
  decoder, and its twenty-six scenarios took thirteen to twenty-two seconds in three runs here:
  longer when coturn's client happens to draw channel numbers this server can bind, which lets
  its session run to the end. It skips (ctest exit 77) when
  `turnserver` or `turnutils_uclient` is not on `PATH`, and CI's coturn job fails on a skip.
  What it verifies and what it does not is in the conformance matrix, under
  [Interoperability with coturn](docs/conformance.md#interoperability-with-coturn) and
  [The password algorithms against a scripted peer](docs/conformance.md#the-password-algorithms-against-a-scripted-peer).
- **ICE echo loopback**: `ice_echo` gathers a host candidate on each side via
  `CandidateGatherer` from a real loopback UDP socket, exchanges candidates/credentials
  in-process, and runs two `IceAgent`s (trickle-enabled) to Completed over real
  loopback UDP -- the ICE analog of `turn_echo`. Self-contained, no external server.
- **libnice interop**: `ice_nice_interop_test` spawns libnice's `sdp-example` binary as
  a subprocess (not a build dependency -- see [Conformance notes](#conformance-notes)):
  - Exchanges base64-encoded RFC 8839 SDP over its stdin/stdout
  - Gathers a real (not loopback) host candidate on each side, since libnice skips
    loopback like this library does
  - Skips (ctest exit 77) if libnice's `sdp-example` isn't found; set `BYOIO_NICE_AGENT`
    to its path to run it for real
  - Verified to converge to `Completed` against a real libnice 0.1.21 build
- **Simulated-network NAT traversal (M12)**: all deterministic, in-process, no real
  sockets or wall-clock time:
  - `netsim_network_tests`/`netsim_nat_tests`: the `SimNetwork` fabric and `NatBox`
    directly (every RFC 4787 axis, the RFC 3489 presets, double-NAT chains, hairpinning)
  - `netsim_stun_tests`/`netsim_turn_tests`: the real `StunClientTransaction`/
    `StunServerAgent` and `TurnClient`/`TurnServerAgent` state machines driven over it,
    confirming gathered server-reflexive/relay addresses are genuinely usable under
    each NAT type
  - `ice_nat_sim_tests`: `CandidateGatherer` + `IceAgent` unmodified across the full
    scenario matrix -- no-NAT control, Full/Restricted/Port-Restricted Cone, same-LAN
    (bypasses the NAT entirely), hairpinning on/off, double-NAT/NAT444 chains, consent
    freshness vs. a short NAT binding timeout, port-assignment-independent gathering,
    a lossy/latent path
  - The two scenarios that matter most for correctness: both peers behind independent
    Symmetric NATs correctly reporting `Failed` without TURN and `Completed` via
    relayed candidates with it
- **Crypto vectors**: HMAC-SHA1 (RFC 2202), HMAC-SHA256 (RFC 4231), SHA-256, MD5,
  CRC-32 (`0xCBF43926`) verified against OpenSSL.
- **Fuzz**: libFuzzer on `stun::decode`, `turn::decode`, `turn::decode_channel_data`,
  and incremental TURN stream framing
  to ensure no panics/OOB on arbitrary input (mirrors the RFC's "silently discard"
  requirement).
- **Coverage**: `-DBYOIO_COVERAGE=ON` instruments the build (Clang source-based via
  `-fprofile-instr-generate -fcoverage-mapping`, GCC gcov fallback) and the `byoio-coverage`
  target runs ctest, merges profiles, and emits a text + HTML line/region/branch report.
  The pre-stream baseline library-header coverage was ~93.7% lines / ~81.8% branches;
  these figures have not yet been recalculated for the stream additions. Remaining gaps are
  mostly hard-to-trigger crypto-failure paths (e.g. `add_message_integrity` itself
  failing) and header-only multi-translation-unit coverage-merge artifacts (llvm-cov
  warns of "mismatched data" for inline functions instantiated in more than one test
  binary, e.g. `CheckClientTransaction<CP>` used directly by
  `ice_check_transaction_tests` and indirectly via `IceAgent` in `ice_agent_tests`),
  not untested behavior.

The base build has 26 doctest unit/integration suites, including two stream
transport suites, and two programs with no test of their own in the build,
`byoio_interop_auth_client` and `byoio_interop_auth_server` (they need nothing
beyond the headers, so they build wherever tests do, except with MSVC).
`BYOIO_BUILD_ASIO_TESTS=ON` adds four real-socket/coturn checks: one Boost.Asio
stream suite and three coturn interop tests.
`BYOIO_BUILD_INTERLEAVE_TESTS=ON` adds a 27th suite,
`byoio_turn_client_interleave_tests`: one case, as long as its depth -- three
events in a Debug build (about twenty-two seconds, about eighty-three seconds
under the sanitizers), four where `NDEBUG` is defined. CI leaves it off, for its time;
tools/README.md says how it is run instead. M11 added `byoio_ice_gather_tests` and `byoio_ice_mdns_tests`; M12
added `byoio_netsim_network_tests`, `byoio_netsim_nat_tests`, `byoio_netsim_stun_tests`,
`byoio_netsim_turn_tests`, and `byoio_ice_nat_sim_tests`; M13 added
`byoio_stun_auth_tests`. The Clang build adds 7
libFuzzer regression runs plus 2 deterministic seed-reachability checks. With `-DBYOIO_BUILD_EXAMPLES=ON` the build adds the
`blocking_udp_clock_test` and `blocking_udp_socket_test` (the UDP adapter's own
checks), `stun_loopback_test`, `turn_echo`, `turn_coturn_test`, `ice_echo`, and
`ice_nice_interop_test` entries (`turn_coturn_test`/`ice_nice_interop_test` skip via
`SKIP_RETURN_CODE 77` if coturn/libnice aren't reachable; `turn_echo`/`ice_echo` are
self-contained). An ASan+UBSan build is green with no sanitizer trips.
clang-format is enforced in CI ([ci.yml](.github/workflows/ci.yml), which also
runs the gcc/clang build matrix, sanitizer, fuzz-smoke, and coverage jobs, and
the tests of the repository's own tools under `tools/`). Every public header
is compiled there in a translation unit of its own, with g++ and clang++, so
that a header can be included alone (`tools/check_headers.py`; see
[tools/README.md](tools/README.md)). What a consumer writes on top of the
headers is compiled there too (`tools/check_api_use.py`): every default
argument left out, every class template written as `X<>`, every
configuration type with one field set, a type of a consumer's own for every
concept, the snippets of the Markdown as written, and the writings the
headers refuse, which must not compile. Every phrase in double quotes next to
an RFC citation is checked against the cached text of that RFC
(`tools/check_rfc_quotes.py`).
clang-tidy runs in CI as a blocking job (`--warnings-as-errors=*` on the
command line; `.clang-tidy` itself keeps the advisory defaults for local
runs).

### Running the coturn interop test

The `turn_coturn_test` requires a running coturn with long-term credentials and
loopback peers enabled. Start coturn on an ephemeral port:

```sh
turnserver --no-cli --no-tls --no-dtls \
  --listening-port=13478 --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
  --external-ip=127.0.0.1 --realm=example.org --user=alice:secret \
  --lt-cred-mech --min-port=49160 --max-port=49200 --allow-loopback-peers \
  --pidfile=/tmp/turnserver-test.pid
# (--pidfile keeps a userland run from warning about /var/run permissions;
#  kill the server again afterwards.)
```

Then run the test against it — note `BYOIO_COTURN_PORT`: ctest does not
inherit the server's port, and the test defaults to 3478, so without the
variable the test silently SKIPs even with the server running:

```sh
BYOIO_COTURN_PORT=13478 ctest -R turn_coturn_test --output-on-failure
# or directly:
BYOIO_COTURN_PORT=13478 ./build/examples/turn_coturn_test
```

If coturn is not reachable the test skips (ctest exit 77). Override the endpoint
and credentials via `BYOIO_COTURN_HOST`, `BYOIO_COTURN_PORT`, `BYOIO_COTURN_USER`,
`BYOIO_COTURN_PASS`, and `BYOIO_COTURN_REALM`.

**If a system-wide coturn is already running on the default port (3478)** without
`--allow-loopback-peers`, `turn_coturn_test` will *not* skip -- it reaches a real
server, so it runs and fails instead (the test only skips when coturn is entirely
unreachable). Observed failure modes against a restrictive default instance:

- `got TURN error code 403: Forbidden IP` on the very first Allocate -- the
  server's policy rejects loopback allocations outright.
- A timeout waiting for `PermissionOk` after a successful Allocate -- a coturn
  that allocates for loopback clients but still blocks `CreatePermission` to a
  loopback peer (the CVE-2020-26262 mitigation; the predecessor to outright
  rejecting the allocation).

Both are the external coturn daemon's own access-control policy, not a defect in
this library. Confirmed by running the dedicated `--allow-loopback-peers`
instance above on an alternate port and pointing the test at it with
`BYOIO_COTURN_PORT=13478`: the full Allocate/CreatePermission/ChannelBind/
Data/Refresh/Delete lifecycle passes in milliseconds. If `ctest -R
turn_coturn_test` fails on a given machine, start the dedicated instance and
re-run with `BYOIO_COTURN_PORT` (and `BYOIO_COTURN_HOST` if remote) pointed at
it, rather than treating the failure as a library regression.

### RFC reference tooling

`tools/rfc_tool.py` fetches the IETF's own plaintext RFCs into a local,
gitignored cache (`tools/rfcs/cache/`) and provides line-accurate `toc`,
`section`, `grep`, and `search` commands (page boilerplate stripped) instead
of re-fetching/re-rendering the same document repeatedly during development.
See [tools/README.md](tools/README.md) for usage; `tools/rfcs/manifest.json`
is the committed, curated list of RFCs this project cares about.

## Conformance notes

- **MESSAGE-INTEGRITY** (HMAC-SHA1) and **FINGERPRINT** (CRC-32 ⊕ `0x5354554E`) are
  computed over `[0, attr_start)` excluding the attribute's own TLV header, with the
  message length field patched to point to the end of the attribute (RFC 8489
  §14.5) and clamped to `0xFFFF`, this library's own bound on a 16-bit field.
- **MESSAGE-INTEGRITY-SHA256** uses the body-length (excluding the 20-byte header)
  convention, confirmed against the erratum-corrected RFC 8489 B.1 vector.
- **PASSWORD-ALGORITHM** value is 4 bytes for MD5 and SHA-256 (algorithm, then a
  parameters length of 0) per RFC 8489 §14.12 — a detail the original B.1 vector
  got wrong.
- **ICMP** attribute (RFC 8656 §18.13) wire layout is
  `Reserved(2) + ICMP Type(1) + ICMP Code(1) + Error Data(var)` — the byte order was
  caught by a full-text RFC read, not by self-consistent round-trip tests alone.
- **TransportAddress** has `operator<=>` so it can key the permissions map.
- **libnice** is used only as an external interop test partner (`ice_nice_interop_test`
  spawns its `sdp-example` binary as a subprocess), never as a build dependency -- its
  GLib-mainloop/callback I/O model doesn't fit this library's push/pull sans-IO
  `Protocol` concept, and pulling in GLib would break the project's zero-heavy-deps
  design. The exchange itself follows libnice's own `sdp-example.c` protocol
  (base64-encoded RFC 8839 SDP over stdin/stdout, matching `nice_agent_generate_local_
  sdp()`'s exact line format since its parser is a simple line-splitter). Verified
  against a real libnice 0.1.21 build (`BYOIO_NICE_AGENT` pointed at a built
  `sdp-example`): full convergence to `Completed`, confirmed on both GCC and
  Clang+ASan/UBSan. Getting there surfaced a real RFC 8445 §7.2.4/§7.3 conformance gap
  in this library: connectivity-check requests and responses were missing the
  FINGERPRINT attribute, which the RFC says "MUST" be present; libnice's STUN agent
  (initialized with `STUN_AGENT_USAGE_USE_FINGERPRINT`) silently discarded our
  FINGERPRINT-less requests rather than replying with an error, which is why the
  session never completed. Fixed in `check.hpp`'s three message builders
  (`build_check_request`/`build_check_success_response`/`build_role_conflict_response`).
- **A non-symmetric connectivity-check response is discarded, not Failed.** RFC 8445
  §7.2.5.2.1 has the agent "set the candidate pair state to Failed" when the
  response's transport addresses are not symmetric with the request's. This library
  discards the response instead, deliberately: the discard happens before the
  response is integrity-checked, and failing a pair there would let any datagram
  from another address fail it. A pair whose responses are all non-symmetric still
  fails when its transaction times out; a symmetric response that arrives later is
  still accepted.
- **Symmetric-vs-symmetric NAT traversal failure** is often summarized as the peer's
  check arriving at a port with no mapping at all -- tracing it precisely through
  `byoio::netsim`'s NAT model (see [docs/conformance.md](docs/conformance.md)'s RFC 4787
  section) shows that's not quite right: the destination's mapping is usually still
  live (the lookup succeeds), but its *filtering* rejects the packet, because the
  sender's own symmetric NAT assigns a fresh external address per destination that the
  receiver's filtering table never saw. It's that combination -- not a bare absence of
  any mapping -- that breaks unassisted ICE, which is also exactly why a TURN relay
  (not a smarter STUN-only trick) is the standard fix.
- **Routing ICE checks through a TURN relay candidate needs adapter bridging —
  `byoio::ice::RelayBridge` ([relay_bridge.hpp](include/byoio/ice/relay_bridge.hpp))
  ships it.** A gathered Relay candidate has `base == address` (RFC 8445 §4, "Base"; see
  [docs/conformance.md](docs/conformance.md)'s section *Relay candidate bases and
  adapter routing*). `IceOutboundDatagram::local` carries the relay address for a relay pair,
  so a generic adapter that sends every datagram as a plain `sendto()` from the
  candidate's base cannot serve relay pairs. `RelayBridge` is the reusable sans-IO
  translation: agent outbounds with a relay-local base become `SendTo` (or
  `SendDataChannel` for peers you registered via `bind_channel`), other outbounds
  pass through for direct `sendto()`, and the TURN client's `DataFromPeer` events
  become agent inbound datagrams stamped with the relay base. The
  `tests/ice_nat_sim_tests.cpp` TURN-rescue scenario demonstrates the same bridging
  inline; `tests/ice_relay_bridge_tests.cpp` covers the shipped version.
- **A re-triggered check retires the in-flight transaction instead of discarding it.**
  RFC 8445 §7.3.1.4 has the *receiving* side re-queue a pair into the triggered-check
  list whenever another copy of the peer's request arrives for it, and
  `Checklist::trigger()`/`pop_triggered()` dispatch that as a fresh check, at most once
  per `IceAgentConfig::ta` pacing tick. The superseded check is not thrown away: as the
  RFC says of a cancelled transaction, it no longer retransmits, is not failed for the
  missing response, "but will wait the duration of the transaction timeout for a
  response" -- so a late reply still makes the pair valid (and completes a nomination)
  until the old transaction times out. Discarding it, as releases before 0.5.0 did, let
  both sides reset each other's in-flight attempt before a reply ever landed on a path
  slower than the pacing interval -- a livelock seen when routing checks through a
  simulated TURN relay. See [docs/conformance.md](docs/conformance.md)'s §7.3.1.4
  finding for the full writeup.

## Milestones

- **M0** core + crypto interface — done
- **M1** STUN codec + auth (RFC 8489) — done
- **M2** STUN client + server state machines + blocking-UDP transport adapter & examples — done
- **M2.5** STUN URI parsing + sans-IO DNS discovery interface (RFC 7064) — done
- **M3-prereq** TURN message structures + codec (RFC 8656) — done
- **M3** TURN client state machine (RFC 8656) — done
- **M4** TURN server state machine (RFC 8656) — done
- **M5** hardening — fuzz + sanitizers + clang-tidy + packaging — done
- **M6** ICE candidate model + priority/foundation math + pairing/pruning (RFC 8445 §5.1/§6.1.2) — done
- **M7** ICE STUN attributes (PRIORITY/USE-CANDIDATE/ICE-CONTROL(LED|LING)) + connectivity-check messages + `CheckClientTransaction` + role-conflict resolution (RFC 8445 §7) — done
- **M8** `IceAgent` orchestration — `Checklist` frozen/triggered-check scheduling, Ta pacing, peer-reflexive learning, role conflict, regular nomination + concluding ICE (RFC 8445 §6.1.4/§7/§8) — done
- **M9** trickle ICE (RFC 8838) + SDP candidate-attribute string parse/format (RFC 8839 §5.1) — done
- **M10** consent freshness (RFC 7675) + ICE restart (RFC 8445 §9) + ICE-lite mode (§2.5) — done
- **M11a** `CandidateGatherer` host candidates from an adapter-supplied interface list (RFC 8445 §5.1.1) — done
- **M11b** `CandidateGatherer` server-reflexive (`StunClientTransaction`) + relay (`TurnClient`) candidates + `ice_echo` loopback example — done
- **M11c** mDNS-obfuscated host candidates (mDNS candidates draft; `MdnsRegistrar`/`MdnsResolver`, `CandidateGatherer::mdns`, SDP `.local` support) — done
- **M11d** hardening (ASan/UBSan pass) + docs + libnice interop test (`ice_nice_interop_test`, skip-if-unavailable) — done
- **M12a** `byoio::netsim::SimNetwork` fabric -- segments, address pools, virtual clock, link impairment, NAT-less routing; `SimSocket`/`SimInterfaceEnumerator` adapters — done
- **M12b** `NatBox` -- RFC 4787 mapping/filtering/port-assignment/mapping-refresh/hairpinning, wired into `SimNetwork`'s routing; RFC 3489 presets — done
- **M12c** `StunClientTransaction`/`StunServerAgent` and `TurnClient`/`TurnServerAgent` driven over `SimNetwork` through real NAT configs — done
- **M12d** full `CandidateGatherer` + `IceAgent` NAT-traversal scenario matrix (`ice_nat_sim_tests`) + docs — done
- **M13** long-term credential negotiation (RFC 8489 §9.2.1, §9.2.4, §9.2.5)
  — done. A 401 or 438 lists the algorithms the server can derive keys for
  (`PASSWORD-ALGORITHMS`) under a nonce cookie that announces the feature;
  the client answers with the list as it came and the first algorithm on it
  that it supports (`PASSWORD-ALGORITHM`), and both sides sign with
  MESSAGE-INTEGRITY-SHA256 from then on. A challenge whose nonce announces
  the feature without the list, or that lists nothing the client can use,
  is not retried: a bid-down. A policy that keeps H(A1) alone offers MD5;
  one that keeps a derived key under either algorithm overrides
  `CredentialPolicy::stored_long_term_key()`, and one that keeps passwords
  `long_term_password()`; either can offer SHA-256. Username anonymity
  (`USERHASH` in requests) is not negotiated.
- Both-lite selection with several pairs per component (RFC 8445 §8.2)
  — done. The Controlling side selects at Start by the longest shared
  prefix of a pair's two addresses (RFC 6724's longest matching prefix, as
  far as an agent without a routing table can read it), then by the pair
  priority, then by the two addresses sorted, so that both agents read
  the rule the same; the Controlled side waits for the Controlling
  side's updated candidate list, `peer_updated_candidates()`, which the
  application relays over its signaling, and completes on it; the
  Controlling side concludes only once its application reports how that
  exchange went (`updated_candidates_completed()` or
  `updated_candidates_failed()`). A list names the peer's ufrag of the
  session it was signalled under, and a report the id that
  `pending_updated_exchange()` gave the exchange, so that a list or a report
  of a session before a restart is refused.

Next: any further transport.
Each gap stays in [`docs/conformance.md`](docs/conformance.md) until it is
done.

## License

Apache-2.0. The vendored `doctest` header (under `third_party/`) is MIT.
