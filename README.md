# stunturn-cpp

A sans-IO implementation of **STUN** (RFC 8489) and **TURN** (RFC 8656) in modern C++20,
built on the sans-IO protocol pattern from [webrtc-rs/sansio](https://github.com/webrtc-rs/sansio).

## Project overview

STUN and TURN are the NAT-traversal tools underpinning WebRTC ICE. This project
reimplements them in C++ as pure, I/O-free state machines so the same protocol
logic is fully unit-testable without sockets and runnable under sync, async, or
embedded I/O backends. The design layers a small sans-IO core under each
protocol: a `Protocol` concept (push bytes/events in, poll bytes/events out), a
pluggable `CryptoProvider` for the HMAC/CRC primitives the RFCs require, and
then STUN and TURN codecs and state machines on top. TURN is a STUN extension,
so it reuses the STUN message codec rather than duplicating it.

## Status

- **M0** core + crypto interface — done
- **M1** STUN codec + auth (RFC 8489) — done
- **M3-prereq** TURN message structures + codec (RFC 8656) — done
- **M3** TURN client state machine (RFC 8656) — done
- **M2** STUN client + server state machines + blocking-UDP transport adapter & examples — done
- **M2.5** STUN URI parsing + sans-IO DNS discovery interface (RFC 8489 §8 / RFC 7064) — done
- **M4** TURN server state machine (RFC 8656) — done
- **M5** hardening — fuzz + sanitizers + clang-tidy + packaging — done

## Sans-IO

Protocol logic is a pure state machine: push bytes/events in, poll
bytes/events out — no sockets, threads, or async runtime. The
`stt::core::Protocol` concept mirrors sansio's `Protocol<Rin, Win, Ein>` trait;
I/O is provided by a separate, swappable adapter that runs the loop:

```
loop:
  t = poll_timeout(); schedule timer at t
  on socket-readable: read datagram -> handle_read(bytes)
  on app-wants-send:          handle_write(cmd)
  on timer fire:              handle_timeout(now)
  drain poll_write()  -> sendto()
  drain poll_read()   -> deliver to app
  drain poll_event()  -> execute server Actions
```

## Architecture

```mermaid
flowchart LR
  subgraph "sans-IO core (no sockets)"
    CORE["stt::core<br/>Protocol concept, result/Error,<br/>Cursor/Writer, TransportAddress, Clock"]
    CRYPTO["stt::crypto<br/>CryptoProvider concept<br/>NullCrypto · OpenSSLCrypto"]
  end
  subgraph "protocol layers"
    STUN["stt::stun<br/>RFC 8489<br/>codec + auth + demux"]
    TURN["stt::turn<br/>RFC 8656<br/>codec + TurnClient + TurnServer"]
  end
  CORE --> CRYPTO
  CRYPTO --> STUN
  STUN --> TURN
  subgraph "adapter (owns sockets)"
    ADP["I/O adapter<br/>sync · async · embedded"]
  end
  TURN -.push/pull.-> ADP
  ADP -.datagrams.-> TURN
```

Dependencies flow `core` ← `crypto` ← `stun` ← `turn`; nothing in core or the
protocol layers includes OS socket headers — all I/O is an adapter concern.
`stt::transport` is a header-only blocking-UDP adapter that depends on the
protocol layers but nothing depends on it.

## Namespaces

All code lives under the `stt::` root namespace — short for **STUN/TURN**, kept
terse so call sites read as `stt::stun::decode(...)` rather than
`stunturn::stun::decode(...)`. The namespaces mirror the dependency layers:

| Namespace | Role |
| --- | --- |
| `stt::core` | Sans-IO primitives: `Protocol` concept, `result`/`Error`, byte spans, bounds-checked `Cursor`/`Writer`, big-endian codec, `TransportAddress`, `Clock` |
| `stt::crypto` | `CryptoProvider` concept (HMAC-SHA1/SHA256, SHA-256, MD5, CRC-32); `NullCrypto` for tests, `OpenSSLCrypto` default backend |
| `stt::stun` | STUN (RFC 8489): message/attribute codec, message-type encoding, MESSAGE-INTEGRITY / -SHA256 / FINGERPRINT, short- and long-term auth key derivation, RFC 7983 demux |
| `stt::turn` | TURN (RFC 8656): message + attribute codec, ChannelData framing, and the sans-IO `TurnClient` and `TurnServer` state machines (Allocate/Refresh/Delete/CreatePermission/ChannelBind/Send/Data; server enforces 401/437/440/441/442/443/486/508 and allocation/permission/channel expiry) |
| `stt::transport` | Blocking-UDP I/O adapter (examples/integration only): `UdpSocket`, `TransportAddress`↔`sockaddr`, `getaddrinfo` resolve, and `run_blocking_client`/`run_blocking_server` loop drivers that run a sans-IO machine over a real socket with retransmission timers via `poll_timeout` + `poll(2)` |

## Supported RFCs

| RFC | Title | Coverage |
| --- | --- | --- |
| 8489 | Session Traversal Utilities for NAT (STUN) | M1 — full codec + auth (short- and long-term, MESSAGE-INTEGRITY/SHA256, USERHASH, PASSWORD-ALGORITHMS, FINGERPRINT) |
| 8656 | Traversal Using Relays around NAT (TURN) | M3-prereq codec + M3 client + M4 server (Allocate/Refresh/Permissions/Channels/Send/Data; 401/437/440/441/442/443/486/508; allocation/permission/channel expiry) |
| 7983 | Multiplexing Scheme Updates for SRTP/DTLS | demux `classify(first byte)` — STUN vs ChannelData vs DTLS/SRTP/ZRTP |
| 7064 | STUN URI | M2.5 — `stun:`/`stuns:` parsing (default ports 3478/5349, IPv4/bracketed IPv6) + sans-IO `StunDiscovery`/`DnsResolver` |
| 5769 | STUN Test Vectors | M1 conformance (RFC 5769 vectors decoded + verified byte-exact) |
| 6062 | TURN TCP allocations | parsed by the codec; client/server flow not implemented |

A per-feature checklist with covered/partial/gap status lives in
[`docs/conformance.md`](docs/conformance.md).

## Layout

- `include/stt/core/` — `Protocol` concept, `result`/`Error`, byte spans,
  bounds-checked `Cursor`/`Writer`, big-endian codec, `TransportAddress` with
  MAPPED-ADDRESS / XOR-MAPPED-ADDRESS value codecs and `operator<=>`, `Clock`
  concept + `FakeClock`.
- `include/stt/crypto/` — `CryptoProvider` concept, `NullCrypto` (tests),
  `OpenSSLCrypto` (default backend).
- `include/stt/stun/` — STUN message/attribute codec, message-type encoding
  (RFC 8489 App. A), MESSAGE-INTEGRITY / -SHA256 / FINGERPRINT helpers,
  short-term and long-term auth key derivation, RFC 7983 demux. Exposes
  `decode_header` + `for_each_attr` so TURN reuses them. `uri.hpp` parses
  `stun:`/`stuns:` URIs (RFC 7064) and defines the sans-IO `StunDiscovery`
  machine + `DnsResolver` concept for §8 DNS discovery.
- `include/stt/turn/` — TURN (RFC 8656) message + attribute codec (CHANNEL-NUMBER,
  LIFETIME, XOR-PEER-ADDRESS, DATA, XOR-RELAYED-ADDRESS,
  REQUESTED-ADDRESS-FAMILY, EVEN-PORT, REQUESTED-TRANSPORT, DONT-FRAGMENT,
  RESERVATION-TOKEN, CONNECTION-ID, ADDITIONAL-ADDRESS-FAMILY, ADDRESS-ERROR-CODE,
  ICMP), ChannelData framing, and the sans-IO `TurnClient` state machine
  (Allocate/Refresh/Delete/CreatePermission/ChannelBind/Send/Data with
  long-term auth retry, permission/channel/allocation refresh timers);
  reuses the STUN header/TLV codec.
- `src/openssl_crypto.cpp` — OpenSSL 3.0 backend: HMAC-SHA1/SHA256 and
  SHA-256/MD5 via libcrypto, plus in-house CRC-32 (poly 0xEDB88320).
- `tests/` — doctest unit + integration tests (doctest is vendored under
  `third_party/`).
- `fuzz/` — libFuzzer targets (`stun_decode_fuzz`, `turn_decode_fuzz`,
  `channel_data_fuzz`); gated behind `-DSTT_BUILD_FUZZ=ON` (Clang only).
- `docs/` — `conformance.md`: the RFC conformance matrix checklist.
- `examples/` — blocking-UDP STUN binding client + server + a loopback
  integration test (`stun_loopback_test`), all driven by `stt::transport`.
- `include/stt/transport/` — `blocking_udp.hpp`: the blocking-UDP adapter
  (`UdpSocket`, address conversions, `run_blocking_client`/`run_blocking_server`).

## Build

Requires C++20, CMake 3.22+, and OpenSSL 3.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Options: `-DSTT_WARNINGS_AS_ERRORS=ON` (default), `-DSTT_BUILD_TESTS=ON`,
`-DSTT_BUILD_EXAMPLES=ON` (blocking-UDP STUN client/server + loopback test),
`-DSTT_CRYPTO=openssl` (default; `none` disables the OpenSSL backend),
`-DSTT_BUILD_FUZZ=OFF`.

Build and run everything (unit tests + loopback integration):
```sh
cmake -S . -B build -DSTT_BUILD_EXAMPLES=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Run the STUN server and query it from the client over loopback:
```sh
./build/examples/stun_server 3478 &
./build/examples/stun_binding_client 127.0.0.1 3478   # -> srflx = 127.0.0.1:<port>
```

Supported toolchains: GCC 13+, Clang 17+, MSVC 2022 17.6+.

## Testing

Sans-IO makes the protocol logic trivially testable, so tests are first-class
and run with no sockets under a fake clock:

- **Codec round-trips**: `encode(decode(x)) == x` across the attribute set
  and both address families.
- **RFC conformance vectors**: RFC 5769 (STUN) and RFC 8489 Appendix B.1
  (long-term auth with MESSAGE-INTEGRITY-SHA256 + USERHASH) decoded and
  re-encoded byte-exact. The B.1 vector uses the erratum-corrected form
  (verified erratum EID 6268: the original had a wrong message-length field
  and was missing the required PASSWORD-ALGORITHM attribute).
- **State-machine integration**: `TurnClient` is driven with canned server
  datagrams and a `FakeClock` — Allocate success/401-reauth/300-alternate/
  timeout, Refresh+Delete, CreatePermission success+440, ChannelBind,
  Send/Data, ChannelData send+receive, and the permission/channel/
  allocation refresh/expiry timers.
- **TURN server integration**: `TurnServerAgent` is driven with canned client
  messages, a fake relay adapter (records `ServerAction`s, replays
  `TurnServerEvent`s), and a fake clock — Allocate success with
  XOR-RELAYED-ADDRESS + deferred relay bind, 437/440/441/442/443/486/508,
  CreatePermission/ChannelBind, Send indication → SendToPeer, ChannelData,
  peer Data indication / ChannelData relay, retransmission idempotency,
  401/441 long-term auth, and allocation/permission expiry.
- **Loopback integration**: `stun_loopback_test` runs the blocking-UDP STUN
  server in a thread and a Binding client in the main thread over real
  loopback UDP with OpenSSL crypto, asserting the server-reflexive address
  matches the client's local address. Registered with ctest under
  `-DSTT_BUILD_EXAMPLES=ON`.
- **Crypto vectors**: HMAC-SHA1 (RFC 2202), HMAC-SHA256 (RFC 4231), SHA-256,
  MD5, CRC-32 (`0xCBF43926`) verified against OpenSSL.

## Quick example

Decode a STUN Binding request and read its USERNAME:

```cpp
#include "stt/stun/codec.hpp"

auto buf = /* 20-byte STUN datagram from the wire */;
auto r = stt::stun::decode(stt::core::to_span(buf));
if (r) {
  const auto& m = r.value();
  // m.method, m.cls, m.txn_id, m.attrs ...
}
```

Drive a TURN client (sans-IO; adapter calls handle_*/poll_*):

```cpp
stt::turn::TurnClient<> tc{server_addr, creds};

tc.handle_write({.kind = stt::turn::TurnClientCmd::Kind::Allocate});
// adapter drains tc.poll_write() -> sendto(server)
// adapter reads response -> tc.handle_read(dg)
// adapter drains tc.poll_read() -> Allocated event with relayed/srflx/lifetime
```

## Conformance notes

- **MESSAGE-INTEGRITY** (HMAC-SHA1) and **FINGERPRINT** (CRC-32 ⊕
  `0x5354554E`) are computed over `[0, attr_start)` excluding the
  attribute's own TLV header, with the message length field patched to point
  to the end of the attribute and clamped to `0xFFFF` (RFC 8489 §9.2.3).
- **MESSAGE-INTEGRITY-SHA256** uses the body-length (excluding the 20-byte
  header) convention, confirmed against the erratum-corrected RFC 8489 B.1
  vector.
- **PASSWORD-ALGORITHM** value is 4 bytes (algorithm + reserved) per RFC 8489
  §14.12 — a detail the original B.1 vector got wrong.
- **ICMP** attribute (RFC 8656 §18.13) wire layout is
  `Reserved(2) + ICMP Type(1) + ICMP Code(1) + Error Data(var)` — the
  byte order was caught by a full-text RFC read, not by self-consistent
  round-trip tests alone.
- **TransportAddress** has `operator<=>` so it can key the permissions map.

## Milestones

- M0 core + crypto interface — done
- M1 STUN codec + auth — done
- M3-prereq TURN message structures + codec — done
- M3 TURN client state machine — done
- **M2** STUN client + server state machines + blocking-UDP transport adapter & examples — done
- **M2.5** STUN URI parsing + sans-IO DNS discovery interface — done
- **M4** TURN server state machine (RFC 8656) — done
- **M5** hardening — fuzz + sanitizers + clang-tidy + packaging — done

## License

Apache-2.0. The vendored `doctest` header (under `third_party/`) is MIT.
