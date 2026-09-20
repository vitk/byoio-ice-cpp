# stunturn-cpp

A sans-IO implementation of STUN (RFC 8489) and TURN (RFC 8656) in modern C++20,
built on the sans-IO protocol pattern from [webrtc-rs/sansio](https://github.com/webrtc-rs/sansio).

## Project overview

STUN and TURN are the NAT-traversal tools underpinning WebRTC ICE. This project
reimplements them in C++ as pure, I/O-free state machines so the same protocol
logic is fully unit-testable without sockets and runnable under sync, async,
or embedded I/O backends. The design layers a small sans-IO core under each
protocol: a `Protocol` concept (push bytes/events in, poll bytes/events out), a
pluggable `CryptoProvider` for the HMAC/CRC primitives the RFCs require, and
then STUN and TURN codecs and state machines on top. TURN is a STUN extension,
so it reuses the STUN message codec rather than duplicating it.

## Status

- **M0** core + crypto interface — done
- **M1** STUN codec + auth (RFC 8489) — done
- **M2.5** TURN message structures + codec (RFC 8656) — done
- **M3** TURN client state machine (RFC 8656) — done
- M2 STUN client + server state machines
- M4 TURN server (+ RFC 6062 TCP allocations)
- M5 hardening / fuzz / packaging

## Sans-IO

Protocol logic is a pure state machine: push bytes/events in, poll
bytes/events out — no sockets, threads, or async runtime. The
`stt::core::Protocol` concept mirrors sansio's `Protocol<Rin, Win, Ein>` trait;
I/O is provided by a separate, swappable adapter.

## Namespaces

All code lives under the `stt::` root namespace — short for **STUN/TURN**, kept
terse so call sites read as `stt::stun::decode(...)` rather than
`stunturn::stun::decode(...)`. The namespaces mirror the dependency layers:

| Namespace | Role |
| --- | --- |
| `stt::core` | Sans-IO primitives: `Protocol` concept, `result`/`Error`, byte spans, bounds-checked `Cursor`/`Writer`, big-endian codec, `TransportAddress`, `Clock` |
| `stt::crypto` | `CryptoProvider` concept (HMAC-SHA1/SHA256, SHA-256, MD5, CRC-32); `NullCrypto` for tests, `OpenSSLCrypto` default backend |
| `stt::stun` | STUN (RFC 8489): message/attribute codec, message-type encoding, MESSAGE-INTEGRITY / -SHA256 / FINGERPRINT, short- and long-term auth key derivation, RFC 7983 demux |
| `stt::turn` | TURN (RFC 8656): allocation/permission/channel state machines built on `stt::stun` |

Dependencies flow `core` ← `crypto` ← `stun` ← `turn`; nothing in core or the
protocol layers includes OS socket headers — all I/O is an adapter concern.

## Layout

- `include/stt/core/` — `Protocol` concept, `result`/`Error`, byte spans,
  bounds-checked `Cursor`/`Writer`, big-endian codec, `TransportAddress` with
  MAPPED-ADDRESS / XOR-MAPPED-ADDRESS value codecs, `Clock` concept + `FakeClock`.
- `include/stt/crypto/` — `CryptoProvider` concept, `NullCrypto` (tests),
  `OpenSSLCrypto` (default backend).
- `include/stt/stun/` — STUN message/attribute codec, message-type encoding
  (RFC 8489 App. A), MESSAGE-INTEGRITY / -SHA256 / FINGERPRINT helpers,
  short-term and long-term auth key derivation, RFC 7983 demux.
- `include/stt/turn/` — TURN (RFC 8656) message + attribute codec (CHANNEL-NUMBER,
  LIFETIME, XOR-PEER-ADDRESS, DATA, XOR-RELAYED-ADDRESS,
  REQUESTED-ADDRESS-FAMILY, EVEN-PORT, REQUESTED-TRANSPORT, DONT-FRAGMENT,
  RESERVATION-TOKEN, CONNECTION-ID, ADDITIONAL-ADDRESS-FAMILY, ADDRESS-ERROR-CODE,
  ICMP), ChannelData framing, and the sans-IO TurnClient state machine
  (Allocate/Refresh/Delete/CreatePermission/ChannelBind/Send/Data with
  long-term auth retry, permission/channel/allocation refresh timers);
  reuses the STUN header/TLV codec.
- `src/openssl_crypto.cpp` — OpenSSL 3.0 backend: HMAC-SHA1/SHA256 and
  SHA-256/MD5 via libcrypto, plus in-house CRC-32 (poly 0xEDB88320).
- `tests/` — doctest unit tests (doctest is vendored under `third_party/`).

## Build

Requires C++20, CMake 3.22+, and OpenSSL 3.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Options: `-DSTT_WARNINGS_AS_ERRORS=ON` (default), `-DSTT_BUILD_TESTS=ON`,
`-DSTT_CRYPTO=openssl` (default; `none` disables the OpenSSL backend).

## Milestones

- M0 core + crypto interface — done
- M1 STUN codec + auth — done
- M2.5 TURN message structures + codec — done
- M3 TURN client state machine — done
- M2 STUN client + server state machines
- M4 TURN server (+ RFC 6062 TCP allocations)
- M5 hardening / fuzz / packaging
