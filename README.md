# stunturn-cpp

A sans-IO implementation of STUN (RFC 8489) and TURN (RFC 8656) in modern C++20,
built on the sans-IO protocol pattern from [webrtc-rs/sansio](https://github.com/webrtc-rs/sansio).

## Status

Milestone **M0** (core + crypto interface) is complete. STUN and TURN protocol
machines follow in later milestones (see the design doc / implementation plan).

## Sans-IO

Protocol logic is a pure state machine: push bytes/events in, poll
bytes/events out — no sockets, threads, or async runtime. The
`stt::core::Protocol` concept mirrors sansio's `Protocol<Rin, Win, Ein>` trait;
I/O is provided by a separate, swappable adapter.

## Layout

- `include/stt/core/` — `Protocol` concept, `result`/`Error`, byte spans,
  bounds-checked `Cursor`/`Writer`, big-endian codec, `TransportAddress` with
  MAPPED-ADDRESS / XOR-MAPPED-ADDRESS value codecs, `Clock` concept + `FakeClock`.
- `include/stt/crypto/` — `CryptoProvider` concept, `NullCrypto` (tests),
  `OpenSSLCrypto` (default backend).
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
- M1 STUN codec + auth
- M2 STUN client + server
- M3 TURN client
- M4 TURN server (+ RFC 6062 TCP allocations)
- M5 hardening / fuzz / packaging
