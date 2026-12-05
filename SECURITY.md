# Security policy

byoio-ice-cpp is a sans-I/O C++20 implementation of STUN (RFC 5389/8489),
TURN (RFC 8656) and ICE (RFC 8445/8838), plus RFC 7675 consent freshness.
It handles untrusted network input by design — every decoder, state machine
and relay path processes datagrams from arbitrary peers — so memory-safety,
authentication-bypass and denial-of-service reports are all in scope.

## Supported versions

The library is pre-1.0: **minor versions are the compatibility boundary** (see
README, "Using this as a dependency"), so each `0.x` release line is
effectively its own branch.

| Version            | Security fixes |
| ------------------ | -------------- |
| latest tagged `0.x`| :white_check_mark: |
| older `0.x` lines  | :x: — upgrade to the latest tag |
| `master`           | fixes land here first, then are tagged |

A fix is released as the next patch/minor tag rather than as a backport.

## Reporting a vulnerability

<!-- TODO(owner): replace this section's contact route before publishing.
     The repository is private, so GitHub's private vulnerability reporting
     ("Security" tab -> "Report a vulnerability") and draft security
     advisories are the natural channel once the repo is public; until then
     use the route below. Do not leave a placeholder in a public repo. -->

Please **do not open a public issue** for a security problem.

- Preferred: GitHub private vulnerability reporting — the
  **"Report a vulnerability"** button under the repository's **Security**
  tab. This keeps the report private to the maintainers and lets us request
  a CVE and coordinate a disclosure date through GitHub.
- If that is unavailable: contact the maintainer privately at the address
  listed on the repository owner's GitHub profile.

Include, where you can:

- the affected version or commit, and the platform/compiler;
- a reproducer — a captured datagram, a sequence of inputs to the sans-IO
  state machine, or a `.cpp` file against the public headers is ideal;
- the impact you observed (crash under ASan, auth bypass, hang, …).

### What to expect

- An initial response within **7 days** acknowledging the report.
- A fix, or a decision not to fix with the reasoning, within **90 days** for
  high-impact issues; we will agree on a disclosure date with you and credit
  you in the release notes unless you prefer otherwise.

## Scope and non-goals

In scope:

- Memory safety in the STUN/TURN/ICE/ChannelData decoders and all state
  machines (out-of-bounds, use-after-free, integer overflow on lengths).
- Authentication: MESSAGE-INTEGRITY / MESSAGE-INTEGRITY-SHA256 verification,
  long-term-credential handling, nonce generation and validation, the
  timing behavior of secret comparisons.
- Resource exhaustion reachable from the network: unbounded state growth,
  allocation/permission/channel quota bypass, amplification via relays.
- Protocol-logic flaws with a security consequence (role-conflict or
  nomination manipulation, relay/permission bypass, consent bypass).

Out of scope (but feel free to open a regular issue):

- Attacks that require a compromised signing/adapters layer (the application
  owns I/O, sockets and the clock; this library never opens a socket).
- Issues in dependencies themselves (OpenSSL, Boost.Asio) — report those
  upstream; we will bump our minimum if a fix requires it.
- The example programs, which are deliberately minimal and not hardened.
- The absence of a feature the RFCs mark as optional or that the
  documentation already lists as a known limitation.

## Hardening notes for integrators

- **Cryptography** is supplied through the `byoio::crypto::CryptoProvider`
  concept. Production must inject `OpenSSLCrypto` (the default);
  `NullCrypto` is a deterministic test double with **no security** and must
  never ship.
- **Randomness** for transaction IDs, ICE tiebreakers, mDNS names and server
  nonce secrets comes from `CryptoProvider::random_bytes` — `RAND_bytes`
  with the default `OpenSSLCrypto`. There is no provider-free path: the
  former `std::random_device` generators were removed because the C++
  standard does not require that source to be cryptographically secure. A
  custom provider's `random_bytes` must fill every byte or throw; never let
  it fall back to a weaker source. (Earlier releases used
  `std::random_device` for these values.)
- MESSAGE-INTEGRITY and nonce comparisons use a constant-time fold. The
  property is a property of the optimized machine code, so the unit suite
  cannot show it: `tools/check_constant_time.py` analyzes the compiled code
  for branches that depend on the compared bytes and for calls (a `memcmp`),
  and CI runs it on every push together with a negative control that
  requires it to reject every kind of short-circuiting compare.
