# byoio::crypto

The `CryptoProvider` concept and its two backends. STUN/TURN cryptography is
protocol-mandated, not optional (long-term auth needs MD5 or SHA-256,
MESSAGE-INTEGRITY needs HMAC-SHA1, MESSAGE-INTEGRITY-SHA256 needs
HMAC-SHA256, FINGERPRINT needs CRC-32), and every security-relevant random
value the protocols draw (transaction IDs, ICE tiebreakers, mDNS names, nonce
secrets) needs a CSPRNG -- so every protocol layer is templated on a
`CryptoProvider` rather than depending on a concrete implementation.
`CP = byoio::crypto::OpenSSLCrypto` by default, but tests can inject
`NullCrypto` instead.

## Files in this directory

| File | Contents |
| --- | --- |
| `crypto_provider.hpp` | The `CryptoProvider` concept: `hmac_sha1`/`hmac_sha256`/`sha256`/`md5`/`crc32`/`random_bytes` |
| `openssl_crypto.hpp` | `OpenSSLCrypto`: the default backend (OpenSSL 3.0's `EVP_MAC`/`EVP_Digest`, `RAND_bytes`, plus an in-house CRC-32) |
| `null_crypto.hpp` | `NullCrypto`: an all-zero, dependency-free backend for tests that don't care about real cryptographic correctness; `random_bytes` is a deterministic counter |

## Why a concept instead of a base class

```mermaid
flowchart LR
  Concept["CryptoProvider concept<br/>hmac_sha1 · hmac_sha256 · sha256 · md5 · crc32 · random_bytes"]
  OpenSSL["OpenSSLCrypto<br/>(production default)"]
  Null["NullCrypto<br/>(tests: all-zero digests, counter ids)"]
  Protocol["StunClientTransaction&lt;CP&gt; · StunServerAgent&lt;CP&gt; ·<br/>TurnClient&lt;CP&gt; · TurnServerAgent&lt;CP&gt; · ..."]
  OpenSSL -.satisfies.-> Concept
  Null -.satisfies.-> Concept
  Concept -.template parameter CP.-> Protocol
```

A C++20 concept (not a virtual base class) means zero runtime dispatch
overhead and no heap allocation for the crypto object -- every protocol
class template (`StunClientTransaction<CP>`, `TurnClient<CP>`, ...)
defaults `CP` to `OpenSSLCrypto` but compiles equally well against
`NullCrypto` or any other type satisfying the six-function shape. Each
backend has a `static_assert(CryptoProvider<...>)` right after its
definition, so a signature mismatch is a compile error at the point of
definition, not a confusing error deep inside whichever protocol class
first instantiates it.

### Every method must be `const`

The concept requires each method through a **`const`** reference
(`requires(const C& c, ...)`), so all six must be declared `const`. Crypto
is a pure computation -- nothing about computing an HMAC or drawing random
bytes needs to mutate the provider -- so the library takes the provider by
`const CP&` everywhere, and a `const` provider instance can be passed to
any machine, including constructing `ServerNonces`.

A provider whose methods are **not** `const` fails the concept's
`static_assert`. Before v0.15.0 the concept spelled `C& c` and accepted
such a provider, but half the library was already `const CP&`, so the
provider only compiled until it reached a function that needed `const`
(such as `random_txn_id`). To migrate, add `const` to each method:

```cpp
std::array<std::byte, 20> hmac_sha1(byoio::core::ByteSpan key,
                                    byoio::core::ByteSpan msg) const;
// likewise: hmac_sha256, sha256, md5, crc32, random_bytes
```

If the provider genuinely must mutate (a hardware token that advances
state), keep the mutable state behind `mutable` or a `std::atomic` /
`std::mutex` member and still mark the method `const`.

`NullCrypto`'s all-zero MACs make MESSAGE-INTEGRITY checks trivially pass
on both sides of a test (since both the signer and verifier compute the
same all-zero HMAC), which is useful when a test wants to exercise
state-machine logic without needing real cryptographic material -- most of
this codebase's tests use the real `OpenSSLCrypto`, though, specifically to
catch wire-format bugs that a stub crypto backend would hide.

## `random_bytes`

`void random_bytes(MutByteSpan out) const` is the single source of the
randomness the protocols rely on:

| Value drawn | Where | Size |
| --- | --- | --- |
| STUN/TURN transaction IDs | `stun::random_txn_id(crypto)` | 12 bytes (RFC 8489 §5) |
| ICE tiebreaker | `IceAgent` (constructor, role conflict) | 8 bytes, masked to [0, 2^63-1] by `IceAgent`; RFC 8445 §16.1 asks only for "a random number" |
| mDNS obfuscation names | `ice::generate_mdns_name(crypto)` | 16 bytes as a version 4 UUID string (mDNS candidates draft §3.1.1) |
| Server nonce secret and salt | `stun::ServerNonces` | 32 bytes for the HMAC key, drawn once at construction, and 12 bytes for the salt of each nonce issued |

There is deliberately **no provider-free way to draw these**: the old
`random_txn_id()` / `generate_mdns_name()` overloads used `std::random_device`,
which the C++ standard does not require to be cryptographically secure, and
the old mDNS generator seeded a `std::mt19937_64` whose state is recoverable
from its output. They have been removed.

A provider's `random_bytes` **must fill every byte or throw**. It must never
return a partly filled buffer or fall back to a weaker source: a predictable
transaction ID lets an off-path attacker spoof a response, and a predictable
tiebreaker lets a peer force the ICE role. `OpenSSLCrypto` throws
`std::runtime_error` if `RAND_bytes` fails, and `std::length_error` without
touching `out` when the span is longer than `INT_MAX` bytes: `RAND_bytes`
takes an `int`, and narrowing a longer span to it used to fill only the
low 32 bits' worth (4 GiB + 64 KiB came out as 64 KiB) and report success.
A provider that fronts a C API with an `int` length needs the same guard.

The throw is for the application to see. No function on a path that draws
from `random_bytes`, directly or through a call, is `noexcept`:
`TurnServerAgent::new_txn()` was, and a provider that failed while the
server relayed ended the process instead of surfacing where the adapter
reports errors. An adapter that handles the failure does so at its own
boundary.

`NullCrypto::random_bytes` is the one deliberate exception to "all zeros":
it returns a strictly increasing sequence from a counter **shared across all
instances**. All-zero would make every transaction ID identical, and the
protocol layers key pending requests and retransmission caches by ID, so a
401-challenge reissue would be indistinguishable from its original request.
It is deterministic and not secure -- it exists so test runs reproduce.

## Testing

`tests/crypto_tests.cpp` verifies `OpenSSLCrypto` against known-answer
vectors: HMAC-SHA1 (RFC 2202), HMAC-SHA256 (RFC 4231), SHA-256, MD5, and
CRC-32 (`0xCBF43926`). It also checks `random_bytes` (fills every byte, does
not repeat, passes a bit-uniformity smoke test, and refuses a span longer
than `INT_MAX` without writing to it) and, with a provider that
records what it was asked for, that the transaction-ID, tiebreaker and mDNS
generators draw their bytes from the provider. See [`tests/README.md`](../../../tests/README.md)
for the full test-suite map.
