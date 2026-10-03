# byoio::crypto

The `CryptoProvider` concept and its two backends. STUN/TURN cryptography is
protocol-mandated, not optional (long-term auth needs MD5 or SHA-256,
MESSAGE-INTEGRITY needs HMAC-SHA1, MESSAGE-INTEGRITY-SHA256 needs
HMAC-SHA256, FINGERPRINT needs CRC-32), so every protocol layer is templated
on a `CryptoProvider` rather than depending on a concrete implementation --
`CP = byoio::crypto::OpenSSLCrypto` by default, but tests can inject
`NullCrypto` instead.

## Files in this directory

| File | Contents |
| --- | --- |
| `crypto_provider.hpp` | The `CryptoProvider` concept: `hmac_sha1`/`hmac_sha256`/`sha256`/`md5`/`crc32` |
| `openssl_crypto.hpp` | `OpenSSLCrypto`: the default backend (OpenSSL 3.0's `EVP_MAC`/`EVP_Digest`, plus an in-house CRC-32) |
| `null_crypto.hpp` | `NullCrypto`: an all-zero, dependency-free backend for tests that don't care about real cryptographic correctness |

## Why a concept instead of a base class

```mermaid
flowchart LR
  Concept["CryptoProvider concept<br/>hmac_sha1 · hmac_sha256 · sha256 · md5 · crc32"]
  OpenSSL["OpenSSLCrypto<br/>(production default)"]
  Null["NullCrypto<br/>(tests: all-zero digests)"]
  Protocol["StunClientTransaction&lt;CP&gt; · StunServerAgent&lt;CP&gt; ·<br/>TurnClient&lt;CP&gt; · TurnServerAgent&lt;CP&gt; · ..."]
  OpenSSL -.satisfies.-> Concept
  Null -.satisfies.-> Concept
  Concept -.template parameter CP.-> Protocol
```

A C++20 concept (not a virtual base class) means zero runtime dispatch
overhead and no heap allocation for the crypto object -- every protocol
class template (`StunClientTransaction<CP>`, `TurnClient<CP>`, ...)
defaults `CP` to `OpenSSLCrypto` but compiles equally well against
`NullCrypto` or any other type satisfying the five-function shape. Each
backend has a `static_assert(CryptoProvider<...>)` right after its
definition, so a signature mismatch is a compile error at the point of
definition, not a confusing error deep inside whichever protocol class
first instantiates it.

`NullCrypto`'s all-zero MACs make MESSAGE-INTEGRITY checks trivially pass
on both sides of a test (since both the signer and verifier compute the
same all-zero HMAC), which is useful when a test wants to exercise
state-machine logic without needing real cryptographic material -- most of
this codebase's tests use the real `OpenSSLCrypto`, though, specifically to
catch wire-format bugs that a stub crypto backend would hide.

## Testing

`tests/crypto_tests.cpp` verifies `OpenSSLCrypto` against known-answer
vectors: HMAC-SHA1 (RFC 2202), HMAC-SHA256 (RFC 4231), SHA-256, MD5, and
CRC-32 (`0xCBF43926`). See [`tests/README.md`](../../../tests/README.md)
for the full test-suite map.
