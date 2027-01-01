# byoio::stun

A sans-IO implementation of STUN (RFC 8489): the message codec, both kinds
of credential key derivation, MESSAGE-INTEGRITY/MESSAGE-INTEGRITY-SHA256/
FINGERPRINT, a retransmitting client transaction, a server agent, and
`stun:`/`stuns:` URI parsing + DNS discovery. TURN (`byoio::turn`) and ICE
(`byoio::ice`) both build directly on this layer -- TURN messages are
STUN-formatted and reuse the codec; ICE connectivity checks are plain STUN
Binding requests carrying a few extra attributes.

## Files in this directory

| File | Contents |
| --- | --- |
| `message.hpp` | `StunMessage`, `MsgClass`, IANA method constants, the 14-bit message-type encode/decode (RFC 8489 §5 / App. A) |
| `attr.hpp` | Attribute type constants, typed value structs, the `AttrValue` discriminated union, decode/encode for each attribute's value bytes; `is_known_stun_attr()` and `is_understood_attr()`, which say of a comprehension-required attribute that a server, or the library in any layer, understands it (RFC 8489 §6.3); `is_address_attr()`, the three types the decoder reads as an address |
| `codec.hpp` | `decode()`/`encode()` for a whole message, RFC 7983 `classify()` demux, `decode_header()`/`for_each_attr()` (reused by `byoio::turn`); `decode()` leaves an address attribute of a family no reader reads out of a response (RFC 8489 §6.3.3) |
| `auth.hpp` | Short-term key (the password itself) and long-term key derivation (`ha1 = H(user:realm:pass)`, MD5 or SHA-256), plus USERHASH. Strings are hashed as given: nothing here applies OpaqueString (RFC 8265). The password-algorithm negotiation of RFC 8489 §9.2 is written here once: the nonce cookie, the reading of PASSWORD-ALGORITHMS and PASSWORD-ALGORITHM, a server's `authenticate_long_term_request()` and a client's `read_challenge_algorithms()` |
| `integrity.hpp` | `add_message_integrity[_sha256]()`/`add_fingerprint()` (append + sign) and the matching `verify_*()` functions |
| `retx.hpp` | `RetxPolicy`/`RetxState`: parameterizable exponential-backoff retransmission, shared by `StunClientTransaction`, `TurnClient`, and ICE's `CheckClientTransaction` |
| `client.hpp` | `StunClientTransaction`: one Binding transaction, client side |
| `server.hpp` | `StunServerAgent`: the Binding handler TURN's server also builds on |
| `uri.hpp` | `parse_stun_uri()` (RFC 7064) + the sans-IO `StunDiscovery` machine and `DnsResolver` concept |
| `txn_id.hpp` | `random_txn_id(crypto)`: the one place a fresh 96-bit transaction ID is drawn, from the `CryptoProvider` (RFC 8489 §5) |
| `nonce.hpp` | `ServerNonces`: source-bound, expiring NONCE values that an issuing server can verify (RFC 8489 §14.10); each starts with the §9.2 nonce cookie and remembers the password algorithms its challenge listed |
| `validate.hpp` | `check_response()`: the response-validation pipeline the three clients share (class and method, FINGERPRINT, integrity, the unsigned 401/438 exemption), and three rules of RFC 8489 §9.2.5 about a response's shape: an unsigned 400 discarded, the request signed or not; MESSAGE-INTEGRITY-SHA256 only once the request named a password algorithm; and no response whose nonce announces algorithms it does not list; and `unknown_comprehension_required()`, the unknown comprehension-required attributes of a raw message, by which `check_response()` discards a response carrying one -- the request is retransmitted and the transaction fails at give-up (RFC 8489 §6.3.3, §6.3.4) |

## A Binding exchange, precisely

`StunClientTransaction` and `StunServerAgent` never talk to each other
directly -- an adapter (a real `UdpSocket`, or `byoio::netsim`'s simulated
fabric) carries the bytes between them. This sequence covers the three
outcomes a client transaction can reach:

```mermaid
sequenceDiagram
    participant App as Application
    participant Client as StunClientTransaction
    participant Server as StunServerAgent

    App->>Client: handle_write(StunClientCmd{server, ...})
    Client->>Server: Binding Request (txn X)
    Note over Server: handle_read -> validate,<br/>authenticate via CredentialPolicy
    alt success (no auth, or already authenticated)
        Server-->>Client: 200 Success (XOR-MAPPED-ADDRESS)
        Client->>App: poll_read() yields Success{srflx}
    else long-term auth required
        Server-->>Client: 401 Unauthorized (REALM, NONCE)
        Note over Client: learn realm+nonce,<br/>recompute ha1, re-issue
        Client->>Server: Binding Request (fresh txn, with credentials)
        Server-->>Client: 200 Success
        Client->>App: poll_read() yields Success{srflx}
    else no response at all
        Note over Client: RetxState retransmits at<br/>RTO, 2x RTO, 4x RTO, ... (RFC 8489 Sec6.2.1)
        Client->>App: poll_read() yields Timeout
    end
```

A Binding success must carry XOR-MAPPED-ADDRESS: RFC 8489 §6.3.3 has the
client check that it is present. A success response without one ends the
transaction with an `Error` event, `Binding success without XOR-MAPPED-ADDRESS`,
not a `Success` with an empty address.

A success whose XOR-MAPPED-ADDRESS names an address family the decoders do
not know -- neither IPv4 nor IPv6 -- has that attribute ignored, as RFC
8489 §6.3.3 has the client do: `decode()` leaves it out of a response, so
the transaction is one whose success carries no mapped address, and ends at
once with an `Error` that says the cause, `Binding success whose
XOR-MAPPED-ADDRESS names an unsupported address family`. `turn::decode()`
goes by the same rule for every address attribute, XOR-PEER-ADDRESS and
XOR-RELAYED-ADDRESS included. A request or an indication carrying such an
address does not decode, as any message with an attribute that cannot be
read; and an address of an unexpected but supported family, IPv6 in an
answer to a request sent over IPv4, is decoded and used.

### Long-term authentication

Set `StunClientCmd::long_term = true` for a long-term server whose realm is not
known yet, or supply `realm` to select long-term authentication. Until a nonce
is available, the transaction sends an anonymous challenge probe; it does not
accept an unauthenticated success as completion. Short-term credentials retain
the default behavior when no realm is supplied and `long_term` is false.

```cpp
StunClientCmd command;
command.server = server_address;
command.username = "alice";
command.password = "secret";
command.long_term = true;
```

Authenticated servers take a credential policy and optionally a configured realm:
`StunServerAgent<> server(&credentials, "service.example")`. The default realm is
`example.org`. The policy receives the bare username and configured realm; it
must return the corresponding key. Requests cannot select another realm.

Both STUN and TURN servers issue source-bound, one-hour nonces. Validation is
stateless and uses a per-instance secret; an expired/invalid nonce produces 438.
Clients allow at most three challenge retries per operation (including the
initial 401). Another 401 requires changed credentials; a 438 is retried
whatever realm it carries, under that realm and its nonce, and can renew an
opaque nonce even if its value is repeated. Unsigned 401/438 are supported;
supplied integrity on a challenge to a signed request must verify.
Password algorithms are negotiated (RFC 8489 §9.2): a challenge lists what the
policy can derive keys for as PASSWORD-ALGORITHMS, the nonce cookie announces
that, and a request echoes the list and names PASSWORD-ALGORITHM. A request
naming an algorithm is authenticated with that algorithm's key and answered
with MESSAGE-INTEGRITY-SHA256; one naming neither is processed as MD5 and
answered with MESSAGE-INTEGRITY. A policy that returns H(A1) from
`long_term_key()` offers MD5 alone; one that returns a key under either
algorithm from `stored_long_term_key()`, or a password from
`long_term_password()`, can list `kPwdAlgSha256` too, most preferred first.
Both keys are hashes of the same three fields (RFC 8489 §18.5.1), so a
server can keep them and never see a password. Username anonymity
(`USERHASH` in requests) is not negotiated. Entropy follows the platform
caveat documented in `txn_id.hpp`.

`StunServerAgent` additionally caches the last 40 seconds of transaction
IDs (RFC 8489 §6.3.1): a retransmitted request (same source and txn ID) gets the
cached response re-sent verbatim rather than being reprocessed, which
matters for idempotency when a request has a side effect (TURN's Allocate,
built on top of this agent, is the clearest example).

## STUN URI + DNS discovery

DNS resolution touches the network, so it's an adapter concern, not a
sans-IO one -- `StunDiscovery` only emits a request and waits for the
adapter to push the answer back:

```mermaid
flowchart LR
  App["Application"] -->|"handle_write Start(uri)"| Disc["StunDiscovery"]
  Disc -->|"poll_event yields ResolveRequest"| Adapter["Adapter"]
  Adapter -->|"DnsResolver::resolve(uri)"| DNS[("DNS / getaddrinfo")]
  Adapter -->|"handle_read(ResolveResult)"| Disc
  Disc -->|"poll_read yields Discovered"| App
```

`parse_stun_uri()` itself is pure string parsing (no I/O at all) --
`stun:`/`stuns:` scheme, hostname or IPv4/bracketed-IPv6 literal, optional
port (defaulting to 3478/5349 per RFC 7064).

## Testing

| Test file | Covers |
| --- | --- |
| `tests/stun_tests.cpp` | Message/attribute codec round-trips, RFC 5769 + RFC 8489 Appendix B.1 vectors, RFC 7983 demux |
| `tests/stun_client_tests.cpp` | `StunClientTransaction`: success, 401/438 reauth, 300 alternate server, timeout; a 438 carrying another realm retried under it, with the key derived from that realm (RFC 8489 §9.2.5) |
| `tests/stun_server_tests.cpp` | `StunServerAgent`: Binding handling, retransmission idempotency, 420/400 errors |
| `tests/stun_auth_tests.cpp` | Password-algorithm negotiation (RFC 8489 §9.2): the helpers in `auth.hpp`, the nonce cookie, the STUN server's side and the STUN client's, and a client against a server |
| `tests/stun_uri_tests.cpp` | `parse_stun_uri()` cases + `StunDiscovery` driven with a fake `DnsResolver` |

See [`tests/README.md`](../../../tests/README.md) for the full test-suite
map, and the root [`README.md`](../../../README.md)'s Conformance notes for
the MESSAGE-INTEGRITY/FINGERPRINT byte-range subtleties this layer gets
exactly right.
