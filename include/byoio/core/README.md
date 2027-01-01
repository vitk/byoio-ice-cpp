# byoio::core

The sans-IO foundation every other layer (`crypto`, `stun`, `turn`, `ice`,
`netsim`) builds on: byte buffers, a bounds-checked parser/serializer, a
transport-address type with the STUN address codecs, a minimal error/result
type, and the `Protocol` concept that defines the push/pull shape every
state machine in this codebase implements. Nothing here touches a socket,
a clock, or any OS API.

## Files in this directory

| File | Contents |
| --- | --- |
| `concepts.hpp` | The `Protocol<Rin, Win, Ein>` concept -- the push/pull shape every sans-IO state machine (`StunClientTransaction`, `TurnClient`, `IceAgent`, ...) implements |
| `result.hpp` | `result<T, E>`: a minimal `std::expected`-like type (C++20 predates `std::expected`) |
| `error.hpp` | `Error`: category + code + optional message, convertible to `std::error_code` |
| `bytes.hpp` | `Bytes`/`ByteSpan`/`MutByteSpan` -- `std::byte`-based buffer types; no raw `char*` anywhere in the codec layers |
| `cursor.hpp` | `Cursor` (bounds-checked big-endian reader) / `Writer` (append-only buffer builder) |
| `ints.hpp` | Big-endian `load_be16/32/64`/`store_be16/32/64`, plus the STUN magic cookie constant |
| `transport_address.hpp` | `TransportAddress` (IPv4/IPv6 + port) and the MAPPED-ADDRESS / XOR-MAPPED-ADDRESS value codecs shared by STUN and TURN |
| `clock.hpp` | The `Clock` concept + `FakeClock`, a manually-advanced clock for deterministic tests |

## The `Protocol` concept

Every state machine in this codebase -- `StunClientTransaction`,
`StunServerAgent`, `TurnClient`, `TurnServerAgent`, `CandidateGatherer`,
`IceAgent`, `CheckClientTransaction`, `StunDiscovery` -- implements the same
shape: push bytes/commands/events in, poll bytes/results/events out, with
time driven explicitly rather than read from a real clock. An adapter
(`byoio::transport`'s blocking UDP sockets, `byoio::netsim`'s simulated
network, or any other I/O backend) owns the loop:

```mermaid
flowchart LR
  Adapter["Adapter<br/>(owns the real I/O)"]
  Proto["Sans-IO Protocol<br/>(StunClientTransaction · TurnClient ·<br/>CandidateGatherer · IceAgent · ...)"]
  Adapter -->|"handle_read(Rin)"| Proto
  Adapter -->|"handle_write(Win)"| Proto
  Adapter -->|"handle_event(Ein)"| Proto
  Adapter -->|"handle_timeout(now)"| Proto
  Proto -->|"poll_write() yields Wout"| Adapter
  Proto -->|"poll_read() yields Rout"| Adapter
  Proto -->|"poll_event() yields Eout"| Adapter
  Proto -->|"poll_timeout() yields time_type"| Adapter
```

- `handle_read`/`handle_write`/`handle_event`/`handle_timeout` all return
  `result<void, error_type>`.
- `poll_read`/`poll_write`/`poll_event`/`poll_timeout` all return
  `std::optional<...>` -- `std::nullopt` means "nothing pending right now",
  not an error.
- `time_type` is caller-supplied (every protocol layer in this codebase
  uses `byoio::stun::TimePoint`, a `std::chrono::steady_clock::time_point`
  alias); the sans-IO core never reads a real clock itself.

See the root [`README.md`](../../../README.md)'s "Sans-IO" section for the
adapter-loop pseudocode this concept drives, and `clock.hpp`'s `FakeClock`
for how tests advance time deterministically without that loop at all.

## `result<T, E>` and `Error`

`result<T, E>` is a small, constrained `std::expected`-like type (this
project targets C++20, which predates `std::expected`): `T` and `E` must be
distinct types, and `E` must be default-constructible. Every decoder
(`byoio::stun::decode`, `byoio::turn::decode`, ...) returns
`result<Message, Error>`; every `Protocol::handle_*`/`close` method returns
`result<void, Error>`.

`Error` is one value that flows through the whole codebase: an
`ErrorCategory` (`Parse`/`Auth`/`Transaction`/`Turn`/`Crypto`/`Buffer`/
`Invalid`), a numeric `code`, and an optional human-readable `message`.
`make_error_code(Error)` converts it to a `std::error_code` so an adapter
can surface failures through standard error-handling machinery if it wants
to, without this library depending on any particular error-reporting style.

## `Cursor` / `Writer`

Parsing never touches a raw pointer directly: `Cursor::read_u8()`/
`read_be16()`/`read_be32()`/`read_span(n)` all return `result<T, Error>`,
so malformed/truncated input becomes an ordinary parse error (matching
every RFC's "silently discard on malformed input" requirement) instead of
undefined behavior. (`Cursor` returns `result`/`Error` rather than
throwing, but it is not a `noexcept` class: `Error` owns an optional
message string, so an allocation failure surfaces as `std::bad_alloc`
like everywhere else in this library.) `Writer` is the symmetric
append-only builder, with `pad_to(boundary)` for STUN/TURN's 4-byte
attribute padding.

## `TransportAddress`

One IP+port type (`Family::IPv4`/`IPv6`, a `std::variant<Ipv4, Ipv6>`, and
a `port`) shared by every layer above. `write_address_value`/
`read_address_value` implement the plain MAPPED-ADDRESS wire format (RFC
8489 §14.1); `write_xor_address_value`/`read_xor_address_value` apply the
XOR mask (port XOR the magic cookie's high 16 bits; address XOR the cookie,
or cookie||transaction-id for IPv6) used by XOR-MAPPED-ADDRESS and every
TURN attribute built the same way (XOR-PEER-ADDRESS, XOR-RELAYED-ADDRESS).
`is_supported_family_byte()` and `names_unsupported_address_family()` say of
an address attribute's value whether it names a family these readers cannot
read (RFC 8489 §14.1 defines two): the decoders go by it to ignore one in a
response (§6.3.3).
`operator<=>` gives `TransportAddress` a total order, which is what lets
`TurnServerAgent` key its permission/channel maps by peer address directly.

## Testing

`tests/core_tests.cpp` covers `result`/`Error`/`Cursor`/`Writer`/
`TransportAddress` round-trips and edge cases directly; every other test
suite exercises this layer indirectly through the protocol code built on
top of it. See [`tests/README.md`](../../../tests/README.md) for the full
test-suite map.
