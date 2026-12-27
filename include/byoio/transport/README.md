# byoio::transport

Two header-only adapters. `blocking_udp.hpp` is a blocking-UDP socket wrapper
and two loop drivers that run a sans-IO `Protocol` over real sockets under the
real wall clock. This is example/integration code, not core -- nothing in
`byoio::core`/`stun`/`turn`/`ice` includes this header or any OS socket
header, and only the examples include it (they are gated behind
`-DBYOIO_BUILD_EXAMPLES=ON` in CMake). `blocking_udp.hpp` uses POSIX headers
(`arpa/inet.h`, `sys/socket.h`, `poll.h`, `unistd.h`) and has not been verified
on MSVC/Windows. `tls_stream.hpp` is `TlsStream`, a TLS
engine over OpenSSL memory BIOs that touches no socket either; it is exported
as `byoio::transport::tls` whenever `BYOIO_CRYPTO` is `openssl`, because the
TURN stream tests use it. `byoio::netsim` is the other adapter in this
codebase, satisfying the exact same shapes (`SimSocket` mirrors `UdpSocket`)
but over a simulated network instead of real sockets; the asynchronous ones
live under [`examples/asio/`](../../../examples/asio/README.md).

## Files in this directory

| File | Contents |
| --- | --- |
| `blocking_udp.hpp` | `UdpSocket` (open/bind/sendto/recvfrom/wait_readable), `TransportAddress`↔`sockaddr` conversions, `resolve()` (blocking `getaddrinfo`), `format_address()`, and `run_blocking_client`/`run_blocking_server` loop drivers |
| `tls_stream.hpp` | `TlsStream`: TLS over memory BIOs -- the caller moves the ciphertext over its own stream. Handshake, read, write and shutdown, with a `Failure` that reports the OpenSSL error, its cause and the certificate verify result. Borrows an `SSL_CTX`; no socket |

## The adapter loop, concretely

Every other module's README shows the generic `Protocol` push/pull shape;
this is what actually driving it over a real socket looks like, matching
what `run_blocking_client`/`run_blocking_server` and the examples do:

```mermaid
sequenceDiagram
    participant Proto as Sans-IO Protocol
    participant Loop as run_blocking_client/server
    participant Sock as UdpSocket

    Loop->>Proto: poll_timeout() -> schedule a wait deadline
    Loop->>Sock: wait_readable(deadline)
    alt socket became readable
        Sock-->>Loop: recvfrom() -> (from, bytes)
        Loop->>Proto: handle_read({from, bytes})
    else deadline elapsed
        Loop->>Proto: handle_timeout(now)
    end
    Proto-->>Loop: poll_write() -> Outbound
    Loop->>Sock: sendto(to, bytes)
    Proto-->>Loop: poll_read() / poll_event() -> deliver to caller
```

`UdpSocket` is move-only RAII (construction is just `open()`+`bind()`;
destruction closes the fd) and deliberately minimal -- no retry/backoff
logic of its own, since that already lives in `byoio::stun::RetxState` on
the sans-IO side. `open()` on a socket that is already open closes the old
one; an `open()` that fails (`socket()`) throws `std::system_error` and leaves
the socket it held, if any, untouched. It sets nothing on the new socket: the
socket binds exclusively, so `bind()` to an address and port another socket
holds fails with `EADDRINUSE` (until v0.24.0 `open()` set `SO_REUSEADDR`, and
two sockets could be bound to one port and share it); an application that
wants that sets the option itself, through `fd()`, on each socket that is to
share the port, before `bind()`.
`format_address()` is for diagnostics: an address it cannot
format comes out as `<invalid>`, never as an exception. `resolve()` is a
thin blocking `getaddrinfo()` wrapper used
by the example binaries to turn a hostname on the command line into a
`TransportAddress` (it throws `std::runtime_error` when `getaddrinfo()`
fails or returns no address); production code with stricter latency
requirements would want a non-blocking resolver instead (see
`byoio::stun::uri.hpp`'s
`DnsResolver` concept for the sans-IO side of that).

## Why this is example code, not core

`byoio::transport` exists to prove the sans-IO design actually works end to
end (`examples/stun_loopback_test.cpp`, `turn_echo.cpp`, `ice_echo.cpp`)
and to give the interop tests (`turn_coturn_test.cpp`,
`ice_nice_interop_test.cpp`) something real to talk over. A production
consumer of this library is expected to bring its own adapter suited to
its own I/O model (sync, async, embedded) -- that's the entire point of the
sans-IO split. See the root [`README.md`](../../../README.md)'s "Sans-IO"
section for why the split exists, and
[`examples/README.md`](../../../examples/README.md) for what each example
built on this adapter demonstrates.
