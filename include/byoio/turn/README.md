# byoio::turn

A sans-IO implementation of TURN (RFC 8656): relay allocation, permissions,
channels, and data relay, both client and server sides. TURN is a STUN
extension -- most TURN messages are STUN-formatted and this layer reuses
`byoio::stun`'s codec and long-term auth rather than duplicating them; only
the TURN-specific attributes and the non-STUN ChannelData framing are new.

## Files in this directory

| File | Contents |
| --- | --- |
| `attr.hpp` | TURN attribute type constants, typed value structs (CHANNEL-NUMBER, LIFETIME, XOR-PEER-ADDRESS, DATA, XOR-RELAYED-ADDRESS, ...), the `TurnAttrValue` union (shared STUN attributes delegate to `byoio::stun::AttrValue`) |
| `codec.hpp` | `decode()`/`encode()` for `TurnMessage` (reuses `byoio::stun`'s header/TLV parsing), plus `ChannelData` encode/decode (its own 4-byte header, not STUN-formatted) |
| `stream.hpp` | `StreamDecoder`: incremental framing of a TCP or TLS byte stream into STUN messages and ChannelData (RFC 8656 §12.6) |
| `client.hpp` | `TurnClient`: one allocation's client-side state machine -- its public interface, its state and its small helpers; its larger private members are declared here and defined in `detail/` |
| `detail/client_requests.hpp` | Definitions of `TurnClient`'s request builders: Allocate, Refresh, Delete, CreatePermission, ChannelBind, Send and ChannelData |
| `detail/client_responses.hpp` | Definitions of what `TurnClient` reads back: success responses, error responses (401 and 438 included), Data indications and ChannelData |
| `detail/client_timers.hpp` | Definitions of `TurnClient`'s timers: allocation, permission and channel maintenance |
| `server.hpp` | `TurnServerAgent`: server-side state machine for many 5-tuples at once, relay I/O delegated to the adapter via `ServerAction`/`TurnServerEvent` -- its public interface, its state and its small helpers; its larger private members are declared here and defined in `detail/` |
| `detail/server_handlers.hpp` | Definitions of `TurnServerAgent`'s request dispatch and of its TURN method handlers: Allocate, Refresh, CreatePermission, ChannelBind, Send indications and ChannelData |
| `detail/server_relay.hpp` | Definitions of `TurnServerAgent`'s relay event handlers: relay socket bound or failed, a peer datagram or ICMP packet arriving |
| `detail/server_timers.hpp` | Definitions of `TurnServerAgent`'s timers: transaction cache and allocation expiry |
| `detail/server_responses.hpp` | Definitions of `TurnServerAgent`'s response building: integrity, error responses, the realm of a username |

`detail/` holds the definitions of the state machines' larger private
members, one file per concern. Each is included by `client.hpp` or
`server.hpp` after the class definition, because it needs the class to be
complete: include those, never a `detail/` header directly. A definition
written outside the class must say `inline` itself -- a member function
defined in the class body is implicitly inline, one defined outside it is
not, and gcc inlines the two differently. The definitions moved there carry
the keyword; keep it on any new one.

## The allocation lifecycle, precisely

Neither `TurnClient` nor `TurnServerAgent` ever touches a socket -- an
adapter carries bytes between them, and a *second* adapter responsibility
(opening/using the actual relay socket) sits between `TurnServerAgent` and
the peer. This is the full lifecycle `examples/turn_echo.cpp` and
`tests/netsim_turn_tests.cpp` both drive end to end:

```mermaid
sequenceDiagram
    participant App as Application
    participant Client as TurnClient
    participant Server as TurnServerAgent
    participant Relay as Relay adapter
    participant Peer as Peer

    App->>Client: handle_write(Allocate)
    Client->>Server: Allocate Request
    Server-->>Client: 401 Unauthorized (REALM, NONCE)
    Note over Client: learn realm+nonce,<br/>recompute ha1, re-issue
    Client->>Server: Allocate Request (with credentials)
    Server->>Relay: poll_read yields AllocateRelaySocket
    Relay-->>Server: handle_event(RelaySocketBound)
    Server-->>Client: 200 Success (XOR-RELAYED-ADDRESS, srflx, LIFETIME)
    Client->>App: poll_read yields Allocated{relayed, srflx}

    App->>Client: handle_write(CreatePermission{peer})
    Client->>Server: CreatePermission Request
    Server-->>Client: 200 Success
    Client->>App: poll_read yields PermissionOk

    App->>Client: handle_write(ChannelBind{peer, channel})
    Client->>Server: ChannelBind Request
    Server-->>Client: 200 Success
    Client->>App: poll_read yields ChannelBound

    App->>Client: handle_write(SendDataChannel{channel, data})
    Client->>Server: ChannelData(channel, data)
    Server->>Relay: poll_read yields SendToPeer
    Relay->>Peer: UDP datagram
    Peer-->>Relay: UDP datagram (reply)
    Relay-->>Server: handle_event(PeerDatagram)
    Server-->>Client: ChannelData(channel, data)
    Client->>App: poll_read yields DataFromPeer

    App->>Client: handle_write(Refresh)
    Client->>Server: Refresh Request
    Server-->>Client: 200 Success
    Client->>App: poll_read yields AllocationRefreshed

    App->>Client: handle_write(Delete)
    Client->>Server: Refresh Request (LIFETIME=0)
    Server-->>Client: 200 Success
    Client->>App: poll_read yields AllocationClosed
```

A few things worth calling out:
- **Allocate's success response is deferred** until the adapter reports the
  relay socket bind (`RelaySocketBound`) -- `TurnServerAgent` never assumes
  the bind succeeds synchronously.
- **ChannelData and Send indications are the application's choice.**
  `SendDataChannel` needs a live bound channel for its number (smaller
  per-packet overhead, RFC 8656 §12.4) and is rejected with an error
  otherwise; `SendTo` sends a Send indication whatever channels exist.
  Nothing falls back from one to the other.
- **Permission and channel timers** (300s / 600s, refreshed 60s before
  expiry) and the **allocation refresh/expiry timers** are all driven by
  `handle_timeout(now)` on both sides -- nothing here depends on wall-clock
  time, which is what lets `tests/turn_client_tests.cpp` and
  `tests/netsim_turn_tests.cpp` exercise multi-minute timer behavior in
  milliseconds of real test time.

## The server's relay-action model

`TurnServerAgent` processes many clients' 5-tuples at once but never opens
a socket itself -- every relay-socket operation is a `ServerAction` for the
adapter to execute, and every relay-side event (a peer's datagram arriving,
a relay socket successfully binding) comes back in as a `TurnServerEvent`:

```mermaid
flowchart LR
  Client["TURN client traffic"] -->|"handle_read(TurnServerDatagram)"| Agent["TurnServerAgent"]
  Agent -->|"poll_read yields ServerAction<br/>(AllocateRelaySocket, SendToPeer,<br/>InstallPermission, BindChannel, ...)"| Adapter["Adapter<br/>(owns the real relay sockets)"]
  Adapter -->|"handle_event(TurnServerEvent)<br/>(RelaySocketBound, PeerDatagram, ...)"| Agent
  Agent -->|"poll_write yields TurnServerOutbound"| Client
```

This split is what lets `tests/turn_server_tests.cpp` drive the full
protocol logic (error codes, quota enforcement, expiry) with a fake relay
adapter that just records which `ServerAction`s were requested, with no
real sockets anywhere in the test.

## Testing

| Test file | Covers |
| --- | --- |
| `tests/turn_tests.cpp` | Message/attribute codec round-trips, ChannelData framing |
| `tests/turn_client_tests.cpp` (and eight more files of the same executable, one of which holds no case) | `TurnClient`: Allocate success/401-reauth/300-alternate/403-forbidden/timeout, Refresh+Delete, CreatePermission, ChannelBind, Send/Data, ChannelData, refresh/expiry timers; what is let in from the server, under a permission and then only and said as what it carries (`turn_client_inbound_tests.cpp`) |
| `tests/turn_server_tests.cpp` (and six more files of the same executable) | `TurnServerAgent`: Allocate + deferred relay bind, a relay socket on an even port, all error codes (437/440/441/442/443/486/508), CreatePermission/ChannelBind, Send->SendToPeer, peer Data/ChannelData relay, retransmission idempotency, expiry |
| `tests/netsim_turn_tests.cpp` | The real client+server pair driven over `byoio::netsim`, proving a relay candidate bypasses a Symmetric-NAT'd client's own mapping/filtering end to end; the same client asking that server for an even relayed port, and for the reserved pair and the token it does not provision |

The client executable is built from eight `.cpp` files and the server from
seven -- `turn_client_delete_tests.cpp`, `turn_client_relay_tests.cpp`,
`turn_client_even_port_tests.cpp`,
`turn_client_allocate_success_tests.cpp`, ... --
with their fixtures in `tests/turn_client_support.hpp` and
`tests/turn_server_support.hpp`. One of the client's files holds no case:
`turn_client_names.cpp` includes `byoio/turn/client.hpp` alone and names what
that header exports into `byoio::turn`, so the build stops if a name goes.
[`tests/README.md`](../../../tests/README.md) says which file holds what.

See [`tests/README.md`](../../../tests/README.md) for the full test-suite
map. `examples/turn_echo.cpp` (gated behind `BYOIO_BUILD_EXAMPLES`) runs
this exact lifecycle over real loopback UDP with no external TURN server;
`examples/turn_coturn_test.cpp` runs it against a real coturn deployment.

## Authentication and deferred relay binds

Configure the authentication realm with
`TurnServerAgent<> server(&credentials, "service.example")`; the default is
`example.org`. A request cannot choose another realm. Source-bound nonces expire
within one hour and are renewed with 438. Password algorithms are negotiated
(RFC 8489 §9.2): each challenge lists what the policy can derive keys for as
PASSWORD-ALGORITHMS, and a request that echoes the list and names
PASSWORD-ALGORITHM is answered with MESSAGE-INTEGRITY-SHA256; a request naming
neither attribute is processed as MD5. The policy is `CredentialPolicy` from
`stun/server.hpp`; the rules are in `stun/auth.hpp`, shared with the STUN server.

Each pending client request retains its own signing key, so a challenge on one
operation cannot invalidate another operation's response. Repeated authentication
challenges are limited to three retries per operation; an unchanged-credentials
401 ends the operation, while valid 438 renewals remain possible within that
budget. Failed Allocate authentication leaves the client ready for an explicit
new Allocate command.

Server response caching and in-flight suppression use `(source, transaction ID)`.
Pending relay binds count toward the allocation quota. A different Allocate for
an already-pending client tuple receives 437 without replacing the original bind
or emitting another allocation action. A delayed allocation response uses the
key captured at authentication, even if credentials change before binding ends.
Unexpected late bound sockets are freed; duplicate callbacks for the active
socket are harmless. The adapter is still the one to report bind success or
failure, but it cannot stall a client for good: a pending Allocate whose bind
result never arrives is failed with a 508 after 40 seconds, which releases the
5-tuple and its quota slot. Routing ICE through a relay is not this module's
job; `byoio::ice::RelayBridge` ([`ice/relay_bridge.hpp`](../ice/relay_bridge.hpp))
does that translation.

Server method validation follows RFC 8656 §§7.2, 8.2 and 12.2:
Allocate requires a well-formed REQUESTED-TRANSPORT (UDP); ChannelBind rejects
channel-to-peer or peer-to-channel conflicts with 400 while allowing refreshes of
the same pair. Refresh rejects a mismatched REQUESTED-ADDRESS-FAMILY with 443.
Allocate and nonzero Refresh lifetimes use a 600-second default/floor and a
3600-second maximum. `set_default_lifetime(seconds)` and
`set_maximum_lifetime(seconds)` configure those bounds; the default is at least
one second and the maximum is always at least the default. Zero Refresh deletes
the allocation; zero Allocate uses the default. The selected Allocate lifetime
is retained while the adapter binds the relay socket.

An Allocate with EVEN-PORT and R = 0 (RFC 8656 §7.2) is the adapter's to
honour. Its `AllocateRelaySocket` action carries `even_port`, and the adapter
binds again while the system hands it an odd port -- a bounded number of
times, as `examples/turn_echo.cpp` and the server program of
`tests/interop_auth/` do -- and reports `RelaySocketError` when it finds none.
A socket the adapter reports on an odd port is released with `FreeRelaySocket`
and the request is answered 508, as a failed bind is.

Reservation tokens, EVEN-PORT with the R bit (a reserved pair of ports) and
dual-family allocation remain unsupported by the relay-action interface: the
server provisions no reserved pair and honours no token.
Invalid attribute combinations return 400; otherwise requests for these
resources return 508 instead of silently ignoring their requirements -- after
the address family's own answer, so a family the server has not is 440
whatever else is asked for (RFC 8656 §7.2, steps 7 and 8). Other
malformed attribute decoding remains subject to the existing discard behavior;
the explicit malformed-transport 400 path requires valid framing and decodable
remaining attributes.

`TurnClient` asks for an even port when its application does (RFC 8656 §7.1,
§18.7). An Allocate command with `even_port` set carries EVEN-PORT, with the R
bit when `reserve_pair` is set too, and carries it still after a 401 or a 438
re-issues the request. Three combinations are refused before anything is
built, as §7.1 rules them out: EVEN-PORT with a RESERVATION-TOKEN, a
`requested_family` with one, and `reserve_pair` without `even_port`. The
`Allocated` event carries the RESERVATION-TOKEN of the success when the server
reserved the next-higher port -- for a later Allocate's `reservation_token`,
from another transport address -- and its `relayed` address is the one
granted. A 508 is reported as an `Error` and leaves the client Idle, for
the application to ask once more without the attribute (§7.4). Against this
server an even port is granted, and the R bit and a token are the 508 above;
coturn grants all three, which `tests/run_coturn_auth.py` reads on the wire.

The event also says what a success did not give of what the request asked
(§7.2), as a server that did not honour it gives: `odd_port`, when EVEN-PORT
was in the request and the relayed port is odd; `no_reservation_token`, when
the R bit was and the success brought no token; `other_address_family`, when
the relayed address is in another family than the one requested, or than
IPv4 when none was -- the family an ordinary Allocate is for -- and no
`reservation_token` was presented: the address a token reserved is its own.
The allocation stands, on the address it was given, and whether the application
can handle the families of `relayed` and `srflx` is its own to judge, as §7.3
asks of the client. One that cannot use it deletes it (§8.1) with the command
every other request goes by, a `TurnClientCmd` of kind `Delete` through
`handle_write()`:

```cpp
byoio::turn::TurnClientCmd cmd{};
cmd.kind = byoio::turn::TurnClientCmd::Kind::Delete;
auto result = client.handle_write(cmd);  // a Refresh with LIFETIME zero goes out
```

The client leaves `allocated()` as the request goes out, and reports
`AllocationClosed` when the server's success is in, an `Error` when it is not.
A `Refresh` command whose `lifetime` is zero is the same request (§8.1), and
the client takes it as this command. The parity of an allocation made with a
`reservation_token` is not judged: the port a token reserved is the one above
an even one, odd by design.

A success that lacks what §7.2 has it carry is not applied. An Allocate
success without XOR-RELAYED-ADDRESS or XOR-MAPPED-ADDRESS -- one of a family no
decoder reads is left out of the response, RFC 8489 §6.3.3 -- or whose LIFETIME
is missing or zero, fails the Allocate: no `Allocated` is reported, nothing is
kept, the client is Idle again, and an `Error` (category `Parse`) names the
attribute that is missing. The response is the server's own, it having passed
the integrity check, so nothing is waited for: the application asks again.
The server may hold the allocation the client cannot use until its lifetime
runs out, and an Allocate from the same transport address is answered 437
until then.

A Refresh success without LIFETIME fails the refresh the same way, and the
allocation keeps the deadline it had (§8.3). One with LIFETIME zero is no
renewal: the allocation closes on the response, with an `AllocationClosed`
whose `error` says that a Refresh was granted no lifetime. While a `Delete`
is in flight an `Error` says it instead, and the `Delete`'s own outcome
reports the end, whatever comes meanwhile: no timer tick ends the allocation
or wakes for its deadline; a grant to another pending Refresh is not applied
and is said as an `Error`, and so is a success for a pending
`CreatePermission` or `ChannelBind`, by a `PermissionError` with the peer or
an `Error` with the peer and the channel, saying why the allocation is over;
and no `Send` is taken. A 437 answering a request other than the `Delete` (§5)
is handled the same way: the request fails by an event of its own, with its
peer and the server's reason, and the allocation is gone from then on, the
`Delete` reporting the end. A `Delete` that succeeds, or is answered 437,
closes the allocation; one that fails or gives up closes it after the `Error`
that says so, with an `AllocationClosed` whose `error` says which said the
allocation was over, a Refresh granted no lifetime or a 437 to another
request, the first of the two; what says a success was not applied meanwhile
names the same cause. With no `Delete` in flight, another request's 437
closes the allocation on the response. The `Delete`'s own success needs no
LIFETIME, and closes the allocation whatever LIFETIME it carries.

A response the server must sign or fingerprint but has no room for (a
challenge whose realm puts it within a few bytes of the message limit) is
neither sent nor cached: `handle_read` returns the error instead. The
`STUN` server already behaved this way; `TurnServerAgent` used to drop
those two results and send the response unsigned.

Client expiry handling exposes `PermissionExpired` (IP-wide peer address, port
zero) and `ChannelExpired` (peer and channel) events. `poll_timeout()` includes
expiry as well as refresh deadlines. A timer drive removes expired resources
before issuing automatic refreshes; allocation closure supersedes individual
resource expiry events. Successful CreatePermission or ChannelBind refreshes the
same IP permission even when a different peer port is used. ChannelData sends
require a live binding, and expired inbound ChannelData is discarded even before
the next timer drive. Expired channel bindings are held for the RFC 8656 §12
five-minute rebinding quarantine and reclaimed once elapsed on timer drives, on
subsequent `ChannelBind` checks, and when the allocation closes. Send indications carry no integrity attributes; a present,
zero-length DATA attribute is relayed as an empty UDP datagram. A Send indication carrying an unknown
comprehension-required attribute is not relayed (RFC 8489 §6.3.2); one carrying an unknown
comprehension-optional attribute is, the attribute ignored.

Peer data from the server is delivered under a permission, and then only
(§11.4, §12.6). A Data indication and a ChannelData are said as `DataFromPeer`
exactly while the client believes there is an active permission for the peer:
one installed by a `CreatePermission`'s or a `ChannelBind`'s success, its
lifetime not past (before any timer drive reports the expiry), on an
allocation the server has not said is over, as a 437 to another request or a
Refresh granted no lifetime does. A ChannelData also needs its binding live, as
before. So nothing is let in for a peer no permission was installed for or
whose `CreatePermission` is still in flight, nor once the allocation has
closed, whatever ended it. While a `Delete` is in flight and the server has not
said the allocation is over, data for a permitted peer is still delivered.

A Data indication carrying an unknown comprehension-required attribute is
not let in (RFC 8489 §6.3.2), as a Send indication carrying one is not relayed. What counts as
understood is the STUN layer's table (`is_understood_attr()`, `stun/attr.hpp`), and an attribute after
MESSAGE-INTEGRITY is ignored, as by the decoders (§9).

A Data indication is said as what it carries (§11.4, §11.6). One with an ICMP
attribute -- a server's relay of an ICMP error about a packet on its way to
the peer (§11.5) -- is said as a `PeerIcmp` event: the peer, and the
attribute's type, code and Error Data (§18.13) in the event's `icmp`. The peer
is the address the packet was on its way to, which a server names with port 0
where it has no port for it; a permission being the address's, that is let in
as any other is. The family of `peer` says whether the type and code are
ICMPv4's or ICMPv6's, and what they mean is the application's to say. An
indication with both a DATA and an ICMP attribute is that event and no data,
and one with neither attribute is discarded: a DATA attribute with zero bytes
is data, an empty datagram, and is delivered as before. Before, an indication
with an ICMP attribute, or with neither, was said as `DataFromPeer` with no
data, and the ICMP was lost.

A 300 response terminates the transaction and restores a failed Allocate to an
idle, reusable state, and is reported as an `Error` event with code 300.
Answering a request on a live allocation, it is that request's failure as any
other is. Every failure of a request is said for the request it was: a
`CreatePermission`'s by a `PermissionError` naming the peer, any other
request's by an `Error`, a `ChannelBind`'s naming the peer and the channel --
an error response of any code, a 300, a challenge refused or too large to
re-issue under, a timeout, a connection that failed, and a success not applied
on an allocation the server has said is over. The
server a 300 names is read with `alternate_server()`: the first ALTERNATE-SERVER
of the response, held until the next Allocate goes out, and empty when the 300
carried none. RFC 8489 §10 has a server that offers a second address, of the
other family, put it after the one of the request's own family, so the first
is the one this library reports. Automatic redirect following remains
outside the core: RFC 8656 §7.4 has the client try the alternate server
before any other, and that is left to the application, with the client and
transport it picks for that server. A rejected Delete preserves the existing
allocation rather than leaving the client in the deleting state.

`TurnClient` builds a request before it arms a transaction. One that cannot
be encoded, or has no room left for MESSAGE-INTEGRITY because the challenged
realm is tens of bytes short of 64 KiB, fails its `handle_write` and leaves
nothing pending. A challenge too large to re-issue under ends its
transaction with an `Error` (or `PermissionError`) event and is not adopted:
the client keeps the credentials it had. A refresh that a timer fired and
could not be built is reported the same way and retried, like one that timed
out. One that is answered with a failure other than a timeout is reported the
same way and is not sent again: no retry is armed, and the permission, the
channel binding or the allocation lives to its expiry, which a later timer
drive reports (`PermissionExpired`, `ChannelExpired` or `AllocationClosed`),
unless the answer says the allocation is over, which closes it (above). An
application that wants the resource kept sends the request again itself.
