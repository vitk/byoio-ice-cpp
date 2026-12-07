# byoio::netsim

A simulated UDP network fabric for deterministic NAT-traversal testing (M12).
It models configurable NAT topologies -- private segments behind NAT boxes,
uplinked to a public segment -- that real `byoio` protocol objects
(`StunClientTransaction`, `TurnClient`, `CandidateGatherer`, `IceAgent`, ...)
run over through adapters shaped just like the real ones, turning the whole
NAT-traversal scenario matrix into fast, deterministic, in-process unit tests.

This document carries the architectural narrative that used to live in
`network.hpp`'s and `nat.hpp`'s file-header comments. Those headers now stay
short and point back here; this keeps the "how the whole thing fits together"
explanation in one browsable place with diagrams, while per-function comments
in the headers stay next to the code they explain.

An independent socket-level stream simulator also exercises TURN over TCP/TLS
with UDP relay allocations. It shares clock types with the UDP fabric, but does
not apply UDP NAT behavior to TCP. See [usage and scope](../../../docs/stream-simulation.md).

## Files in this directory

| File | Contents |
| --- | --- |
| `network.hpp` | `SimNetwork`: segments, address pools, topology, virtual clock, link impairment, the routing pipeline (`send()`) |
| `nat.hpp` | `NatBox`: RFC 4787 mapping/filtering/port-assignment/mapping-refresh/hairpinning; `NatPresets` (RFC 3489-style Full/Restricted/Port-Restricted Cone, Symmetric) |
| `stream.hpp` | `SimStreamNetwork`/`SimStreamSocket`: ordered streams, connect/listen/accept, partial I/O, backpressure, latency/jitter, half-close/reset |
| `socket.hpp` | `SimSocket` (mirrors `byoio::transport::UdpSocket`), `SimInterfaceEnumerator` (structurally shaped like `byoio::ice::InterfaceEnumerator`) |
| `ice_interface_adapter.hpp` | `IceInterfaceEnumeratorAdapter`: the one file in this directory that depends on `byoio::ice`, bridging `SimInterfaceEnumerator` to `byoio::ice::InterfaceEnumerator`'s concept for real |
| `time.hpp` | Shared `Clock`/`TimePoint`/`Duration` aliases (same underlying type as `byoio::stun`'s, so a `SimNetwork`'s `now()` can drive any sans-IO `Protocol`'s `handle_timeout()` with no link dependency) |
| `detail/xorshift64.hpp` | A small deterministic PRNG shared by `SimNetwork` (link impairment) and `NatBox` (port assignment) |

## Design principle: adapter-layer parity with `byoio::transport`

Nothing in `byoio::core`/`stun`/`turn`/`ice` includes anything under
`byoio/netsim/`, and none of `network.hpp`/`nat.hpp`/`socket.hpp`/`time.hpp`
include `stun`/`turn`/`ice` either -- this library only ever moves opaque byte
payloads between endpoints, the same dependency discipline
`byoio/transport/blocking_udp.hpp` already follows. The sole, deliberate
exception is the separate, opt-in `ice_interface_adapter.hpp` (see below),
which exists purely to bridge `SimInterfaceEnumerator` into
`byoio::ice::InterfaceEnumerator` for code that wants it; nothing else in this
directory includes it or depends on `byoio::ice`. A sans-IO `Protocol` cannot
tell whether the bytes it's handed came from a real socket or from here:

```mermaid
flowchart LR
  subgraph real["Real world"]
    RSOCK["UdpSocket<br/>(byoio::transport)"]
    RIF["OS getifaddrs()"]
    RNAT["Physical NAT / router"]
  end
  subgraph sim["Simulated (this library)"]
    SSOCK["SimSocket"]
    SIF["SimInterfaceEnumerator"]
    SNAT["NatBox"]
  end
  PROTO["Sans-IO Protocol<br/>StunClientTransaction · TurnClient ·<br/>CandidateGatherer · IceAgent"]
  RSOCK -.drives.-> PROTO
  RIF -.drives.-> PROTO
  SSOCK -.drives.-> PROTO
  SIF -.drives.-> PROTO
  RNAT -.transparent to.-> PROTO
  SNAT -.transparent to.-> PROTO
```

`SimSocket` mirrors `UdpSocket`'s `bind/local_addr/sendto` surface --
construction against a `SimNetwork` stands in for `UdpSocket::open()` -- plus
a non-blocking `recvfrom()` in place of `wait_readable()+recvfrom()`, since
there's no real fd to block on. `SimInterfaceEnumerator` satisfies
`byoio::ice::InterfaceEnumerator`'s concept shape structurally but not
nominally (its `InterfaceAddress` is a distinct type from `byoio::ice`'s), so
this library can include/link neither `byoio::ice` nor anything else outside
`byoio::core`. The separate, opt-in
[`ice_interface_adapter.hpp`](ice_interface_adapter.hpp) bridges the two for
code that wants to drive a real `CandidateGatherer` against a
`SimInterfaceEnumerator` -- see `tests/ice_nat_sim_tests.cpp` for a worked
example.

## Topology model

A `SimNetwork` is a forest of named `Segment`s (e.g. `"alice-lan"`,
`"public"`), each with its own address pool. A segment optionally has a
*parent* segment it's connected to (an uplink):

- `connect(child, parent, link)` wires a plain bidirectional link
  (impairment only, no address translation).
- `attach_nat(child, parent, cfg, link)` wires the same link but through a
  `NatBox` (see below) that rewrites/filters traffic crossing it. One
  external host address is auto-allocated from the *parent's* pool -- a
  NAT's WAN address is, after all, just one address within its uplink's
  address space.

A segment's pool hands out host addresses `.1`-`.254` and, to a bind that
asks for none, ports: 49152-65535, RFC 6335's dynamic/private range, the
counter starting over at 49152 after 65535. A bind that names a host but
no port gets the next free one; when every port is taken, the bind throws.

A segment with no parent is a tree root (the real public Internet, in this
model). Chaining `attach_nat()` calls models a double-NAT/NAT444 topology:

```mermaid
flowchart BT
  inner["alice-inner<br/>(Alice's host)"] -->|attach_nat: NAT_inner| mid["alice-mid"]
  mid -->|attach_nat: NAT_mid| pub["public<br/>(root, STUN/TURN servers, Bob)"]
```

## Routing, precisely

Addresses are not globally meaningful once NAT is involved: the same
external `(addr, port)` a sender targets may, over the lifetime of the
simulation, belong to different internal hosts, and only exists as an entry
in one specific `NatBox`'s mapping table (not as a registered endpoint). So
`SimNetwork::send()` cannot simply look up the destination once; it
alternates two phases until it either finds the destination or runs off the
root:

```mermaid
flowchart TD
  Start(["send(from, to, data)"]) --> Search["search_downward(current_segment, to)"]
  Search -->|"found: real endpoint, or a child<br/>NatBox's peek_internal() resolves it"| Filter["Walk the top-down hop chain:<br/>permits() at each NatBox,<br/>note_inbound_accepted() if so"]
  Filter -->|"any hop rejects"| Drop(["dropped"])
  Filter -->|"all hops pass"| Deliver(["scheduled for delivery<br/>(latency/jitter applied)"])
  Search -->|"not found on this segment<br/>or any child"| Root{"current_segment<br/>is a tree root?"}
  Root -->|"yes"| Drop
  Root -->|"no, has a parent"| Ascend["Ascend one hop:<br/>if NAT'd, translate_outbound()<br/>(rewrites apparent source;<br/>excludes this child from the<br/>next search if hairpinning is off)"]
  Ascend --> Search
```

1. **Ascend** from the sender's own segment toward the root, one hop at a
   time. At every segment visited (including the very first, the sender's
   own), attempt a **downward search** for the destination address before
   ascending further. Ascending through a `NatBox` calls
   `NatBox::translate_outbound()`, which rewrites the packet's apparent
   source and is keyed by the *original* destination address throughout (it
   never changes mid-ascent -- only the source does, hop by hop).
2. **Search downward** from a given segment `S` for a given (possibly
   already partially NAT-translated) address `A`: if `A` is a real bound
   endpoint on `S`, found. Otherwise, for every child segment of `S`, if
   that child has a `NatBox`, ask it (read-only) whether it currently owns
   `A` as a live external mapping (`NatBox::peek_internal()`); if so,
   recurse the search into that child with `A` replaced by the mapping's
   internal address. A plain (NAT-less) child is searched directly with `A`
   unchanged. This recursion is what finds a peer behind a *different* NAT
   sharing an ancestor segment, a server sitting directly on an ancestor
   segment, and -- recursing through more than one level -- a double-NAT
   chain, all via the same logic.

Once a downward search succeeds, the resulting top-down chain of `NatBox`
hops is walked again applying **filtering** (`NatBox::permits()`) against
the single apparent-source address the ascent phase computed (a NAT only
ever rewrites a packet's source on the way *out* through its own boundary,
so that address does not change again while descending through other NATs
further down the tree -- this is also why only one filtering pass, not a
second translation pass, happens on the way down). Any hop's filter
rejecting the packet drops it entirely; passing every hop commits each
one's `NatBox::note_inbound_accepted()` (for `mapping_refresh`) and
schedules delivery with the combined latency/jitter of every edge crossed,
in either direction.

### Hairpinning

`NatBox::config().hairpinning`: ascending through a NAT with hairpinning
*disabled* excludes that same child segment as a downward-search candidate
throughout the remaining ascent and every recursive search -- including
plain intermediate segments and additional NAT ancestors. Each crossed
hairpin-disabled NAT remains excluded for this packet. Without this, the algorithm above would always
find a packet addressed to one's own NAT's sibling internal host (that's
exactly how a hairpin-*capable* NAT behaves), which is correct only when
hairpinning is actually enabled. See
`tests/ice_nat_sim_tests.cpp`'s hairpinning scenario for a worked example
(two hosts behind one shared NAT, reachable via each other's
server-reflexive address only when hairpinning is on).

### Virtual clock

`SimNetwork::now()` only ever changes via `advance(Duration)`/
`advance_to(TimePoint)`, never real wall time -- the same fake-clock idiom
already used by `StunClientTransaction::now()`/`TurnClient::now()` in this
codebase's tests, just centralized once per simulated network instead of
duplicated per protocol object.

## NAT semantics (`NatBox`)

RFC 4787 treats a NAT's behavior as several independent axes rather than a
single "NAT type" label:

| Axis | RFC section | Values |
| --- | --- | --- |
| Mapping behavior | §4.1 | Endpoint-Independent (reused for any destination) / Address-Dependent (reused per destination IP) / Address-and-Port-Dependent ("symmetric": unique per destination `(addr, port)`) |
| Filtering behavior | §5 | Endpoint-Independent (any sender) / Address-Dependent (only an IP previously sent to) / Address-and-Port-Dependent (only an exact `(addr, port)` previously sent to) |
| Port assignment | §4.2.1 | Preservation / no-preservation (sequential or random) / the non-conformant "port overloading" (modeled anyway, to demonstrate exactly why REQ-3 forbids it) |
| Mapping refresh | §4.3 | Outbound-only / outbound-and-inbound |
| Hairpinning | §6 | on / off |

The classic RFC 3489 names -- Full Cone, Restricted Cone, Port-Restricted
Cone and Symmetric -- are specific `(mapping, filtering)` combinations, exposed
as `NatPresets::{full_cone,restricted_cone,port_restricted_cone,symmetric}`
-- but any combination is representable via `NatBoxConfig` directly,
including unusual real-world-observed ones RFC 4787 explicitly anticipates
(e.g. symmetric mapping with endpoint-independent filtering).

### Finding: the precise symmetric-vs-symmetric mechanism

It's tempting to describe "symmetric NAT breaks ICE" as "the peer's check
arrives at an external port with no mapping at all." That's not quite
right, and getting it right matters for correctness:

- The destination peer *does* usually have a live mapping at the port being
  targeted -- that's exactly the port its own STUN Binding request created,
  which hasn't expired. `NatBox::peek_internal()` (mapping lookup) therefore
  typically **succeeds**.
- What actually rejects the packet is the **filtering** decision
  (`NatBox::permits()`): because the *sender's own* NAT also has
  Address-and-Port-Dependent mapping, it assigns a *different* external
  `(addr, port)` for this new destination than it used toward its own STUN
  server. The receiving peer's filtering table has only ever recorded
  destinations *it* sent to (its own STUN server), never this new sender
  address, so Address-and-Port-Dependent filtering rejects it.
- It's the **combination** -- the sender's mapping changes per destination,
  and the receiver's filtering demands an exact previously-seen match --
  that breaks connectivity. Neither axis alone is sufficient: a
  symmetric-mapping NAT paired with Endpoint-Independent filtering (an
  unusual but RFC-4787-legal combination) would *not* exhibit this failure.
- A genuine "no mapping at all" rejection is also modeled and does occur
  (e.g. addressing a stale, expired, or entirely made-up port), but it's a
  different, rarer case than the one that actually defeats unassisted ICE
  between two real symmetric NATs.

This is why ICE's standard mitigation is a TURN relay rather than any
cleverer STUN-only technique: a relay's address isn't subject to either
side's mapping behavior at all. See `tests/netsim_nat_tests.cpp`'s
`"the real symmetric-vs-symmetric mechanism..."` test case for a
machine-checked demonstration, and
[`docs/conformance.md`](../../../docs/conformance.md)'s RFC 4787 section for
how this fits into the project's overall RFC-conformance tracking.

## Testing

| Test file | Covers |
| --- | --- |
| `tests/netsim_network_tests.cpp` | `SimNetwork` fabric directly: same-segment delivery, latency/impairment, virtual clock, unroutable addresses |
| `tests/netsim_nat_tests.cpp` | `NatBox` directly and through `SimNetwork`: every RFC 4787 axis, the four presets, the symmetric-vs-symmetric mechanism, hairpinning, double-NAT chains |
| `tests/netsim_stun_tests.cpp` | Real `StunClientTransaction`/`StunServerAgent` over `SimNetwork`: srflx correctness under each NAT preset |
| `tests/netsim_turn_tests.cpp` | Real `TurnClient`/`TurnServerAgent` over `SimNetwork`: a relay candidate bypassing a Symmetric-NAT'd client's own mapping/filtering |
| `tests/ice_nat_sim_tests.cpp` | Real `CandidateGatherer` + `IceAgent`, unmodified, across the full ICE NAT-traversal scenario matrix (no-NAT control, Cone variants, same-LAN, hairpinning, double-NAT, consent freshness, port-assignment robustness, lossy paths, and the symmetric-vs-symmetric MUST-fail/TURN-rescued MUST-succeed pair) |

## See also

- [`docs/conformance.md`](../../../docs/conformance.md) -- the project-wide
  RFC conformance matrix, including RFC 4787 coverage status, the
  relay-candidate routing contract, and the finding from driving `IceAgent`
  over this fabric that repeated RFC 8445 §7.3.1.4 re-triggers used to
  livelock slow paths (fixed in 0.5.0).
- Root [`README.md`](../../../README.md) -- capabilities summary, namespace
  table, and the M12a-d milestone list.
