# byoio::ice

A sans-IO implementation of ICE (RFC 8445): the candidate model and
priority math, pairing/pruning, the `Checklist` scheduler (frozen
algorithm + triggered checks), connectivity-check messages, `IceAgent`
(the orchestration layer -- Ta pacing, nomination, role conflict, trickle,
ICE-lite, consent freshness, restart), `CandidateGatherer`, mDNS candidates
(an expired Internet-Draft; see `mdns.hpp`), and RFC 8839 SDP
candidate-attribute strings. This is the top of the
dependency stack: it composes `byoio::stun` (connectivity checks are plain
STUN Binding messages) and `byoio::turn` (relay candidates, via
`CandidateGatherer`) rather than reimplementing either.

## Files in this directory

| File | Contents |
| --- | --- |
| `candidate.hpp` | `Candidate`, `CandidateType`, the §5.1.2.1 priority formula, `FoundationTable` |
| `candidate_pair.hpp` | `CandidatePair`, `CandidatePairState`, `IceRole`, the §6.1.2.3 pair-priority formula |
| `checklist.hpp` | `form_pairs()`/`prune_pairs()`/`cap_pairs()`/`form_capped_pairs()` (§6.1.2.2/.4/.5) and the stateful `Checklist` scheduler (§6.1.4 frozen algorithm + §7.2.5.4 triggered checks) |
| `check.hpp` | Connectivity-check message building/parsing (§7.1-§7.3) and role-conflict resolution (§7.3.1.1) -- stateless, one message at a time |
| `check_transaction.hpp` | `CheckClientTransaction`: one pair's check, with retransmission (client side only -- the server side is stateless, see `check.hpp`) |
| `agent.hpp` | `IceAgent`: the orchestration layer wiring everything above into one `Protocol` -- its public interface, its state and its small helpers; its larger private members are declared here and defined in `detail/` |
| `detail/agent_lifecycle.hpp` | Definitions of `IceAgent`'s start, restart and pair admission (§6.1.2, §9) |
| `detail/agent_checks.hpp` | Definitions of `IceAgent`'s client side: the per-pair check transactions (§7.2), nomination and concluding (§8) |
| `detail/agent_consent.hpp` | Definitions of `IceAgent`'s consent freshness (RFC 7675) |
| `detail/agent_server_checks.hpp` | Definitions of `IceAgent`'s server side: inbound checks (§7.3) |
| `gather.hpp` | `CandidateGatherer`: host/srflx/relay candidate gathering, decoupled from `IceAgent` |
| `relay_bridge.hpp` | `RelayBridge`: translates an `IceAgent`'s relay-local outbound datagrams into `TurnClient` commands, and `DataFromPeer` events back into agent inbound datagrams -- for an agent that has a relay candidate |
| `mdns.hpp` | mDNS candidate obfuscation (an expired Internet-Draft, `draft-ietf-mmusic-mdns-ice-candidates-03`; RFC 8828 is often cited for it but defines no mechanism): `MdnsRegistrar`/`MdnsResolver` adapter concepts + `generate_mdns_name(const CP&)` (and a seedable `RNG&` overload for tests) |
| `sdp_candidate.hpp` | RFC 8839 §5.1 `a=candidate:...` string parse/format |

`detail/` holds the definitions of `IceAgent`'s larger private members, one
file per concern. Each is included by `agent.hpp` after the class definition,
because it needs the class to be complete: include `agent.hpp`, never a
`detail/` header directly. A definition written outside the class must say
`inline` itself -- a member function defined in the class body is implicitly
inline, one defined outside it is not, and gcc inlines the two differently.
The definitions moved there carry the keyword; keep it on any new one.

New STUN attributes ICE needs (PRIORITY, USE-CANDIDATE, ICE-CONTROLLED,
ICE-CONTROLLING) live in `byoio/stun/attr.hpp` alongside the existing STUN
attributes, since a connectivity check is just a STUN Binding message with
a few extra attributes -- there's no separate ICE message format.

## The `Checklist` scheduler

RFC 8445 §6.1.4's frozen algorithm groups pairs by foundation: exactly one
pair per foundation starts `Waiting` -- the one with the lowest component ID,
highest priority breaking a tie (§6.1.2.6). `is_above_in_foundation()` is that
comparison, and the state a trickled pair starts in uses it too (below). The
others start `Frozen`, and are unfrozen when a same-foundation pair succeeds
(§7.2.5.3.3) or when `next_check()` picks one because nothing else is left.
`next_check()` takes the front of the triggered-check queue if there is one,
else the highest-priority `Waiting` pair -- the lowest component ID when two
share a priority (§6.1.4.2 step 3) -- else -- when nothing is `Waiting` --
the first `Frozen` pair, in priority order, whose foundation has no pair
`Waiting` or `InProgress` (§6.1.4.2 step 2):

```mermaid
stateDiagram-v2
    [*] --> Frozen: every other pair of its foundation
    [*] --> Waiting: lowest component ID in its foundation<br/>(highest priority breaks a tie)
    [*] --> Frozen: a trickled pair that is not the topmost pair<br/>of a foundation with no Succeeded pair (RFC 8838 §12)
    [*] --> Waiting: a trickled pair that is the topmost pair<br/>of its foundation, or whose foundation has a Succeeded pair (RFC 8838 §12)
    Frozen --> Waiting: unfreeze_same_foundation()<br/>(a same-foundation pair succeeded)
    Waiting --> InProgress: next_check() dispatches it
    Frozen --> InProgress: next_check()<br/>(no Waiting pair, and no pair of its<br/>foundation is Waiting or InProgress)
    InProgress --> Succeeded: response received
    InProgress --> Failed: error response or timeout
```

The first two transitions are those of the pairs a checklist is initialized
with. A pair `IceAgent` adds after `Start()` for a trickled candidate starts
by the other two (RFC 8838 §12; see Trickle ICE below).

**A re-triggered `InProgress` pair gets a fresh check, and the in-flight one
is retired**, not shown as a state transition above since the
`CandidatePairState` doesn't change: RFC 8445 §7.3.1.4 has the *receiving*
side re-queue a pair into the triggered-check list whenever another copy of
the peer's request arrives for it, and `Checklist::trigger()`/
`pop_triggered()` dispatch that as a fresh `begin_check()`. `IceAgent` keeps
the superseded `CheckClientTransaction` as a retired one, which is what the
RFC says cancelling means: it no longer retransmits, its silence is not a
failure, and the agent "will wait the duration of the transaction timeout
for a response" -- so a late reply still makes the pair valid, and
completes a nomination, until the retired transaction times out. (Until
0.5.0 the old transaction was discarded outright, and on a path slower
than the pacing interval both sides kept resetting each other's attempt
before a reply ever landed; see
[`docs/conformance.md`](../../../docs/conformance.md)'s §7.3.1.4 finding.)

## `IceAgent` orchestration

`IceAgent` drives the whole session: it dispatches checks at a fixed pace
(`IceAgentConfig::ta`, default 50ms), answers the peer's inbound checks,
learns peer-reflexive candidates from unrecognized senders, detects and
repairs role conflicts, and declares `Nominated`/`Completed`/`Failed`:

```mermaid
sequenceDiagram
    participant App
    participant Agent as IceAgent
    participant Peer as Remote peer (via adapter)

    App->>Agent: add_local_candidate / add_remote_candidate (repeat)
    App->>Agent: handle_write(start_ice_checks())
    loop every Ta (default 50ms)
        Agent->>Agent: next_check()
        Agent->>Peer: Binding Request (CheckClientTransaction)
        Peer-->>Agent: Success, Role Conflict, or timeout
    end
    Agent->>App: poll_read yields Nominated{component, local, remote}
    Agent->>App: poll_read yields Completed
```

The controlling side nominates the highest-priority `Succeeded` pair per
component once it has one (`maybe_nominate()`, RFC 8445 §8.1.1); the
controlled side instead learns nomination from the peer's request carrying
USE-CANDIDATE (§7.3.1.5). `maybe_conclude()` only ever reports
`Completed`/`Failed` once every active check has resolved one way or
another -- an in-flight nomination check doesn't change a pair's
`CandidatePairState` (it's already `Succeeded`), so the checklist can't
otherwise tell 'waiting on a nomination response' apart from 'nothing left
to try'.

A check whose request cannot be built is treated as one that failed. The
request carries the peer's ufrag in USERNAME, and nothing bounds its
length; one long enough leaves no room for the request. Such a transaction
has nothing armed and never times out, so filing it as an active check
left its pair `InProgress` for good and the session hung instead of
concluding `Failed`.

## `IceAgentConfig` knobs

### Trickle ICE (RFC 8838)

When `trickle = true`, `add_local_candidate()`/`add_remote_candidate()`
keep working *after* `Start()`: each new candidate is paired against every
already-known candidate on the other side (via `form_capped_pairs()` for the
single-candidate case), and the new pair starts `Waiting` if it is the
topmost pair of its foundation or that foundation already has a `Succeeded`
pair, and `Frozen` otherwise (RFC 8838 §12). A redundant new pair
(same local base + remote address as an existing one) is pruned against
the existing pair, favoring priority -- except a pair with a live check
(`InProgress`) or already `Succeeded` is never displaced, a conservative
simplification of RFC 8838 §10's full pruning rule that avoids invalidating
in-flight/validated work. `local_candidates_done()`/
`remote_candidates_done()` mark each side's candidate generation complete
(§13/§14); `Failed` is only declared once both sides are done *and*
nothing is left to try, so a still-trickling session isn't misdiagnosed as
failed. When `trickle` is unset (the default), `Start()` marks both sides
done immediately, matching plain one-shot ICE.

Each side closes with its done signal, both close when ICE concludes, and
the local side closes as soon as a pair is nominated -- on either side, since
the controlled agent learns the nomination from the request that carried
USE-CANDIDATE. After any of these a local candidate is refused with an
error: RFC 8838 §13 has an agent "MUST NOT convey any more candidates" once
it has conveyed end-of-candidates, or trickle new ones after nomination, so
new candidates need an ICE restart. A remote candidate is ignored, since §14 has the agent
"MUST ignore any newly received candidates": the message is the peer's, and
the application can hand over whatever signaling delivers without having to
filter. Peer-reflexive candidates learned from connectivity checks do not
arrive this way and are unaffected. `restart_ice()` reopens both sides.

### ICE-lite (RFC 8445 §2.5/§6.2/§7.3.2/§8.2)

When `lite = true`, the agent is forced to the `Controlled` role (a lite
agent controls only when the peer is also lite) and generates no
connectivity checks at all (§2.5) -- `handle_timeout()` dispatches nothing
for a lite agent. It still answers inbound checks (a response is not a
generated check), and an accepted USE-CANDIDATE constructs the valid,
nominated pair directly and concludes ICE (§7.3.2).
`add_local_candidate()` rejects any candidate that isn't `Host` (a lite
agent MUST NOT gather srflx/relay candidates). The both-agents-lite case
(§6.2: no checks at all, each side selecting a pair from the candidate
exchange) is an explicit opt-in: set `peer_is_lite = true` alongside `lite`
-- on BOTH peers, since each side independently needs to know the other is
lite. With one pair per component both roles complete at `Start()` (the
selection is identical either way; nothing to reconcile -- §8.2's exchange
applies to the multiple-pair case). The combination with trickle is
rejected at `Start()` (candidates arriving after the one-shot selection
would never re-select).

With several pairs in a component, §8.2 has the Controlling agent send an
updated candidate list, since two agents may select different pairs. Both
sides select by one rule here, read the same from either end: within each
address family, the pair whose two addresses share the longest prefix (RFC
6724's longest matching prefix, Rule 8 of its Section 5 and Rule 9 of its
Section 6, counted over the whole address and within one address family),
then the pair of the higher priority, then the pair whose two addresses,
sorted, are the smaller; when both IPv4 and IPv6 pairs exist, each family's
winner is selected first and the two are compared by priority and sorted
addresses. Pairs are counted and selected over all formed pairs before
`max_candidate_pairs` is applied, and each configured component's selected
pair is kept through the cap (both at `Start()` and in
`peer_updated_candidates()`), so two peers with different caps still agree
on the same pair and a cap of one pair does not turn a multiple-pair session
into a single-pair one. The
Controlling side selects at `Start()`: its `Nominated` events name its
selected candidates, which is the list. Delivering it is the application's
to do, over the signaling channel that carried the candidates, and the
session is not complete until that exchange is: the Controlling side stays
`Running`, with no event and no wake-up, until the application reports how
the exchange went. With `updated_candidates_completed()` -- the peer took
the list -- a `Completed` event follows; with
`updated_candidates_failed()` the session ends with `Failed`, and a restart
is what begins another. The agent keeps no timer on the exchange: a timeout
on the signaling is the application's own. Each half of the exchange names
the session it is for. A report carries the id `pending_updated_exchange()`
gave while the exchange was pending: a restart ends an exchange with no
report, and one that arrives after that -- naming the exchange of a session
before, or one the agent never issued -- is refused and leaves the new
session's exchange pending. A list carries the peer's ufrag of the session
it was signalled under, and one of a session before a restart is refused
the same way. The Controlled
side selects nothing at `Start()` and stays `Running`, with no event and no
wake-up, until the list arrives in `peer_updated_candidates()`: the remote
candidates are replaced by it, the pairs are formed again, each component
selects the mirror of the Controlling side's pair, and ICE completes. A
component the list leaves without a pair ends the session with `Failed`.
The list is refused, and nothing changes, outside such a session:
before `Start()`, on a Controlling agent, on an agent that is not
both-lite, after ICE has concluded (a second list is that), once an
incoming check has nominated a pair, which no lite agent sends, and when it
names another ufrag than the peer's in this session. A report on
the exchange is refused while none is pending: before `Start()`, on a
Controlled agent, on an agent that is not both-lite, and after ICE has
concluded. A session with one pair for every component never had an
exchange to report.

```cpp
// Both agents lite, several pairs in a component.
// The Controlling side: Start() reported a Nominated event for each
// component. Those are its updated candidate list, for the application to
// send; the agent stays Running until it hears how the exchange went. Once
// the peer has taken the list -- or, if the exchange failed instead:
alice.handle_write(updated_candidates_completed(exchange));
alice.handle_write(updated_candidates_failed(exchange));
// A Completed event follows the first; the second ends the session with
// Failed. One of the two is sent. `exchange` is the id the agent's
// pending_updated_exchange() gave while the exchange was pending: a report
// that names another exchange is refused.
// The Controlled side, which Start() left Running, completes on the list:
// here it names one candidate, and the ufrag of the session it comes under.
bob.handle_write(peer_updated_candidates(peer_ufrag, {selected_of_the_peer}));
// A Nominated event names the mirrored pair for each component, then
// Completed.
```

### Consent freshness (RFC 7675)

When `consent = true` (and the agent isn't lite -- §1 exempts lite agents,
which only ever answer), each component's nominated pair gets a periodic
STUN Binding request once ICE concludes (reusing `check.hpp`'s
`build_check_request` via a `CheckClientTransaction` configured with zero
retransmissions, since §5.1 sends each consent check exactly once and just
tries again next interval) at a jittered `consent_period` (default 5s,
±20%). A `ConsentLost` event fires once `consent_timeout` (default 30s)
elapses since the last valid response; per §5.1 a late response after that
point does not un-latch it. The expiry is a deadline of its own: `poll_timeout()`
returns it, so an adapter that sleeps until then sees the event at the deadline,
not at the next probe. It is judged on the agent's clock whichever callback the
adapter runs first at that moment: a response read by an adapter that was late
for its timer does not refresh consent either. With it the pair's outstanding check is discarded and no
consent request is sent on the pair again, as §5.1 requires; a 403 (§5.2) ends
the probing the same way. A new session or an ICE restart is what gets consent
back. Consent jitter uses a small deterministic
xorshift PRNG seeded from the session tiebreaker rather than a
cryptographic RNG -- §5.1's jitter goal is spreading load across many
sessions, not security, so determinism (and reproducible tests) was chosen
over unpredictability.

`Start()` refuses a configuration the consent timers cannot be run with:
always a `consent_period` or `consent_timeout` that is not positive (a
period of zero would schedule every check for the present time), or longer
than half the clock's range; and unless `accelerated_clock` is set, a period
under 5s, which with the jitter would send checks less than 4s apart, or a
timeout over 30s, the two numbers of §5.1. `accelerated_clock` is for an
agent whose clock a test or a simulation advances by hand: it lets the two
timers be shortened, and nothing more. A jittered interval is never shorter
than one tick of the clock. An ICE-lite agent, and one with consent
freshness off, is not asked.

### ICE restart (RFC 8445 §9)

`restart_ice(new_local, new_remote)` resets the checklist and the candidate
lists under fresh credentials, ready for the caller to add candidates and
call `Start()` again. Role and tiebreaker are kept, as §9 leaves them.
While the new checklist runs, §12.1 keeps the previous selected pair in
service, and the caller may keep sending on it -- the pair from the most
recent `Nominated` event -- until a new one is nominated, or the restart
fails (see below). What `IceAgent` keeps for that pair is its consent: RFC
7675 §5.1 has consent freshness
continue on the previously validated pair for as long as traffic does. The
checks go out on the previous schedule, to the previous pair, under the
previous session's credentials, until a new pair is nominated for the
component or consent is lost; a `ConsentLost` during the restart is about
the previous pair. For the same reason a request from the peer that
authenticates with the previous session's credentials is answered, and
nothing else is done with it: it teaches no candidate and triggers no check.
With consent freshness on, it is answered only on a pair that is still in
service: the previous pair of a component the restart has not given a new
pair, while that pair's consent has not run out. Consent is judged on the
agent's clock here as everywhere else, so a request read by an adapter that
was late for its timer is not answered after the deadline either; its
arrival is what reports the `ConsentLost`. A pair whose consent ran out
before the restart is not answered during it either. Without
consent freshness, and for an ICE-lite agent, nothing records which pairs
are in service, so such a request is answered whatever path it arrives on.
That lasts as long as the restart does. Once it concludes, with a new pair
nominated or with `Failed`, the previous session is over: such a request is
then dropped, and the peer's consent on that pair runs out. Answered for
longer, it would keep that consent alive on a pair this endpoint has left.

A restart can fail: the new checklist runs out of pairs. Section 12.1 keeps
the previous selected pair in service only while the restart runs, so its
consent is ended then, before the `Failed` event: with a `ConsentLost`
naming the pair, for each component whose pair still had consent. A
component whose consent was already reported lost is not reported again.
That `ConsentLost` is the signal to stop sending on the pair: an
application that keeps sending after it has no consent to do so.

In a both-lite session, a restart ends an updated candidate exchange that
is pending: no report is asked for it. A report that arrives after the
restart is refused by the exchange it names, and an exchange the new session
has pending stays pending; a list of the session before is refused by the
ufrag it came under (under both-lite, above).

### Scope deliberately deferred

- **Multi-stream sessions**: one `IceAgent` runs exactly one checklist, for
  one or more *components* of a single media stream. Running several
  streams means running several `IceAgent`s and propagating a succeeded
  pair's foundation across them via each `Checklist`'s
  `unfreeze_foundation()`.
- **Triggered checks are only dispatched on the next Ta pacing tick**, not
  immediately on arrival -- simpler clock handling at the cost of a small
  latency most real stacks avoid by firing them right away.
- **Malformed or unauthenticated inbound checks are dropped silently**
  rather than answered with a STUN error response.
- **An inbound check with an unknown comprehension-required attribute is answered 420** (RFC 8489
  §6.3.1), with the list in UNKNOWN-ATTRIBUTES, signed as every answer to an authenticated check
  is, and nothing else is done with it: no role conflict is acted on and no candidate is learned.
  An attribute after MESSAGE-INTEGRITY is ignored (RFC 8489 §9), as by the decoders, and what
  counts as understood is the STUN layer's `is_understood_attr()`.
- **Candidate order preservation while trickling** (§17) and half-trickle
  interop (§16) are not specially handled -- candidates are processed in
  whatever order `handle_write()` receives them.

## Candidate gathering

`CandidateGatherer` turns an adapter-supplied interface list, plus
configured STUN/TURN servers, into `Candidate`s -- composing the existing
`StunClientTransaction`/`TurnClient` machinery rather than duplicating
protocol logic. It never touches a socket or the OS interface list itself;
that's the adapter's job via the `InterfaceEnumerator` concept, the same
"sans-IO core emits a request, adapter does the real I/O, pushes the
result back" shape `StunDiscovery`/`DnsResolver` already use.

```mermaid
flowchart LR
  Adapter["Adapter"] -->|"supply_interfaces(...)"| Gatherer["CandidateGatherer"]
  Gatherer -->|"one per surviving interface"| Host["Host candidate"]
  Gatherer -->|"one StunClientTransaction<br/>per (interface, STUN server)"| Srflx["Server-reflexive candidate"]
  Gatherer -->|"one TurnClient<br/>per (interface, TURN server)"| Relay["Relay candidate<br/>(kept allocated/refreshed)"]
  Host --> App["Application<br/>(feeds IceAgent)"]
  Srflx --> App
  Relay --> App
```

`CandidateGatherer` is deliberately decoupled from `IceAgent`: the
application drains `poll_read()` and calls
`agent.handle_write(add_local_candidate(...))` itself, pairing naturally
with a trickle-enabled agent since gathering produces candidates
incrementally -- the `GatheredCandidate::Kind::Complete` event tells the
caller when to call `IceAgent::local_candidates_done()`. One
`StunClientTransaction`/`TurnClient` runs concurrently per
`(interface, server)` pair, keyed independently, so one slow or failing
server never blocks the others; a `TurnClient` allocation is kept alive
(refreshed) for as long as the caller keeps driving `handle_timeout()`,
since the relay candidate stays usable only while the allocation lives.
When `GatherConfig::mdns` is set, each host candidate is assigned a random
`<uuid>.local` name (`mdns.hpp`) and a `RegisterMdnsName` request is
emitted for the adapter to publish it (mDNS candidates draft §3.1.1). The
name is a lowercase version 4 UUID string followed by `.local`, the form
the draft's §3.1.1 step 3 requires (RFC 4122). On the receiving side,
`parse_candidate_attribute(s, allow_mdns=true)` accepts a `.local`
connection-address with no other dot and returns it unresolved (§3.2.1,
step 1); a name with more than one dot, such as `printer.example.local`,
is an ordinary candidate there, which here means a rejected non-literal.
`raddr` is always a literal.

**Relay candidates require a relay-aware adapter.** Their base equals the
relayed address (RFC 8445 §4, "Base"), so they survive checklist pruning
independently of host pairs, and `IceOutboundDatagram::local` carries the relay
address for a relay pair. Gathering does not install the routing:
`byoio::ice::RelayBridge` ([`relay_bridge.hpp`](relay_bridge.hpp)) is the
translation an adapter can use -- agent outbounds with a relay-local base
become `SendTo` (or `SendDataChannel`, for a peer registered with
`bind_channel()`), other outbounds pass through for a direct `sendto()`, and
the TURN client's `DataFromPeer` events become agent inbound datagrams stamped
with the relay base. The client's `PeerIcmp` events are the application's: the
bridge says nullopt of them, as of every other kind, and turns no ICMP into an
empty datagram. It only moves datagrams; permissions and channels stay the
adapter's job. `tests/ice_relay_bridge_tests.cpp` covers it. See
[`docs/conformance.md`](../../../docs/conformance.md) for the routing contract.

## Testing

| Test file | Covers |
| --- | --- |
| `tests/ice_candidate_tests.cpp` | Candidate priority/foundation math, pairing/pruning |
| `tests/ice_check_tests.cpp` | Connectivity-check message build/parse, role-conflict resolution |
| `tests/ice_check_transaction_tests.cpp` | `CheckClientTransaction`: success, role conflict, retransmission, timeout; a response carrying an unknown comprehension-required attribute discarded (RFC 8489 §6.3.3, §6.3.4) |
| `tests/ice_checklist_scheduler_tests.cpp` | `Checklist`: frozen-algorithm initial states, ordinary/triggered selection, unfreezing, state transitions |
| `tests/ice_agent_tests.cpp` (and three more files of the same executable) | Full two-`IceAgent` convergence, role conflict, peer-reflexive learning, trickle, ICE-lite, consent freshness, ICE restart, malformed-input robustness |
| `tests/ice_sdp_candidate_tests.cpp` | SDP candidate-attribute parser/formatter round-trips, IPv4/IPv6 literals, mDNS `.local` support (one-dot rule; `raddr` stays literal) |
| `tests/ice_gather_tests.cpp` | `CandidateGatherer`: host/srflx/relay sourcing, mDNS name assignment |
| `tests/ice_mdns_tests.cpp` | `generate_mdns_name()` (both overloads) version 4 UUID + `.local` shape, determinism/uniqueness; `has_mdns_suffix()` |
| `tests/ice_nat_sim_tests.cpp` | Full `CandidateGatherer` + `IceAgent` convergence over `byoio::netsim`'s simulated NAT topologies |
| `tests/ice_relay_bridge_tests.cpp` | `RelayBridge`: passthrough, relay-local to `SendTo`/ChannelData, `DataFromPeer` to agent inbound, a `PeerIcmp` event to nothing |

See [`tests/README.md`](../../../tests/README.md) for the full test-suite
map, and `examples/ice_echo.cpp`/`examples/ice_nice_interop_test.cpp`
(gated behind `BYOIO_BUILD_EXAMPLES`) for real-socket end-to-end runs.

`IceAgentConfig::max_candidate_pairs` limits this agent's checklist to 100 pairs
by default (zero is normalized to one). Initial and trickled pairing use
`form_capped_pairs()`, which pre-prunes local candidates by
`(component, family, base)` and remote candidates by
`(component, family, address)` and extracts only the pairs needed to fill the
cross-product. When more pairs exist than the cap, slots are distributed evenly
across components (RFC 8445 §6.1.2.5) while keeping the highest-priority pairs
within each component (pre-Start nominations -- and, in both-lite sessions,
each configured component's pre-cap selected pair -- are retained first). Trickle and
inbound discovery may replace a lower-priority unchecked slot, preserving any
component's sole pair and letting an unrepresented component take an unchecked
slot from an over-represented component; pairs that have sent checks and
succeeded/active pairs retain stable indices. Authenticated inbound requests
still receive responses when no additional pair can be admitted.
`IceAgentConfig::max_candidates` bounds candidate lists stored per side
independently (unset defaults to `max(256, max_candidate_pairs)`, explicit zero
normalized to one): `add_local_candidate()` rejects past the bound, while
`add_remote_candidate()` deduplicates by `(component, address)` and keeps the
highest-priority candidates balanced across components without evicting a
candidate backing a pre-Start nomination. This budget is per agent: callers
managing a multi-stream checklist set must distribute the aggregate budget
across agents.

A successful connectivity response supplies the local address of the valid pair.
The agent reuses a known same-component candidate at that address or learns a
local peer-reflexive candidate with the request's PRIORITY and original send base.
A success response without XOR-MAPPED-ADDRESS supplies no address -- and one
whose XOR-MAPPED-ADDRESS names a family no decoder reads is left without it
(RFC 8489 §6.3.3 has the client ignore such an attribute): the pair is
then valid from the candidate the check was sent from, and nothing is learned
(RFC 8445 §7.2.5.3.1 has the agent check the mapped address the response
carries). `CheckEvent::has_mapped` says whether there was one.

An inbound check from a source that is not a remote candidate teaches a
peer-reflexive one, with "the value of the PRIORITY attribute in the
Binding request" as its priority (RFC 8445 §7.3.1.3). A request without
PRIORITY from such a source is answered with 400 and teaches nothing;
from a known remote candidate it is answered normally, since there is
nothing to learn. `InboundCheck::has_priority` says whether there was
one. The role attribute is treated more leniently: §7.3.1.1 has the agent
examine the request for ICE-CONTROLLING or ICE-CONTROLLED and §7.1.3 has
the sender include one, but a receiver's reaction to neither is not
specified, so the request is still answered.
Succeeded checklist slots serve as this implementation's integrated valid list;
nomination uses the resulting valid-pair priority and sends through its base.
Check PRIORITY uses peer-reflexive type preference (RFC 8445 §7.1.1).
Foundation keys exclude base and STUN/TURN server ports, as §5.1.1.3 requires.
