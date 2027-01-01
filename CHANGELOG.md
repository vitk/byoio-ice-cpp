# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/), with the pre-1.0 caveat that
**minor versions are the compatibility boundary** (see README's "Using this
as a dependency"). Releases up to 0.13.0 are in
[`CHANGELOG-archive.md`](CHANGELOG-archive.md).

## API stability

**There is no stable API yet.** While the version is `0.x`:

- Every `0.N` release may change the public headers in breaking ways. A
  release's "Changed / breaking while 0.x" section lists the known breaks,
  but it is a summary, not a contract.
- Patch releases (`0.N.K`) only fix defects; they do not change behavior
  except where the old behavior was the defect (such entries are marked as
  behavior changes).
- **Pin an exact tag.** Do not float on `master`, and do not assume a range
  like `>=0.13` is safe across minors.
- What counts as "public": everything under `include/byoio/`, the CMake
  options in the top-level `CMakeLists.txt`, and the documented adapter
  loops (the README's clock contract). `tests/`, `examples/`, `fuzz/` and
  `tools/` are not API.

A `1.0` will be tagged once the retained limitations in
`docs/conformance.md` are either implemented or explicitly declared
permanent, and the public headers have had a pass dedicated to shape rather
than to fixes. Until then this file is a record of *what changed*, for
people reading the history -- not a compatibility promise.

## [Unreleased]

_Nothing yet._

## [0.27.0] — 2027-01-01

### Added

- **`byoio::stun::is_understood_attr()` and `byoio::stun::unknown_comprehension_required()`** (RFC
  8489 §6.3): whether an attribute is one every reader must understand and this library does not, and
  the ones a raw message carries, in order -- what the clients' reading of a response works from.
- **`byoio::ice::build_check_unknown_attributes_response()`** (RFC 8489 §6.3.1): a 420 response
  listing the unknown comprehension-required attributes of a check, signed with the password the
  check was verified with, and with a FINGERPRINT.
- **`byoio::core::is_supported_family_byte()`, `byoio::core::names_unsupported_address_family()` and
  `byoio::stun::is_address_attr()`** (RFC 8489 §14.1, §6.3.3): whether an address family is one the
  decoders read, whether an address attribute's value names one they do not, and which attribute types
  they read as an address -- what the decoders go by to ignore an address of an unsupported family in
  a response.

### Fixed

- **A response carrying an unknown comprehension-required attribute is discarded by the clients**
  (RFC 8489 §6.3.3, §6.3.4). `StunClientTransaction`, `TurnClient` and
  `ice::CheckClientTransaction` read a response through one gate, and that gate now discards a success
  or an error response that carries an attribute every reader must understand and the library does
  not: the request is retransmitted and the transaction fails at give-up, by a plain timeout, as after
  any response it cannot use. Before, a success was taken as a success and an error as its error code,
  so an Allocate answered with such a success was reported allocated. What counts as understood is one
  table: every attribute the library has a constant for, and RFC 5780's PADDING, which a Binding
  response may carry; an attribute after MESSAGE-INTEGRITY is ignored (§9), as by the decoders. The
  servers' 420 is as it was.
- **An indication carrying an unknown comprehension-required attribute is discarded** (RFC 8489
  §6.3.2). `TurnClient` delivers no Data indication carrying one, and `TurnServerAgent` relays no Send
  indication carrying one; both did. An unknown comprehension-optional attribute is still no reason to
  discard one.
- **The ICE agent answers 420 to an inbound check with an unknown comprehension-required
  attribute** (RFC 8489 §6.3.1): the list in UNKNOWN-ATTRIBUTES, signed with the password the check
  was verified with, and nothing else done with the check -- no role conflict acted on, no candidate
  learned. It answered Success. The same to a check that authenticates as the session before a
  restart.
- **A response whose address names a family no decoder reads ends the transaction at once** (RFC
  8489 §6.3.3). `decode()` and `turn::decode()` leave an address attribute of a family other than
  IPv4 and IPv6 out of a response, as §6.3.3 has the client ignore it, and each client then does
  what it does for a response without the attribute: `StunClientTransaction` fails with `Binding
  success whose XOR-MAPPED-ADDRESS names an unsupported address family`, `TurnClient` fails an
  Allocate whose XOR-RELAYED-ADDRESS or XOR-MAPPED-ADDRESS is one, and `ice::CheckClientTransaction`
  succeeds with no mapped address. The message did not decode, so the response was dropped and the
  request went on retransmitting to a timeout. A request or an indication carrying such an address
  does not decode, as before.

### Changed

- **Documentation only.** `docs/conformance.md` says of two more rules of RFC 8489. SOFTWARE is
  sent by nothing here (§6.3.1.1, §6.1: a SHOULD). And an address attribute of a family no decoder
  reads is ignored in a response (§6.3.3): a row says what each client then does, as under Fixed.

### Changed (breaking while 0.x)

- **A behaviour change.** An application that read `Success`, `Allocated` or an error's code from a
  response carrying an unknown comprehension-required attribute reads nothing from it now, and the
  request fails at give-up.
- **A behaviour change.** An application that read `DataFromPeer` from a Data indication carrying an
  unknown comprehension-required attribute reads none from it now, and a `TurnServerAgent` relays no
  Send indication carrying one.
- **A behaviour change.** A peer whose connectivity check carries an unknown comprehension-required
  attribute gets a 420 from `IceAgent` now, where it got Success.
- **A behaviour change.** A success response whose address names a family other than IPv4 and IPv6
  was dropped as unreadable, and the request went on retransmitting to a `Timeout`. Now
  `StunClientTransaction` ends with an `Error` at once, so does an Allocate of `TurnClient`, and an
  ICE check succeeds with no mapped address.

## [0.26.0] — 2026-12-31

### Added

- **`TurnClientEvent::Kind::PeerIcmp`, and `TurnClientEvent::icmp`** (RFC
  8656 §11.6, §18.13): an ICMP error a server relayed about a packet on its
  way to a peer, with the peer it names and the attribute's type, code and
  Error Data. Said under a live permission for the peer, as `DataFromPeer` is.
  The kind is appended to the enum, and a switch over it with no `default`
  does not compile until it names the new case.

### Fixed

- **Tests.** The interleaving test of the TURN client takes a depth of 1 to 4
  and no other: a build naming another, in `BYOIO_INTERLEAVE_DEPTH`, does not
  compile. Its floors have a column per depth; a fifth read the next group's,
  and 0 made every floor 0, a test that found nothing because it explored
  nothing. The default depths, 3 in a Debug build and 4 with `NDEBUG`, are as
  they were. The control's selftest (`tools/turn_interleave_control.py`) had
  its case for a test that explored nothing built at depth 0; that build is
  no more, so the case builds a copy of the test with its subsets cut to none,
  and the control refuses it as it did.
- **The TURN client delivers peer data under a live permission, and then
  only** (RFC 8656 §11.4, §12.6). A Data indication and a ChannelData are said
  as `DataFromPeer` exactly while the client believes there is an active
  permission for the peer -- installed by a `CreatePermission`'s or a
  `ChannelBind`'s success, its lifetime not past, on an allocation the server
  has not said is over -- and a ChannelData also while its binding stands.
  Before, a Data indication was delivered for any peer it named, whenever it
  arrived: with no permission, after the permission expired, and after the
  allocation closed, `closed()` being true; and a ChannelData was delivered
  while its binding stood, its permission gone. Found by the review of
  v0.25.2, its second finding, together with the checks on an active
  permission that §11.4 and §12.6 ask of the client and that the finding did
  not name. `tests/turn_client_inbound_tests.cpp` holds each state a client
  can be in; the interleaving test lets peer data in after each event and
  after the end, against a fourteenth invariant.
- **A Data indication is said as what it carries** (RFC 8656 §11.4, §11.6).
  One with an ICMP attribute -- a server's relay of an ICMP error about a
  packet on its way to a peer (§11.5) -- is said as the new `PeerIcmp` event,
  with the peer and the attribute's type, code and Error Data; one with
  neither a DATA nor an ICMP attribute is discarded. Before, both were said
  as `DataFromPeer` with no data, and one with both attributes as the data,
  the ICMP lost. Found by the review of v0.25.2, its first finding.
  `tests/turn_client_inbound_tests.cpp` holds the shapes in each state a
  client can be in; the interleaving test lets them in after each event,
  against a fifteenth invariant; `tests/netsim_turn_tests.cpp` carries one
  from the server's relay to the client's event over the simulated network.

### Changed (breaking while 0.x)

- **A behaviour change.** An application that read `DataFromPeer` for a peer
  it had no permission for, or after the allocation had closed, reads none
  now. No public declaration changed.
- **A behaviour change.** An application that read a `DataFromPeer` event
  with no data for a Data indication carrying an ICMP attribute, or carrying
  neither a DATA nor an ICMP attribute, reads none now: the first is a
  `PeerIcmp` event and the second nothing. `RelayBridge` turns no ICMP into
  an agent inbound datagram. And a value is appended to
  `TurnClientEvent::Kind`: a switch over it with no `default` does not
  compile until it names `PeerIcmp`.

## [0.25.2] — 2026-12-29

### Added

- **The interleaving test of the TURN client models four more things.**
  `byoio_turn_client_interleave_tests` (opt-in, `BYOIO_BUILD_INTERLEAVE_TESTS`)
  explores every sequence on a datagram transport and on a reliable one now: a
  connection that fails, an answer with no `MESSAGE-INTEGRITY`, a 401 naming a
  realm of 65,470 bytes, and a tick to the client's next wake-up, which brings a
  permission's refresh by timer into reach. Four invariants are new beside the
  nine: a connection that fails ends everything in flight, each request said
  failed once by its kind; a resource's refresh by timer is sent or is said,
  never neither; an answer that fails its integrity check ends its transaction
  at once on a reliable transport and is discarded on a datagram one; and a
  challenge naming a realm of 65,470 bytes has a `Refresh` re-issued under it
  and any other request said failed by the limit, and every request the client
  builds afterwards is built under the realm it holds. Two of the nine say more
  than they did: on a response, only the `Delete`'s own success or 437, any
  outcome of the `Delete` once the server has said the allocation is over, or
  what says it is over with no `Delete` in flight may end the allocation, and a
  live allocation ends at the tick that reaches its deadline and at no tick
  before (B); each request that gave up is named by one give-up, a `Refresh`'s
  and a `Delete`'s told apart by count (H). The allocation is granted 600
  seconds now, the lifetime a server grants by default (RFC 8656 §6), so that a
  permission's refresh falls due within it. The test takes about twenty seconds
  in a Debug build where it took three, and about seventy seconds under the
  address and undefined-behavior sanitizers; CI builds it no more than before.
  `tools/turn_interleave_control.py` has nineteen changes where it had ten, and
  builds its selftest at the test's first depth. Its test case is renamed:
  `every sequence of answers, ticks and a failed connection holds the
  invariants`. On this tree the test finds nothing.

### Changed

- **Documentation only.** The `include/byoio/turn/README.md` says now what
  becomes of a refresh that a timer fired and that is answered with a failure
  other than a timeout: it is reported and not sent again, and the permission,
  the channel binding or the allocation lives to its expiry, which a later
  timer drive reports. The behaviour is as it was; a refresh that could not
  be built and one that timed out are retried, as the README already said.

### Changed (breaking while 0.x)

No public declaration changed since 0.25.1, and no behaviour did: this
release is the interleaving test, its control and documentation.

## [0.25.1] — 2026-12-28

### Added

- **An interleaving test of the TURN client, opt-in.**
  `byoio_turn_client_interleave_tests` explores every sequence of answers and
  ticks on a client with a Refresh, a `CreatePermission`, a `ChannelBind` and
  a `Delete` in flight together, and holds it against nine invariants -- three
  events deep in a Debug build, four where `NDEBUG` is defined -- with floors
  on what a run explored and delivered, so that a run of too little fails on
  its own. `tools/turn_interleave_control.py` breaks the client one way per
  invariant and requires the test to fail on each, naming the invariant.
  Neither is run by CI: with the control and its selftest in the `tools` job,
  that job took six minutes and a half longer. The suite is built only with
  the new CMake option `BYOIO_BUILD_INTERLEAVE_TESTS=ON`; the control is run
  by hand. As a probe, the test found the two defects fixed below and the one
  v0.25.0 fixed; on this tree it finds nothing.

### Fixed

- **Every failure of a `CreatePermission` is reported as a `PermissionError`
  naming the peer (a behaviour change).** Four paths said it as a plain
  `Error`: a 437 answering it, a 300 answering it, a connection that failed
  while it was pending, and, on a reliable transport, an answer that failed
  its integrity check. A 300 named no request at all, for a `ChannelBind` as
  for a `CreatePermission`. How a pending request's failure is said is read
  in one place now (`failure_kind()`): a `CreatePermission`'s by a
  `PermissionError`, any other request's by an `Error`, each with the
  request's peer and its channel. Four existing tests asserted the old kind,
  three for a permission's 437 and one for a failed connection; they assert
  the new one, the peer still on the event. A permission's refresh that a
  timer could not start was already said by a `PermissionError`, but no test
  reached it; one does now.

### Changed (breaking while 0.x)

No public declaration changed since 0.25.0. One behaviour did, told in full
under Fixed above:

- Every failure of a `CreatePermission` is a `PermissionError` naming the
  peer; four ways of its failing were said by a plain `Error`, and a 300
  named no request at all, for a `ChannelBind` as for a `CreatePermission`.

## [0.25.0] — 2026-12-28

### Fixed

- **A 437 answering a request other than the `Delete` no longer reports the
  `Delete` complete while the `Delete` is in flight (RFC 8656 §5; a behaviour
  change).** RFC 8656 §5: "A client receiving a 437 error response to a
  request other than Allocate MUST assume the allocation no longer exists."
  §8.3 has a 437 answering a request to delete the allocation mean the
  request effectively succeeded. The client took any 437 that arrived while a
  `Delete` was in flight as answering the `Delete`, whichever request it
  answered: it reported `AllocationClosed` saying `allocation gone (delete
  complete)` with the other request's peer on the event, cancelled the
  `Delete`, and the `Delete`'s own reply then had no event to report. A 437
  is read as answering the request it names now. One to the `Delete` closes
  the allocation, as before. One to another request while a `Delete` is in
  flight fails that request, by an `Error` with its peer and the server's
  reason, and says the allocation is gone; the `Delete` reports the end by its
  own outcome, as it does after a Refresh granted no lifetime: its success or
  its own 437 closes the allocation, a failure or a timeout closes it after
  the `Error`. That `AllocationClosed` says which said the allocation was
  over, a Refresh granted no lifetime or a 437 to another request, the first
  of the two, and so does an `Error` for a grant to another Refresh meanwhile.
  With no `Delete` in flight, another request's 437 closes the allocation on
  the response, as before.
- **The coturn driver's S12 reads the interoperability server's own words for
  a refused relay bind, not the system's wording of the error.** The server
  said each try of `--relay-tries` as the system words the error a taken port
  is refused by (`Address already in use` on glibc), through
  `std::error_code::message()`, and the driver matched that text, so the
  scenario held only where the system's wording is that one. The server
  compares the error with `std::errc::address_in_use` now and writes
  `address in use`, and names any other error by its value and the system's
  text; the driver refuses a try said otherwise, by the server's own line.
  In the tests alone: no line of the library changes.
- **A `CreatePermission` or a `ChannelBind` answered with a success after the
  server has said the allocation is over, while the `Delete` is in flight, is
  no longer reported as installed (a behaviour change).** Once a Refresh was
  granted no lifetime, or a 437 answered another request (RFC 8656 §5, §8.3),
  the allocation is over and the `Delete` in flight reports the end by its
  own outcome. A success that arrived meanwhile for a pending
  `CreatePermission` or `ChannelBind` was still applied and reported, as
  `PermissionOk` or `ChannelBound`: a permission and a channel on an
  allocation the server had said was over. It is not applied now, and is said
  as a grant to another Refresh is: by a `PermissionError` with the peer, or
  an `Error` with the peer and the channel, whose message says why the
  allocation is over -- a 437 answered another request, or the allocation was
  granted no lifetime -- the first of the two to be said, as the
  `AllocationClosed` after the `Delete` does.

### Changed (breaking while 0.x)

No public declaration changed since 0.24.0. Two behaviours did, each told in
full under Fixed above:

- A 437 answering a request other than the `Delete`, while the `Delete` is in
  flight, fails that request and leaves the end to the `Delete`; it reported
  the `Delete` complete (RFC 8656 §5).
- A `CreatePermission` or a `ChannelBind` answered with a success after the
  server has said the allocation is over, while the `Delete` is in flight, is
  not applied and is said as not applied; it was reported as installed.

## [0.24.0] — 2026-12-27

### Fixed

- **A `Refresh` command with a lifetime of zero is taken as the `Delete`
  command (RFC 8656 §8.1; a behaviour change).** RFC 8656 §8.1: "If the
  client wishes to immediately delete an existing allocation, it includes a
  LIFETIME attribute with a value of zero." The command sent that request and
  the client tracked it as an ordinary refresh: its success reported
  `AllocationRefreshed` with no lifetime, the client stayed allocated until
  the next timer tick, and a second `Delete` was accepted meanwhile. The
  client is deleting while the request is pending, its success closes the
  allocation at once, and one that fails leaves the allocation with its
  maintenance suspended, as a failed `Delete` does -- an automatic refresh no
  longer follows it, until the application sends a `Refresh` command. A
  `Refresh` command with any other lifetime, or none, refreshes as before.
- **A Refresh success with LIFETIME zero is no renewal: the allocation
  closes at once (RFC 8656 §8.2, §8.3).** RFC 8656 §8.2 has the success
  carry "the current value of the time-to-expiry timer", and §8.3 has the
  client update its copy "with a non-zero lifetime". A zero answering an
  ordinary refresh, the automatic one near the end of a grant included, was
  reported as `AllocationRefreshed` with a lifetime of zero, and the client
  stayed allocated until the next timer tick, taking a Send meanwhile. No
  renewal is reported now and the allocation closes on the response, with an
  `AllocationClosed` whose `error` says why. An ordinary refresh that was
  pending when a `Delete` started is another matter: an `Error` says what
  came, and the `Delete` reports the end by its own outcome. Its success or a
  437 closes the allocation; a failure or a timeout closes it after the
  `Error` that says so. Until that outcome nothing else ends the allocation
  or brings it back: a timer tick neither closes it nor wakes for its
  deadline, a grant to another pending refresh is not applied (an `Error`
  says so), and no `Send` is taken.
- **An unsigned 400 response to a long-term request is discarded, and the
  transaction ends in a timeout (RFC 8489 §9.2.5; a behaviour change).** RFC
  8489 §9.2.5: "If the response is an error response with an error code of
  400 (Bad Request) and does not contain either the MESSAGE-INTEGRITY or
  MESSAGE-INTEGRITY-SHA256 attribute, then the response MUST be discarded,
  as if it were never received." The STUN client and the TURN client, which
  use long-term credentials, took such a response as one that had failed its
  integrity check: the retransmissions went on, and the transaction then
  reported that the integrity protection was violated instead of a timeout
  -- on a reliable TURN transport too, where only the immediate failure had
  been excepted. It is discarded now, the request signed or not, so a first
  Allocate answered so ends in a timeout as well, where it was reported as
  an error. ICE's connectivity checks use short-term credentials, and RFC
  8489 §9.1.4 has no such clause: nothing changes for them.
- **A 438 carrying another realm is retried under it (RFC 8489 §9.2.5; a
  behaviour change).** RFC 8489 §9.2.5: "If the response is an error response
  with an error code of 438 (Stale Nonce), the client MUST retry the request,
  using the new NONCE attribute supplied in the 438 (Stale Nonce) response."
  RFC 8489 §9.2.4 has the 438 carry a REALM, and nothing has it be the realm
  the request had: a server whose realm changed answers under the new one.
  The STUN client and the TURN client retried a 438 only with the realm they
  had signed with, and refused any other as a repeated challenge, so the
  operation failed with an authentication error. A 438 is retried now
  whatever realm it carries: under that realm and its nonce, with a key
  derived from that realm, as a 401 with a new realm always was. What refuses
  a challenge is as it was: no realm or no nonce, and a fourth retry -- three
  are made for each operation.
- **No relay socket of the interoperability server, or of `turn_echo`, is
  kept on a port that a listening socket or another relay holds.** RFC 8656
  §7.2: the server "allocates any available relayed transport address". Both
  programs bound a relay to a free port on a socket that set SO_REUSEADDR, and
  on Linux that bind succeeded on a port another of their sockets held: the
  two then shared it, and a datagram to the port reached whichever was bound
  last. The loop that drew the port looked at its parity alone, and reported
  a relay bound whether or not the map of relays took it -- about once in the
  local port range (28,232 on this host) for each port held, an allocation
  silenced the TURN socket, or took another allocation's relay, for as long
  as it lived. The sockets bind exclusively now (next entry), so a port
  another socket holds is refused by `bind()` itself: a refused bind is a
  failed attempt, a relay is reported bound only once its socket is in the
  map of relays, and none kept in the loop's 64 binds is reported as a
  failure to bind, which the agent answers 508. The coturn driver's S12
  forces the refusal: `auth_server --relay-tries=turn,stun,relay` tries to
  bind each relay to the TURN port, the STUN port and the port of the relay
  it holds before a free port, each refused and said on its log, and the
  scenario holds the two relays' ports and those lines to it. The driver runs
  twenty-six scenarios now.
- **`UdpSocket::open()` no longer sets SO_REUSEADDR: the blocking-UDP
  adapter's sockets bind exclusively (a behaviour change).** Every socket the
  adapter opened had the option, so two of them could be bound to one address
  and port and share it, a datagram to the port reaching whichever was bound
  last -- which is how a relay of `turn_echo` and of the interoperability
  server came to sit on the TURN socket's port, or on another allocation's
  relay (the entry above). No example or test of this repository wanted two
  sockets on one port. A `bind()` to a port that is taken fails now with
  `EADDRINUSE`, and an application that wants sharing sets the option itself,
  through `fd()`, on each socket that is to share the port, before `bind()`.
  An `open()` that fails throws for `socket()` alone. Two guards the option
  had made necessary are gone with it: the relay loops of both programs no
  longer look for a port a listening socket or another relay holds, `bind()`
  refusing it; and the interoperability server no longer binds its STUN
  socket again when a free port comes out the same as the TURN socket's,
  which cannot happen now.
- **The README and CONTRIBUTING say the base build has 26 doctest suites.**
  They said 25; it has had 26 since v0.20.0, which added
  `byoio_stun_auth_tests`.

### Changed (breaking while 0.x)

No public declaration changed since 0.23.0. Five behaviours did, each told
in full under Fixed above:

- A `Refresh` command with a lifetime of zero is the `Delete` command, not a
  refresh (RFC 8656 §8.1).
- A Refresh success with LIFETIME zero closes the allocation at once, and is
  no renewal (RFC 8656 §8.2, §8.3).
- An unsigned 400 to a long-term request is discarded, and the request ends
  in a timeout; it was reported as a violated integrity (RFC 8489 §9.2.5).
- A 438 carrying another realm is retried under that realm; it was refused as
  a repeated challenge (RFC 8489 §9.2.5).
- `UdpSocket::open()`, in the example adapter `byoio::transport`, no longer
  sets SO_REUSEADDR: its sockets bind exclusively.

## [0.23.0] — 2026-12-20

### Fixed

- **A report on a both-lite updated candidate exchange, or a list, that
  belongs to a session before a restart is refused (RFC 8445 §8.2, §9; a
  behaviour change).** "An ICE restart causes all previous states of the data
  streams, excluding the roles of the agents, to be flushed." Both commands
  were taken on the state of the session alone, so with a restart between an
  exchange and the application's report on it -- the report's callback
  arriving after the new session's `Start()` -- a report on the exchange of
  the session before completed or failed the new session, and a list of the
  session before, arriving late, was applied to the new one and completed it
  on a pair of addresses the peer held before. A report now names its
  exchange by the id `pending_updated_exchange()` gave
  (`updated_candidates_completed(exchange)`,
  `updated_candidates_failed(exchange)`), and a list names the peer's ufrag
  of the session it was signalled under
  (`peer_updated_candidates(remote_ufrag, candidates)`). One that names
  another exchange, or another ufrag, is refused and nothing changes: the
  exchange the new session has pending stays pending, and its own list is
  still taken.
- **The TURN client's `Allocated` event says where a success fell short of
  the request (RFC 8656 §7.2, §7.3).** The handler of an Allocate success
  read the success alone: an Allocate that asked for an even port and was
  granted an odd one, one that asked for a reserved pair and was granted no
  RESERVATION-TOKEN, and one that asked for an address family and was
  granted another, were each reported `Allocated` with nothing to tell them
  from a success that gave what was asked. The event has three fields for
  it: `odd_port`, `no_reservation_token` and `other_address_family`; the
  last is also set when no family was requested and the relayed address is
  not IPv4, the family an ordinary Allocate is for (RFC 8656 §7.2), while an
  allocation a `reservation_token` asked for is not judged. The
  allocation stands on the address `relayed` names: an application that
  cannot use it deletes it, with a `TurnClientCmd` of kind `Delete` through
  `handle_write()`, and whether it can handle the
  address families of `relayed` and `srflx` is its own to judge, as RFC 8656
  §7.3 asks. The parity of an allocation made with a `reservation_token` is
  not judged: the port a token reserved is the one above an even one, odd by
  design.
- **A TURN Allocate success that lacks an attribute it must carry is no
  longer reported as an allocation (RFC 8656 §7.2, §8.3, RFC 8489 §6.3.3; a
  behaviour change).** An Allocate success without XOR-RELAYED-ADDRESS was
  reported `Allocated` with the relayed address 0.0.0.0:0, one without
  XOR-MAPPED-ADDRESS with that for the server-reflexive address, and one
  without LIFETIME, or with LIFETIME zero, with a lifetime of zero, which
  closed the allocation on the next timer tick; in each the client was
  `allocated()`. The STUN client already failed a Binding success without
  XOR-MAPPED-ADDRESS; the TURN client now fails such an Allocate the same
  way: no `Allocated`, nothing kept, the client Idle, and an `Error` of
  category `Parse` naming the attribute that is missing. Nothing is waited
  for, the response being the server's own. The server may hold the
  allocation until its lifetime runs out, and an Allocate from the same
  transport address is answered 437 until then. A Refresh success without
  LIFETIME fails the refresh the same way -- it was reported refreshed for
  the lifetime granted before -- and the allocation keeps the deadline it
  had. The coturn driver's scripted peer answered an Allocate success
  without XOR-MAPPED-ADDRESS, and its scenarios P2 and P5 passed on that;
  the peer carries the attribute now, and its old answer is a scenario of
  its own, P13, which expects the client to refuse it.
- **The documentation names the public command that deletes a TURN
  allocation.** The TURN guide (`include/byoio/turn/README.md`), the comment
  of the `Allocated` event, the conformance matrix and the 0.22.0 entry above
  sent a reader to the private `start_delete()`. Each names a `TurnClientCmd`
  of kind `Delete` through `handle_write()` now, and the guide shows the
  command in a code block that the consumer fixtures compile
  (`tools/api_fixtures/05_documented_usage.cpp`).
- **Two rare flakes of the interoperability programs under
  `tests/interop_auth/` are fixed.** `auth_client` printed a reservation token
  as a number in hex, without its leading zeros, so the coturn driver's S9
  failed when coturn's token started with a zero nibble -- 4 of 120 runs when
  measured; it prints sixteen digits now. `auth_server`'s two listening
  sockets, each bound to a free port with SO_REUSEADDR, could draw the same one
  (seen once: `READY turn=49691 stun=49691`), and every datagram to the TURN
  port then reached the STUN socket; the STUN socket is bound again until the
  two ports differ, and the same port asked for by name twice is refused.

### Changed (breaking while 0.x)

- **`peer_updated_candidates()` takes the peer's ufrag before the list, and
  `updated_candidates_completed()` and `updated_candidates_failed()` take the
  exchange's id; `IceAgentCmd` has the fields `remote_ufrag` and
  `exchange`.** The three functions were added in 0.21.0 and 0.22.0.
  `IceAgent::pending_updated_exchange()` is new: the id of the exchange the
  Controlling side waits on, empty when none is.

## [0.22.0] — 2026-12-19

### Added

- **The TURN client asks for an even relayed port (RFC 8656 §7.1, §18.7).**
  An Allocate command with `even_port` set carries EVEN-PORT, with the R bit
  when `reserve_pair` is set too -- the server asked to hold the next-higher
  port for a later allocation -- and still carries it after a 401 or a 438
  re-issues the request. The `Allocated` event has a `reservation_token`: the
  RESERVATION-TOKEN of the success when the server reserved the port, for a
  later Allocate's `reservation_token` from another transport address. A 508
  is reported as an `Error` and leaves the client Idle, to ask once more
  without the attribute (§7.4). This library's server grants an even port and
  answers the R bit and a token with 508, as before; coturn 4.6.1 grants all
  three, which `tests/run_coturn_auth.py` reads on the wire.
- **The Controlling side of a both-lite session concludes on its
  application's report of the updated candidate exchange (RFC 8445 §8.2).**
  With several pairs in a component that side selects at `Start()`, and its
  `Nominated` events are the updated candidate list for the application to
  send. RFC 8445 §8.2 has ICE complete "after and only after the updated
  candidate exchange is complete", so two commands report how it went:
  `updated_candidates_completed()`, the peer took the list, after which a
  `Completed` event follows, and `updated_candidates_failed()`, the exchange
  failed, which ends the session with `Failed` the way a failed checklist
  does; a restart is what begins another. The agent keeps no timer on the
  exchange: a timeout on the signaling is the application's own. Each report
  is refused, and nothing changes, while no exchange is pending: before
  `Start()`, on a Controlled agent, on an agent that is not both-lite or that
  has trickle set, after ICE has concluded, and on a Controlling agent with
  nothing to exchange -- one pair for every component, a selection that left
  a component without a pair, or an empty checklist.

### Changed (breaking while 0.x)

- **`IceAgentCmd::Kind` has two new enumerators, `UpdatedCandidatesCompleted`
  and `UpdatedCandidatesFailed`.** A switch over the kind that names every
  enumerator and has no `default` is warned of by `-Wswitch` and does not
  build with `-Werror`: the two are to be added. Nothing public was removed:
  by the declaration delta since 0.21.0 (`tools/api_delta.py v0.21.0`),
  fifteen declarations are new -- the two enumerators, the two commands'
  functions, three fields of the TURN client and eight private ones -- and of
  the two that changed one is a private method and the other
  `PairKey::operator==`, whose header did not change.

### Changed

- **A Controlling lite agent with several pairs in a component no longer
  reports `Completed` at `Start()` (a behaviour change).** It selected and
  concluded at once, before its updated candidate list had left the
  application. It now stays `Running`, `state()` too, with no wake-up, until
  the application reports the exchange (`updated_candidates_completed()` or
  `updated_candidates_failed()`); a session with one pair for every component
  concludes at `Start()` as before. An application that took `Completed` at
  `Start()` for the end of the exchange now reports it. A restart drops a
  pending exchange, and the session before a restart stays in service until
  the report.
- **`TurnClient` refuses an Allocate that carries a RESERVATION-TOKEN with a
  `requested_family` (a behaviour change).** RFC 8656 §7.1 asks the client to
  leave REQUESTED-ADDRESS-FAMILY out of an Allocate that carries a
  RESERVATION-TOKEN, the port being the one the token reserved; the request
  was sent until now, and this library's server answered it 400. It is
  refused before anything is built, as EVEN-PORT with a token and
  `reserve_pair` without `even_port` are.

### Fixed

- **The tree builds with MSVC again (`/bigobj`).** After the Controlling lite
  side began to wait for the exchange (the entry above),
  `tests/ice_nat_sim_tests.cpp` no longer compiled there (MSVC 19.52, a Debug
  build): `C1128`, more sections in the object file than the format holds by
  default. The CMake scripts now compile everything built from the tree with
  `/bigobj` on MSVC; a consumer's translation unit that instantiates the
  headers as heavily needs it too.
- **ICE both-lite selection and single-pair check now run before
  `max_candidate_pairs` is applied** (`include/byoio/ice/agent.hpp`,
  `include/byoio/ice/detail/agent_lifecycle.hpp`; RFC 8445 §8.2; regression
  introduced in v0.21.0). Previously `Start()` counted pairs and selected a
  pair from the already-capped checklist (which retains the highest-priority
  pairs per §6.1.2.5, not necessarily the longest-prefix pair), and
  `peer_updated_candidates()` re-applied the cap without keeping the
  selected pair. Now `lite_selection()` walks each configured component's
  formed pairs in O(1) extra space per component before the cap, passes the
  selected keys to `form_capped_pairs()` to keep through the cap at both
  `Start()` and `peer_updated_candidates()`, and passes those same keys to
  `select_lite_pairs()`. When both IPv4 and IPv6 pairs exist for a
  component, each address family selects its own winner first (a strict
  total order within a family) and the two family winners are compared by
  priority and sorted addresses, avoiding scan-order and cap sensitivity
  when two pairs of one family bracket a pair of the other in priority.
  A pre-Start incoming `USE-CANDIDATE` nomination on a both-lite agent is
  left undisturbed rather than competing with `lite_selection()` under a
  tight cap.
  *Behaviour changes:* (1) a Controlled both-lite agent whose
  `max_candidate_pairs` cap left one pair in a component that actually has
  several now stays `Running` at `Start()` and waits for
  `peer_updated_candidates()` instead of concluding immediately on the
  capped pair and refusing the peer's list; (2) a capped Controlling agent
  (and a capped Controlled agent after `peer_updated_candidates()`) now
  selects and retains the rule's pair rather than the highest-priority pair
  the cap had kept; (3) in a mixed IPv4/IPv6 component where two pairs of
  one family bracket a pair of the other in priority, the selected pair is
  the cross-family winner of the two per-family winners rather than the
  result of a single priority-ordered scan.

## [0.21.0] — 2026-12-13

### Added

- **`AGENTS.md` takes a pattern from the data it must match.** The agent
  rules gain one rule, next to the one on edit anchors: a regex, an
  expected tuple or a reader written from memory of a format fails on
  shapes the data shows all along, so the lines a pattern must match are
  printed before it is written, and the line it fails on is printed before
  it is changed. No code, test or other document changed.
- **A tool reads out what a release changed in the public declarations.**
  `tools/api_delta.py OLD [NEW]` reads every declaration of the public
  headers from each tree through libclang -- name, kind, type, access and
  default arguments -- and reports what is new, gone or changed, with the
  counts a release's notes quote. A default argument added, removed or
  changed is a changed declaration: of v0.19.2 against v0.20.0 the report
  says by itself what the 0.20.0 tag's notes said by hand, that
  `ServerNonces::issue()` gained a parameter with a default, so a call
  written against three still compiles. It is a report, not a gate: exit 0
  whatever it says, and exit 2 only when the run proved nothing.
  `tools/test_api_delta.py` holds the reader to a fixture's known rows,
  breaks each of its rules in turn and requires a row to move, and accepts
  the tool on the delta of v0.19.2 against v0.20.0 as that release recorded
  it: 72 declarations by status, access and name, and the three lines of it
  that carry a default. CI runs the tests in the `tools` job, with the
  binding pinned in the tool's script block, and then the delta of the pushed
  commit since the last tag; that job's checkout now fetches the whole
  history.
- **A server can keep the key of either password algorithm and never see
  the password.** RFC 8489 §18.5.1 defines the SHA-256 key as a plain hash
  of the same three fields as the MD5 key, and §9.2.2 notes that SIP systems
  store that MD5 key instead of the password. A policy could do so for MD5
  alone: the SHA-256 key was reached only through `long_term_password()`.
  `CredentialPolicy` gains `stored_long_term_key(username, realm,
  algorithm)`, whose default is `long_term_key()` for MD5 and nothing
  otherwise, so a policy written on the old hooks serves what it did and
  still offers MD5 alone. Both servers ask it first, when they authenticate
  a request and again when they sign its response, and derive a key from
  the password only when it keeps none under the algorithm named. An
  algorithm no key can be derived under is refused before the policy is
  asked. Seven cases in `tests/stun_auth_tests.cpp` and three in
  `tests/turn_server_auth_tests.cpp` cover the lookup, a policy written on
  the old hook, and a client that has the password against a server that
  keeps keys alone.
- **The long-term credential mechanism is checked against coturn, in both
  roles.** Every foreign response the tests had held until now was built
  with this library's own encoders. `tests/run_coturn_auth.py` (ctest
  `byoio_coturn_auth_interop`, built with `BYOIO_BUILD_ASIO_TESTS=ON`) starts
  a private coturn on a free loopback port -- the system's service is never
  touched -- and runs six scenarios against coturn and against itself over
  UDP: this library's Binding and
  TURN clients against a coturn server, where a challenge with no nonce
  cookie and no PASSWORD-ALGORITHMS is answered with MESSAGE-INTEGRITY
  alone; a Refresh and a Binding under a stale nonce, each answered 438 and
  retried once; coturn's own `turnutils_uclient` against this library's
  server, answering a 401 whose nonce carries the cookie and whose list
  names SHA-256 first, and then a 438; and this library's client against its
  own server. Two programs on the library, `tests/interop_auth/auth_client`
  and `auth_server`, write every datagram as hex, and the driver reads the
  wire with `tests/interop_auth/stun_wire.py`, a reader written from
  RFC 8489 and RFC 8656 that shares nothing with the library's decoder. The
  reader is checked first on the test vectors of RFC 5769 and RFC 8489
  Appendix B.1 and on three captured datagrams, and sixteen broken copies of
  it are each noticed by that check. What coturn cannot verify is in
  `docs/conformance.md`: it has no password algorithms, and its client asks
  for EVEN-PORT in every mode but `-c`, so without `-c` none of its
  allocations completes against this server (508, as the even-port rows say;
  what `-c` is granted is in the entry on an even relayed port, below). Each
  scenario was seen to fail under the change it guards, and with
  `turnserver` hidden the test skips and CI's no-skips gate fails. The
  programs are built wherever tests are, so that clang-tidy lints them, but
  not with MSVC, which has no POSIX socket headers.
- **The password algorithms of RFC 8489 are checked against a peer scripted
  from the RFC, in both roles.** No third-party implementation of
  PASSWORD-ALGORITHMS, PASSWORD-ALGORITHM or MESSAGE-INTEGRITY-SHA256 was
  found to run this library against -- coturn, STUNTMAN, pion/stun and
  webrtc-rs/stun were read in their sources -- so
  `tests/interop_auth/rfc8489_peer.py` is a server and a client written from
  the RFC's text alone, on the standard library, that never reads this
  library's headers. As a server it verifies this library's requests with
  its own HMAC and signs what this library's clients must verify; as a client
  it writes what this library's servers must verify and reads this library's
  signatures with its own HMAC. The driver of the entry above runs twelve
  scenarios more with it (P1 to P12): a challenge that lists SHA-256 first is
  answered by both clients with a request the peer verifies, and the answer
  the peer signs is accepted; MD5 listed first is named and signed under the
  MD5 key with MESSAGE-INTEGRITY-SHA256; an algorithm no key can be derived
  under is passed over; a 438 is retried with the list and not retried
  without it; a challenge that announces the feature and lists none, and one
  that lists nothing a key can be derived under, bring one request and no
  retry; a success signed with another password's key is discarded until the
  transaction ends reporting the violation; this server's challenge is
  answered by the peer's own writing and each of its signed answers verifies;
  and a list other than the one the nonce was issued with, an algorithm not
  on the list and a signature of another password are refused as Section
  9.2.4 says. The peer is an instrument too: its check rebuilds the messages
  of RFC 5769 Sections 2.1, 2.2 and 2.4 and RFC 8489 Appendix B.1 byte for
  byte, verifies the two long-term ones among them, signed by nobody here,
  and runs before any scenario. Its independence is partial -- its code and
  codec are its own, the reader of the RFC is the same one -- and
  `docs/conformance.md` says so. `auth_client` gained `--retransmit-quickly`,
  which has a transaction give up in under a second, for the forged-answer
  scenarios. Each scenario was seen to fail under the change it guards, among
  them both clients made to sign with MESSAGE-INTEGRITY where they named an
  algorithm, both made to name the last algorithm supported on the list, each
  server made to sign under the MD5 key, and authentication made to serve a
  request whose signature does not verify.
- **What a consumer writes is compiled, and what the headers refuse is not.**
  The header check compiles each public header on its own and the build
  compiles the library's own translation units; neither is a consumer.
  `tools/api_fixtures/` holds what a consumer writes, and
  `tools/check_api_use.py` compiles each file to an object file with the
  project's warning flags, g++ and clang++ both: every default argument on a
  declaration a consumer reaches, left out by a call (twenty); the seven class
  templates written as `X<>`, and the converting constructor of `result`;
  the nine configuration types, with each of their 69 fields set -- alone, or
  in a command beside the field that says what it is; a type of the
  consumer's own for each of the nine concepts and for the one
  requires-clause, and a credential policy on each hook; every C++ code block
  of the tree's Markdown, eleven, copied line for line and held to the file, so
  a snippet that changes is compiled again; and fourteen writings the headers
  refuse, which must fail with the compiler saying what each says it will.
  `coverage` reads the headers as `api_delta.py` does and requires the
  fixtures to name every default and every concept; `since REV` compiles a
  revision's fixtures against the working tree, for a release's notes;
  `control` breaks a copy of `include/` four ways and requires the fixture
  named for each to fail while the declaration delta says what it can: it
  reports a removed default argument and nothing of a tightened concept or a
  dropped include, so between the two every break is seen. The selftest's 46
  scenarios and the mutation test of them run in CI, with the check.
  The first fixtures found four things. Seventeen fields of five of the nine
  configuration types had no default member initializer where leaving it out
  means something, so that `Config{.one_field = x}` did not compile with
  `-Wextra -Werror` (the first entry under Fixed). The README's first snippet
  declared a reference it never used. A comment in `ice/mdns.hpp` said a type
  that models both a generator and a provider is rejected; the provider's
  overload takes it, the comment says so now, and a fixture holds it -- the
  fixture that had been written for that clause compiled against the header
  with the clause removed. And three includes are needed only by a template's
  body once a consumer instantiates it -- `ice/gather.hpp`'s of
  `ice/mdns.hpp`, `stun/client.hpp`'s of `stun/txn_id.hpp` and
  `stun/auth.hpp`'s of `stun/integrity.hpp` -- so the header check cannot see
  one of them go; the fixtures can.
- **Both agents lite and several pairs in a component complete (RFC 8445
  §8.2).** A lite agent with more than one pair for a component selects by
  the longest shared prefix of the pair's two addresses -- RFC 6724's longest
  matching prefix, counted over the whole address and within one address
  family -- then by the pair priority, then by the two addresses sorted: each
  reads the same from either end, so the Controlled side selects the mirror
  of the Controlling side's pair. The Controlling side selects at `Start()`,
  as before, and its `Nominated` events name the candidates of the updated
  candidate list. The Controlled side, which stayed `Running` for good, now
  completes on that list: a new command, `peer_updated_candidates()`, takes
  it, replaces the remote candidates, forms the pairs again and concludes.
  The list travels by the application's signaling, and the Controlling side
  reports `Completed` before it has gone out, so delivering it is then the
  application's to do. A list that leaves a component without a pair ends in
  `Failed`. Outside a Controlled both-lite session that has started and not
  concluded the command is refused and nothing changes: before `Start()`, on
  a Controlling agent, on an agent that is not both-lite, with trickle set,
  after ICE has concluded, or once an incoming check has nominated a pair.
  RFC 6724 is in `tools/rfcs/manifest.json`, and the conformance row that
  called this partial is covered, with what remains said there.
- **An even relayed port without a reservation (RFC 8656 §7.2).** An Allocate
  with EVEN-PORT and R = 0 was answered 508, as every EVEN-PORT was. The
  `AllocateRelaySocket` action now carries `even_port`: the adapter is asked
  for a relay socket on an even port and binds again while the system hands it
  an odd one, and a socket it reports on an odd port is released and the
  request answered 508, as a failed bind is. The R bit, which asks for a
  reserved pair of ports and a token back, is refused with 508 as before, as
  a RESERVATION-TOKEN and a dual allocation are, and `TurnClient` sends no
  EVEN-PORT. The bind is the adapter's own and no helper for it is in the
  library: `examples/turn_echo.cpp` and `tests/interop_auth/auth_server.cpp`
  bind at most 64 times, past the longest run of odd ports seen in 20,000
  binds on one host, which was 12. `tests/turn_server_even_port_tests.cpp`
  has eleven cases, the last added by the entry under Fixed on the R bit and
  an address family. One subcase of `turn_server_validation_tests.cpp` is a
  behaviour change and says so there: it sent EVEN-PORT with R = 0 and
  expected 508; it sends the R bit now and expects the same. coturn's own
  client is granted an allocation by this server for the first time and goes
  on using it: `turnutils_uclient` with `-c` asks for an even port by a coin
  of its own, and two scenarios of `tests/run_coturn_auth.py` run it until
  five of its Allocates asked, reading each XOR-RELAYED-ADDRESS off the wire,
  since the client itself does not look at the port. Without `-c` it asks for
  the R bit, and the two scenarios that ran it are held to that answer. The
  reader gained `address()` and `channel_number()`, on three datagrams
  captured from that client and from this server's answer, and its check
  holds 55 claims where it held 45; twenty-six broken copies of it are
  noticed, ten of them new. Fourteen mutants of the change are each noticed
  by the case or the scenario named for them. Two of them are noticed by the
  driver only when the system hands an odd port, which is not under a test's
  control; `tests/README.md` says the odds.

### Changed (breaking while 0.x)

- **`IceAgentCmd::Kind` has a new enumerator, `PeerUpdatedCandidates`.** A
  switch over the kind that names every enumerator and has no `default` is
  warned of by `-Wswitch` and does not build with `-Werror`: the new one is
  to be added. Nothing public was removed or changed: by the declaration
  delta since 0.20.0 (`tools/api_delta.py v0.20.0`), five declarations are
  new and the one that changed is private.

### Changed

- **Four names that nothing read are gone from the repository's tools.**
  The header check's selftest, the quotation gate's `cpp_units()` and its
  selftest, and the gate's mutation test each assigned a variable that was
  never read: `failed`, `pos`, `findings`, and an `ok` assigned to itself
  beside a reason it rewrote. No verdict, output or test changed: with the
  lines as they were and with them tidied, each tool's selftest and
  mutation test printed the same 20,996 bytes, log for log.
- **A CI job tries a package install five times.** Twice in four runs on
  2026-12-10 a runner had no Ubuntu package sources when its job began,
  and the job ended at `E: Unable to locate package`; a re-run passed each
  time. Every job now installs through `.github/scripts/apt-install.sh`,
  which waits twenty seconds between five attempts and still fails the
  step when the package is not there. The `tools` job runs the helper's
  selftest, five outcomes on a stand-in `apt-get`: an install that works
  at once, the fault as met and found on the third attempt, package lists
  that cannot be fetched, a package that never arrives, and no package
  named.
- **The `tools` CI job may run for thirty minutes, from fifteen.** With
  the fixture check's steps the job took 697 seconds on a runner, where
  it had taken 244 and 230 on the two pushes before: 263 of them are the
  mutation test of the fixture check's selftest and 120 its control. Three
  minutes of margin is less than a slow runner and the package install
  helper's retries together, and a job that ends at its limit is red with
  nothing wrong in the tree.
- **A Controlling lite agent with several pairs can select another pair
  than it did (a behaviour change).** The selection was the pair of the
  highest priority, the first in the checklist among equals. That order is
  the sort's -- with twenty pairs of one priority it is not the order the
  pairs were formed in -- and need not be the same under another standard
  library. It is now the longest shared prefix first, then the priority,
  then the two addresses sorted: a defined order, and the same on both
  agents. A component with one pair selects as before.

### Fixed

- **`rfc_tool.py fetch` reports an HTTP error instead of stopping with a
  `NameError`.** The branch that handles the server's refusal -- a 404 for a
  number that is not an RFC's or a draft the archive does not keep, a 429,
  a 500 -- returned a name that exists only in another function. So any HTTP
  error ended the command with a traceback, and a list of documents or
  `fetch --all` stopped at the first one. It now prints `error: HTTP <code>`
  for that document, fetches the rest and exits 1 with the count, as the
  tests of a failed download already said it does. Those failed with a
  `URLError`, the sibling branch, which is how this one stayed untested from
  the tool's first commit; two tests now inject an `HTTPError`, for an RFC's
  number and for a draft's name.
- **A field of a configuration type has a default member initializer where
  leaving it out means something, so that such a field can be set alone.**
  Seventeen fields of five of the nine configuration types had none:
  `IceAgentConfig::local` and `remote`; `GatherConfig::stun_servers` and
  `turn_servers`; `username`, `password`, `realm` and `nonce` of
  `StunClientCmd`; `peer`, `data`, `lifetime`, `requested_family` and
  `reservation_token` of `TurnClientCmd`; and the four strings of
  `TurnClient::Credentials`. Each stands for something a consumer may well
  not give: no credential yet, no server, no requested lifetime. What a
  value-initialized configuration holds is the same as before. But a
  configuration written with one field, `IceAgentConfig{.lite = true}`, or the
  README's own `tc.handle_write({.kind = ...})`, did not compile with
  `-Wextra -Werror`: a field an initializer leaves out is warned of when it
  has no default of its own. On the fixture that sets the nine types' 69
  fields, the headers before this gave GCC 124 errors, one for each field
  left out, and Clang its first 20 (45 with its limit lifted: it names the
  first field left out of each initializer, where GCC names each); they give
  none now.

  The rule cuts both ways: two fields are left without a default on purpose.
  `StunClientCmd::server` is where a command is sent, and `TurnClientCmd::kind`
  is what the command is. With a default, `StunClientCmd{.username = "alice"}`
  compiled and named no server, and `TurnClientCmd{.lifetime = 600}` read as
  an Allocate. Both are warned of under `-Wextra` now -- each is the first
  field of its struct, so Clang names it too -- and two fixtures under
  `rejected/` hold that. No other public aggregate was touched. By a walk of
  the public headers, 124 fields of 64 aggregates a consumer reaches have no
  default member initializer: the `kind`, the address and the payload of the
  commands, and the fields of the events, datagrams and attributes, which the
  library writes and a consumer reads. They stay as they are.
- **An Allocate that asks for a reserved even port and an address family the
  server has not is answered 440 (a behaviour change).** It was answered 508:
  the R bit's refusal came before the family check. RFC 8656 §7.2 numbers its
  checks, and step 7's 440 (Address Family Not Supported) comes before step
  8, where an EVEN-PORT with the R bit is refused 508 by a server that cannot
  reserve a pair of ports. The family is answered first now, as it was
  without the R bit; with a family the server has, the R bit is refused 508
  as before. A case in `tests/turn_server_even_port_tests.cpp` holds both
  answers; no test had pinned the old one.
- **The two scenarios that wait for coturn's client to ask for an even port
  end red for no reason about as often as their comment says.** S6 and S7 of
  `tests/run_coturn_auth.py` repeat the client until five of its Allocates
  asked for an even port, and stop at the first of four caps: that count, 32
  allocates, 11 runs and 20 seconds. The comment gave the odds of the
  allocates alone -- one time in 103,621 that a fair coin asks four times or
  fewer in 32. But a run of the client makes three Allocates and a whole
  session of it lasts 5.4 to 6.3 s, so four whole sessions in a row passed
  20 s with twelve Allocates made, and by the coin that is a red run about
  one time in five. In a simulation of the caps on those timings one scenario
  in about 4,000 ended red for no reason. The comment says so now, and the
  cap is 40 s, which it takes seven or eight whole sessions in a row to reach
  with fewer than 32 Allocates made -- by the same simulation, with the coin
  less than one time in a hundred million, so the seconds add nothing to the
  allocates' own odds. CTest's limit for the test goes from 120 to 180 s for
  the longer worst case.

## [0.20.0] — 2026-12-10

### Added

- **Password-algorithm negotiation in the long-term credential mechanism
  (RFC 8489 §9.2).** A server's 401 and 438 list the algorithms it can derive
  keys for (`PASSWORD-ALGORITHMS`), and the request echoes that list and
  names one of them (`PASSWORD-ALGORITHM`); it is authenticated with the key
  of that algorithm and answered with `MESSAGE-INTEGRITY-SHA256`. A request
  naming neither attribute is processed as MD5 and answered with
  `MESSAGE-INTEGRITY`, as before; one whose list is not the one its nonce was
  issued with, or that names an algorithm outside it, is a 400.
  `CredentialPolicy` gains two methods with defaults: `password_algorithms()`
  (MD5 alone, which is all a policy that returns H(A1) from `long_term_key()`
  can offer) and `long_term_password(username, realm)`, which a policy that
  keeps passwords overrides to offer SHA-256 as well. `StunClientCmd` and
  `TurnClient::Credentials` gain `password_algorithms` and
  `password_algorithm`, which a later request carries (RFC 8489 §9.2.3.2).
  The rules are written once in `stun/auth.hpp`; both servers and both
  clients go through them. Milestone M13.
- **A client refuses a bid-down (RFC 8489 §9.2.5).** A 401 or 438 whose
  nonce announces password algorithms without listing them, or that lists
  nothing a key can be derived for, is not retried: the transaction ends
  with an `Auth` error. Any other response whose nonce announces algorithms
  it does not list is ignored. After a listed challenge a response signed
  with `MESSAGE-INTEGRITY` instead of `MESSAGE-INTEGRITY-SHA256` counts as an
  integrity violation.

### Changed (breaking while 0.x)

- **`Start()` refuses consent timers that RFC 7675 §5.1 rules out.**
  `consent_period` and `consent_timeout` were not validated. With consent
  freshness on, a period of zero scheduled every consent check for the
  present time: an adapter whose clock advances only on its timeouts never
  reached the consent deadline, and a request went out on every turn. A
  period under 5s sent checks less than 4s apart, which §5.1 forbids, and a
  period or timeout near the clock's largest value overflowed. An agent
  with consent freshness on that is not ICE-lite is now refused at
  `Start()`, with an `Invalid` error, for a period or a timeout that is not
  positive or longer than half the clock's range, and, unless the new
  `accelerated_clock` field of `IceAgentConfig` is set, for a period under
  5s or a timeout over 30s. **A configuration that shortened the timers no
  longer starts**: one that runs on a clock a test or a simulation advances
  by hand sets `accelerated_clock = true`. A jittered interval is never
  shorter than one tick of the clock. Found by a review of 0.19.1; in every
  earlier release.

### Changed

- **Every 401 and 438 is different on the wire.** Both servers' challenges
  carry `PASSWORD-ALGORITHMS`, and their NONCE values start with the RFC
  8489 §9.2 nonce cookie (`obMatJos2` and four characters) instead of the
  library's own `byoio1:` prefix. A nonce an earlier release issued is
  stale, so a server replaced mid-negotiation answers 438 and the client
  re-authenticates. Both clients, once a challenge listed algorithms, sign
  every later request with `MESSAGE-INTEGRITY-SHA256` where they signed with
  `MESSAGE-INTEGRITY`. A client of an earlier release is still served: its
  request names no algorithm.


## [0.19.2] — 2026-12-09

### Changed

- **Documentation only: the commit history was rewritten.** On 2026-12-09
  the maintainer's address was replaced by the account's `noreply` address
  in the author, committer and tagger fields of the 228 commits before this
  one and of all 27 release tags, which stops publishing it. Every commit
  and tag object has a new hash. File contents, messages, authors' names
  and dates are the same, every release tag still points at the tree it
  did, and a message that cited a hash cites the new one. Four commits made
  through GitHub's web interface lose their Verified mark: no signature
  survives a rewrite. Nothing a consumer builds changes.
- **Documentation only: the quickstart names its platform boundary.** A
  review of 0.19.1 asked for it. The README's `Try it` section says that
  its three loopback examples need POSIX, as they go through the
  blocking-UDP adapter, and puts a run without sockets beside them, on
  every platform the library builds on: the ICE-behind-NAT case that
  completes through a TURN relay, and the TURN allocation lifecycle over a
  simulated relay. The READMEs of the examples and of the transport adapter
  say the same about POSIX. No library statement changed.
- **Documentation only: `.clang-tidy` no longer calls the clang-tidy job
  non-fatal.** A comment in that file still said tidy was advisory, 'not
  CI-fatal', from before the CI job began to fail on a finding (0.6.0). The
  file's settings are unchanged; the README's Testing section already
  described the job as blocking.

### Fixed

- **A check signed with the previous session's credentials is answered only
  while an ICE restart runs, and, with consent freshness on, only on a pair
  still in service.** RFC 8445 §9 keeps the previous data path in service
  for the duration of a restart and flushes the rest of the previous state.
  The agent kept the credentials of the session before the last
  `restart_ice()` for the rest of its life, and went on answering the peer's
  checks with them after the restart had succeeded or failed, so the peer's
  consent on a pair this endpoint had left never ran out. They are now
  dropped when the restart concludes, on either outcome. With consent
  freshness on they answered more than the previous pair: during the restart
  such a check was answered on any path, on a pair whose consent had already
  run out included, although the 0.19.0 entry says that a pair like that is
  not used after the restart. The check is now answered only on a previous
  pair whose consent has not run out on the agent's clock, which the read
  path judges too, as it does a late consent response. Without consent
  freshness nothing records the pairs in service, so there the credentials
  alone answer, as before. Found by a review of 0.19.1. The responder came in
  with 0.19.0, so both defects are in 0.19.0 and 0.19.1.

## [0.19.1] — 2026-12-08

### Fixed

- **Consent expiry does not depend on which callback the adapter runs
  first, and a failed ICE restart ends the previous pair's consent.** RFC
  7675 §5.1 has a response received after consent expiry not re-establish
  consent. The agent judged expiry only from the timer, so when an adapter
  that was late for its timer read the socket first, an answer to the last
  probe refreshed consent after the deadline and the probing went on. Present
  in earlier releases as well; expiry is now judged on the agent's clock from
  both paths. A restart whose new checklist fails used to drop the previous
  selected pair's consent without a word, while the caller was still told it
  could keep sending on that pair. It now reports `ConsentLost` for the pair,
  before `Failed`. Found by a review of 0.19.0.
- **Documentation only: a runnable example at the top of the README, and
  the order of the remaining protocol work.** A review of 0.19.0 asked for
  both. A `Try it` section builds and runs three examples over loopback UDP
  with nothing else installed, and names the test that shows the same ICE
  agents crossing a NAT on the simulated network. The README's list of
  milestones gains M13, long-term credential negotiation (RFC 8489 §9.2.1),
  marked next, ahead of both-lite selection with several pairs per component
  (RFC 8445 §8.2) and any further transport. No library statement changed.

## [0.19.0] — 2026-12-08

### Fixed

- **ICE consent expires at its own deadline, and the probing stops with
  it.** RFC 7675 §5.1 has consent expire 30 seconds after its last valid
  response. The agent judged that only when it woke for something else, the
  next consent probe, so an adapter following the documented loop saw
  `ConsentLost` up to one probe period late, after a probe had gone out.
  The deadline is now one `poll_timeout()` reports, so the event comes out at
  the deadline. Expiry also discards the pair's outstanding consent check and
  ends its schedule: before, the agent kept sending consent requests on the
  pair forever, with credentials §5.1 says are not to be used there again.
  A 403 now ends the probing the same way. A behaviour change, for an agent
  that has lost consent on a pair. Found by a review of 0.18.1.
- **Consent freshness continues on the previous selected pair during an ICE
  restart.** RFC 8445 §9 lets data keep flowing on that pair while the new
  checklist runs, and RFC 7675 §5.1 then has consent freshness continue on
  it. `restart_ice()` cleared every consent table, and the ICE README told
  callers to keep sending on the pair regardless. The previous session's
  pair now stays each component's consent target, under the previous
  credentials, until a new pair is nominated for the component or its
  consent is lost; a `ConsentLost` during a restart is about the previous
  pair. A check from the peer signed with the previous credentials is
  answered during the restart, and nothing else is done with it. A pair
  whose consent was lost before the restart is not used after it. Found by
  a review of 0.18.1.
- **Elapsed TURN channel-binding quarantine records are reclaimed.**
  `TurnClient` appended an `ExpiredBinding` entry for the RFC 8656 §12
  five-minute rebinding quarantine whenever a channel expired and only
  skipped elapsed entries during lookup, so long-lived allocations with
  channel churn accumulated unbounded history. Elapsed entries are now
  removed on timer sweeps (`handle_timeout()`), before `ChannelBind`
  lookups, and when the allocation closes (`cancel_all()`), while live
  records keep their full 300-second window. Added
  `TurnClient::quarantined_binding_count()` for introspection. Found by a
  review of 0.18.1.
- **ICE candidate pairing bounds work and intake and preserves viable pairs
  across components.** `IceAgent` previously materialized and pruned the full
  local × remote cross-product before capping to `max_candidate_pairs`, kept
  unbounded local/remote candidate lists, and capped globally by priority so
  component 1 could take all 100 slots and starve component 2. Added
  `form_capped_pairs()` in `checklist.hpp` (pre-pruning locals and remotes and
  extracting only the top `max_candidate_pairs` via per-component monotone-matrix
  heaps in `O((L + R) log(L + R) + K log K)` time and `O(L + R + K)` memory),
  made `cap_pairs()`, `form_capped_pairs()`, and trickle `admit_pair()`
  distribute slots evenly across components (RFC 8445 §6.1.2.5) while keeping
  the highest-priority pairs within each component, and added
  `IceAgentConfig::max_candidates` (default `max(256, max_candidate_pairs)` per
  side, with `local_candidate_count()` / `remote_candidate_count()`
  introspection). Found by a review of 0.18.1.

## [0.18.1] — 2026-12-08

### Fixed

- **`PASSWORD-ALGORITHM` refuses a value that does not hold the parameters its
  length announces.** RFC 8489 §14.12 puts an algorithm number, the length of
  the algorithm's parameters and the parameters in the value. The decoder read
  the algorithm and nothing else: a value that announced 65535 parameter bytes
  and held none decoded as SHA-256, and so did one with any number of stray
  bytes after the algorithm. A value must now hold at least the parameters it
  announces, and at most three bytes past them, which is the padding the
  receiver is told to ignore. MD5 and SHA-256 take no parameters, so their
  four-byte values decode as before; this changes what a malformed value does.
  Found by a re-review of 0.18.0.
- **Documentation only, with tests: three leniencies a re-review of 0.18.0
  asked to turn into errors are kept, and the code says why.** `StreamDecoder`
  drops a frame in the reserved channel range, 0x5000 through 0xFFFF, by its
  complete padded length and keeps the stream: RFC 8656 §12.6 says such a
  message is "silently discarded". `decode_channel_data()` reads the frame at
  the start of a datagram and ignores what follows the payload and its
  padding: over UDP that padding is optional (§12.5), no rule refuses a
  longer datagram, and the STUN decoder reads the same way. A connectivity
  check with neither role attribute is answered: RFC 8445 §7.1.3 binds the
  sender, and §7.3.1.1 prescribes an outcome for each attribute only when it
  is present. No behaviour changed. The first two were kept against a
  review of 0.16.1 as well. Each of the three had a test before this entry,
  and none of the three said why it is kept; that is what changed, in a
  comment where the review looked. The tests also cover the cases the review
  named: first bytes 0x80 to 0xFF, and more bytes after a payload than its
  padding.
- **Tests: a STUN URI port cannot wrap.** The re-review of 0.18.0 reported
  the port's digits as accumulating in 32 bits ahead of the range check. The
  check follows every digit, so the value never passes 655359. A new case
  pins that with 2^32 + 64 and 2^33, which would read as ports 64 and 0 with
  the check moved after the loop. No code changed.

## [0.18.0] — 2026-12-07

### Added

- **The header check: every public header compiled in a translation unit of
  its own.** Nothing verified that a header under `include/byoio/` compiles
  when it is included alone. A header that compiles only because another was
  included before it can leave a build and its tests green --
  `turn/detail/server_relay.hpp` without its include of `turn/server.hpp`
  passes the full build and all 25 suites with g++ and with clang++ -- and
  fails for the consumer who includes it by itself. `tools/check_headers.py`
  compiles each header with nothing before its `#include` and with the
  project's warning flags. Its selftest covers every verdict it must give, a
  requires that selftest to notice each of eleven breaks of the check, and a
  negative control adds two broken headers to a copy of `include/` and
  requires the check to fail on exactly those. CI's `tools` job runs all of
  it with g++ and clang++ on every push. All 58 headers compile on their own
  today; no header changed.
- **`rfc_tool.py` reads a draft by its name, and the manifest names one.**
  The tree quotes the mDNS candidates draft, which never became an RFC, and
  `tools/rfcs/manifest.json` could name RFC numbers only: that draft was in
  a developer's cache by hand and nowhere else. An entry may now name a
  draft, `fetch --all` downloads it from the IETF's archive, and `grep`,
  `section`, `toc` and `search` read it. The manifest gains the draft. The
  running header of a draft is dropped from `section` and `grep` output the
  way an RFC's is.
- **The quotation gate: a phrase quoted next to an RFC citation is in that
  RFC.** A comment that cites an RFC and puts a phrase in double quotes
  claims those are its words, and nothing checked the claim: the self-review
  after v0.17.0 found fourteen quotations the RFCs never wrote.
  `tools/check_rfc_quotes.py` reads the comments and prose of the tree,
  finds each quoted phrase in a block that cites an RFC or a draft, and
  requires the phrase to be in that document's text. It forgives the RFC's
  layout (line wraps, page breaks, hyphens), an elision, the case of a
  quotation's first letter and a full stop that ends it; no other
  difference. Its selftest has 47 scenarios, a mutation test requires it to
  notice each of 26 breaks of the gate, and a negative control breaks three
  accepted quotations in a copy of the tree, each in its own way, and
  requires the gate to report exactly those. CI's `tools` job runs all of
  it on every push. The tree holds 132 quotations in 107 citing blocks, all
  in their documents today.
- **`TurnClient::alternate_server()`: the server a 300 named.** A 300 (Try
  Alternate) answer to an Allocate is an `Error` event with code 300, and the
  address it carried went nowhere: `TurnClient` kept the last
  ALTERNATE-SERVER of the response and nothing could read it. The accessor
  returns the first one, from the response until the next Allocate goes out.
  RFC 8489 §10 has the server name the address family of the request first
  and the other family after it, so of two the last is the other family's. A
  300 that names no server leaves it empty instead of pointing at the one
  before. Four tests cover it; the 300 test that was there is unchanged. The
  client still does not follow a redirect: RFC 8656 §7.4 leaves choosing the
  client and the transport to the application.

### Fixed

- **`rfc_tool.py list` no longer says nothing is cached when only a draft
  is, and `fetch --help` no longer crashes where the manifest is not under
  the repository.** Both were found by the tests of the draft support. The
  tests of `rfc_tool.py` are 44: 13 new, each broken once to see it fail.
- **Documentation only: double quotes are for what the document wrote.** In
  comments and documents that cite an RFC, 32 phrases in double quotes were
  not the RFC's words: terms, names, section titles, schematics and ABNF --
  a test's name, how `USERNAME` is composed, the NAT classes of RFC 3489,
  the `ice-char` rule of RFC 8839. They are in backticks or single quotes
  now, which mark a mention. Three places credited RFC 4122 with a sentence
  that is the mDNS candidates draft's -- 'The unique name MUST consist of a
  version 4 UUID' -- and now name the draft. No code changed.
- **Tests: the TURN-rescue scenario uses the retransmission policy every
  other scenario uses.** `tests/ice_nat_sim_tests.cpp` had `relay_retx()`,
  an RTO of 200 ms and five retransmissions, for its relayed scenario alone.
  It was the workaround for a livelock that 0.5.0 removed: a retransmitted
  copy of a relayed check re-triggered the peer's check and discarded the
  one in flight. All 14 cases of the file pass with the ordinary policy
  (30 ms, three retransmissions), and the scenario still fails when a
  superseded check is discarded again, as it did with the old policy. No
  product code changed.
- **`AGENTS.md` says how quotations, drafts and the repository's checks are
  verified.** The agent rules gain, in their RFC section, that a document
  is an RFC's number or a draft's file name, that a section number belongs
  to the document that printed it, and the convention on double quotes with
  the gate that holds the tree to it; and, in their verification section,
  six rules the round after v0.17.0 taught: evidence belongs to the tree it
  was taken on, a check that found nothing says what it looked at, a
  behaviour change updates every place that described the old one, an
  exact-match edit takes its anchor from a fresh read, a formatter is given
  files by extension, and where the repository's own checks are. No code,
  test or other document changed.
- **`byoio::turn::verify_message_integrity` is visible through
  `byoio/turn/client.hpp` again.** A consumer that included that header alone
  could name it and `verify_message_integrity_sha256` in `byoio::turn` until
  0.17.0; 4598be9 took both `using` lines for dead code, because the library
  itself calls them through `byoio::stun` or through `turn/server.hpp`. Found
  while checking, for this release, that nothing a consumer compiles is
  removed. `tests/turn_client_names.cpp` includes the header and nothing else
  of the library and names five of the names it exports; the build stops if
  one goes again.
- **Documentation only: citations name the section that holds the rule.**
  The ICE module cited RFC 8445 with RFC 5245's section numbers: ICE-lite as
  "§4.2" in eleven places (it is §2.5), the 65535 local preference as
  §4.1.1.1, a relay candidate's base as §3, the initial pair state as
  §6.1.4.1 (that is the triggered-check queue), PRIORITY and the role
  attributes as §7.2.2. In `docs/conformance.md` the TURN table cited a §7.5
  and a §6.2 that RFC 8656 does not have, and §9 "Permissions" for
  authentication; its STUN table named RFC 5389's "15.4". Three comments put
  words into an RFC: §16.1 asks only that a tiebreaker "contains a random
  number" (the [0, 2^63-1] mask is this library's), §5.1.1.3 says when two
  candidates "have the same foundation" and has no MUST, and RFC 8489 nowhere
  states the 0xFFFF length clamp (that bound is this library's too). The
  blank line that split the RFC 8445 conformance table is gone, and the
  fuzz-target row lists all seven targets.
- **Documentation only: a deliberate deviation from RFC 8445 is now written
  down.** When a connectivity-check response comes from or arrives at an
  address other than the check's own, §7.2.5.2.1 has the agent set the pair
  to `Failed`. `CheckClientTransaction` discards the response instead: the
  discard precedes the integrity check, so no unauthenticated datagram can
  fail a pair; a pair whose responses are all non-symmetric fails when its
  transaction times out. Nothing in the code changes; the README's
  "Conformance notes", `docs/conformance.md` and the two comments now say so
  where they said "covered" and quoted a MUST the section does not contain.
- **Documentation only: quotations the RFCs never wrote are gone.** Fourteen
  quotations of nine sentences are not in the text they are attributed to
  -- thirteen from an RFC, one from the C++ standard. Three places quoted a
  cancelled check (RFC 8445 §7.3.1.4) as one that 'retains the ability to
  accept its response until the transaction times out'; the section says
  the agent "will wait the duration of the transaction timeout for a
  response". Two more, in the README and `ice/README.md`, described the
  livelock that retiring the superseded check removed in 0.5.0 as if the
  check's RTO still had to stay below its round trip; they now say what a
  retired check does. So does the comment on the relay path's retransmission
  policy in `tests/ice_nat_sim_tests.cpp`, which said the policy was needed
  for convergence; it is not (measured), and the policy is gone. An
  ICE restart was set against a 'run old and new checklists side by side'
  model that RFC 8445 does not describe: §9
  flushes the previous state (the roles excepted) and §12.1 keeps the
  previous selected pair in service, which is what `restart_ice()` leaves
  to the caller. The rest are wording: §7.3.1.3's "priority is the value
  of the PRIORITY attribute", §7.2.5.3.4's dropped cross-reference, RFC
  7675 §5.2's "valid and authenticated STUN response", RFC 8656 §8's
  "before it expires" and §7.2's "SHOULD define it", two bullets of
  §5.1.1.3 quoted as one sentence, and a `std::random_device` sentence the
  C++ standard does not contain.
- **Documentation only: statements about things the code does not do.**
  Each was checked against the code before it was rewritten. TURN:
  `TurnClient` had no `alternate_server()` accessor (a 300 is an `Error`
  event with code 300, and the ALTERNATE-SERVER it carried went unreported;
  it has one since), `SendDataChannel`
  never falls back to a Send indication, and there is a provisioning
  timeout: a pending Allocate is failed with 508 after 40 seconds. ICE:
  initial pairing does form every same-component pair before pruning and
  capping the list; the one `Waiting` pair per foundation is the one with
  the lowest component ID, not the highest-priority one; `RelayBridge` is
  named where relay routing was described as something every application
  had to write itself. STUN: the key functions hash the strings they are
  given, while the header described RFC 5389's SASLprep keys (RFC 8489 has
  `key = OpaqueString(password)` and applies OpaqueString to the realm
  too); `TurnClient` always uses MD5 and negotiates no
  PASSWORD-ALGORITHM; the nonce secret is one 32-byte draw. The transport
  README predates `tls_stream.hpp`. The tests README named a
  `static TimePoint& now()` hook that does not exist (clocks are per-object
  values, set through `set_now()`) and listed 22 of the 25 suites.
  `recvfrom()` does not retry EINTR, a retransmission deadline is not
  computed from a static clock, and `kRefreshRetry`'s 30 seconds are not
  above the 39.5-second give-up window (`maintenance_retry_at()` bounds the
  retry instead). "Later milestone" notes in five headers now point at
  what exists, and `best_valid_pair()`'s comment no longer names an
  `exclude` parameter it does not have.
- **Documentation only: the top-level README, the netsim README, the fuzz
  notes and the examples caught up with the tree.** The README's layout now
  lists `relay_bridge.hpp`, `tls_stream.hpp`, the netsim stream simulator
  and its ICE interface adapter, `examples/asio/` and
  `docs/stream-simulation.md`; it said ICE ended at M10, that netsim is
  "tests-only" (it is installed like every other target), and called
  `next_triggered_check()` "ICE-lite-only" (lite agents generate no checks,
  and `IceAgent` does not call it). The netsim README pointed at two
  findings that `docs/conformance.md` no longer describes that way. The
  fuzz build said every stateful target carries seeds (two of three do),
  and `seed_reachability_ice.cpp` was titled as the TURN one. In the
  examples: the asio README said the protocol clocks are "static"
  (per-object values since v0.6) and that Boost is needed by the examples
  only (the asio test suite needs it too); the libnice interop test binds
  the first non-loopback address, not loopback; a comment said `pump()`
  returns the *last* matching event (it returns the first); and the coturn
  command lacked the `--pidfile` line the top-level README has. Two comments
  sent the reader to "the ICE plan" for a decision; no plan is in the
  repository, so they now point at the README's "Conformance notes".
- **Tests: names and comments that said something else.** No product code
  changes. A TURN server test was named 'unsigned Allocate with unknown
  attributes is challenged (401), not 420' while asserting 420, and no test
  with credentials covered the 401. It is renamed to what it asserts and the
  missing case is added (RFC 8489 §6.3 runs the 420 scan "once the
  authentication checks are done"); proven red by moving the scan first.
  Two tests claimed to 'stop on response' without ever delivering one. Two
  ChannelBind tests in one executable shared a name for different inputs,
  and a third was a verbatim copy of one in a sibling file (removed). A
  comment said 500 s where the assertion pins the next refresh at 440 s. The
  ICE-lite 'no wake-up' comment sat above a test that asserts a wake-up. A
  comment described the relayed address while the assertion checked only the
  client's own socket; both are asserted now. `ice_nat_sim_tests.cpp`'s file
  comment said a gathered relay candidate's base is the physical interface
  and referred to a plan that is not in the repository, and one of its test
  names pointed at a file comment that did not exist: the missing scenario,
  a Symmetric NAT client reaching a public peer, is a test now. Bare `§`
  references in two test files name their RFC.
- **Leftovers: unused includes, dead code and stale notes.** No behaviour
  changes. Sixteen includes that nothing in the file uses are gone
  (`<cstdio>` in six TURN server test files, `<string_view>` in eight test
  and example files, `<cstring>` in two examples); `turn_echo.cpp` now
  includes `<cerrno>` for the `errno` it reads. Dead code removed: a
  transaction and a command that were never driven in
  `blocking_udp_clock_test.cpp` (and a bound socket next to them that
  nothing used), a `std::byte tmp[8]` that the TURN client's Allocate
  builder stored and never read, a no-op `RealTestAccess` in
  `stun_server_tests.cpp`, and a permission check in the TURN server's
  Send-indication handler that no input can reach: the line above it
  returns unless a live permission exists. That check's comment cited
  RFC 8656 §11.1, the client's rule; the server's is §11.2, which the
  surviving check now carries. Three `using`-declarations that appeared
  twice in `turn/client.hpp` appear once; the two integrity verifiers that
  left that header in the same commit are back in it (the entry on
  `byoio::turn::verify_message_integrity` says why). A
  review-finding id ("P3-3") is out of the gatherer's comment and
  `poll_peers`, a function that does not exist, is out of the echo
  example's. The CI header says seven fuzzers and names the job by its
  id, and `.gitignore` lists `.cache/` once.
- **`rfc_tool.py` reads a fourth table-of-contents layout, and its test
  suite passes on a full cache.** `toc` printed nothing for RFC 5389:
  its entries start in column 0 like the headings of the body, so the
  first one was taken for the first section. Only the page number at the
  end of an entry tells the two apart now. The suite failed on any
  machine with the whole manifest cached (six of 26 tests) and passed in
  CI only because a fresh runner has no cache and the test was skipped.
  It now knows that RFC 2202 has no table, that RFC 3986 labels
  appendices as `A.  Title`, and the 28 headings the tables of RFC
  3986, 4291, 6335 and 8839 leave out by their own doing, and it reads a
  document's headings without the tool's rule for where a table ends.
  The CI job fetches the manifest first and fails on a skipped test, and
  `fetch` exits 1 when a download fails. The manifest gains RFC 4787,
  5245 and 6335, which the tree cites, and RFC 3489's note no longer
  calls STUN a 'legacy pre-STUN protocol'.
- **The release check's consumer builds TURN objects.** It included
  `turn/client.hpp` and `turn/server.hpp` and never made a `TurnClient`
  or a `TurnServerAgent`, so the only CI job that installs the library
  did not instantiate a line of TURN. The consumer now runs an
  allocation with the two machines against each other: the unsigned
  Allocate, the server's 401, the signed re-issue, the relay socket the
  server asks its adapter for, and the relayed address the client ends
  on, each with an expectation.
- **The constant-time gate's two harnesses check what they promised.**
  The mutation harness now has two controls that cannot change a verdict
  and must go unnoticed (a reworded comment, a name nothing reads); a
  control that fails tests is reported and fails the harness, because a
  suite that fails on any replaced module would kill every mutant for
  free. Its `--selftest` runs it against outcomes that are known and
  requires each to be rejected for its own reason; CI runs it first. The
  shell negative control accepted any exit 1 from the gate, while its
  own header and the Python control required the branch or the call to
  be named: it now requires that too, and prints what was named. It
  also copies `include/` so that a symlinked tree cannot make it mutate
  the real one, and refuses to touch a copy that is the original.
- **Tests: two shared headers replace the helpers each test file defined
  for itself.** `tests/common_support.hpp` holds `unwrap`, the hex
  helpers, `sign`, `shared_attr` and the two transaction-id readers, each
  of which had been defined in two to ten files (one `from_hex` read no
  uppercase digit); `tests/netsim_support.hpp` holds the simulated
  network's public segment and the relay fixtures, defined in three or
  four files each (one `SimRelayAdapter` had an accessor the other two
  lacked). The two transaction-id readers keep their own decoders and
  are named for them (`stun_txn_of`, `turn_txn_of`). No test was added,
  removed or renamed: the case and suite lists of every executable are
  identical before and after.
- **The TURN server's 420 lists what it rejects.** A request carrying an
  unknown comprehension-required attribute -- DONT-FRAGMENT on a server
  that cannot send with the DF bit set counts as one -- was answered 420
  with no UNKNOWN-ATTRIBUTES attribute, so a client could not tell which
  attribute the server lacked (RFC 8489 §6.3.1 requires the list; RFC
  8656 §7.4 has the client read it). The STUN server already did this.
  Whether an attribute is unsupported is now one function that both the
  scan and the list ask. Two tests cover the list; each failed before
  the fix.
- **A simulated socket is never bound to port 0.** `AddressPool`'s port
  counter handed out 49152-65535 and then went on to 0 and the
  well-known ports: after 16,384 binds on one segment, a socket asking
  for an ephemeral port was bound to port 0. The counter now starts
  over at 49152 (RFC 6335's dynamic/private range), and a bind that
  names a host but no port takes the next free port of the range
  instead of the next one whether or not it is taken. The `NatBox` and
  stream counters already had the guard. Two tests cover the counter
  and the bind; each failed before the fix.
- **A candidate line with a priority outside 1 to 2^31 - 1, or a
  foundation that is not 1 to 32 ice-chars, is refused.** RFC 8839 §5.1
  defines the priority as "a positive integer between 1 and (2**31 - 1)
  inclusive" and the foundation as `1*32ice-char`; the parser took any
  priority that fit in 32 bits and checked only the foundation's length.
  The range matters beyond conformance: in the pair-priority formula,
  2^32 times a priority that large runs out of 64 bits, and two
  candidates at 4294967295 ranked below two at priority 1. A priority
  above the range can still arrive in a received check's PRIORITY
  attribute, so the formula now takes it as 2^31 - 1. Three tests; each
  failed before the fix.
- **Of two `Waiting` pairs with the same priority, the one with the lower
  component ID is checked first.** RFC 8445 §6.1.4.2 step 3: "if there
  are multiple pairs with the same priority, the pair with the lowest
  component ID is picked". The selector took whichever of them stood
  first in the list. One test; it failed before the fix.
- **A local candidate is refused from the first nomination on, not only
  once ICE has concluded.** RFC 8838 §13: "In all cases, an agent MUST
  NOT trickle any new candidates within an ICE session after nomination
  of a candidate pair". The gate was the conclusion, so between a
  nomination and it -- a second component still to be satisfied, a check
  still in flight -- a local candidate was still admitted. The controlled
  side, which learns the nomination from the request that carried
  USE-CANDIDATE, is bound as well. A remote candidate that arrives after
  a nomination is still paired: §13 binds the agent that would trickle
  it, and nothing tells the receiver to ignore it. A comment said the
  receiver ignored it. One test; it failed before the fix.
- **A trickled pair that is neither the topmost pair of its foundation
  nor has a succeeded sibling starts Frozen.** RFC 8838 §12 gives three
  rules for a newly formed pair: `Waiting` if it is the topmost pair of
  its foundation, `Waiting` if the foundation has a pair in the
  Succeeded state, and "In all other cases, set the state to Frozen".
  Every new pair was inserted as `Waiting`, so a foundation could run
  two checks at once: the limit the pairs present at `Start()` have, as
  `initialize()` leaves only the topmost pair of each foundation
  `Waiting`, was bypassed for the pairs that trickled in later. Five
  tests; three of them failed before the fix.
- **The STUN examples share one argument contract and exit status.** The
  blocking `stun_binding_client` exited 2 on a usage error, took any
  number of arguments, read a port with no digits as 0 and wrapped one
  past 65535, and printed a 300's ALTERNATE-SERVER on stdout with exit 0;
  the blocking `stun_server` accepted any port and family text. Both now
  behave like their asynchronous twins: exit 1 for a wrong usage, a port
  that is digits from 1 to 65535 and a family that is `4` or `6`, and a
  300 reported on stderr as the failure it is. The four programs parse
  their arguments with one helper, `examples/example_args.hpp`, and
  `examples/README.md` states the exit-status convention.
- **Leftovers, again: two TURN client states nothing assigned and a server
  helper nothing called are gone.** `TurnClient`'s private
  `AllocatingReauth` and `AllocatingRedirect`, and
  `TurnServerAgent::has_channel_for()`, were dead code. They were private
  members, so nothing a consumer wrote can name them. No behaviour change.
- **One function answers which pair of a foundation is the topmost one.**
  `Checklist::initialize()` (RFC 8445 §6.1.2.6 step 4) and the path a
  trickled pair takes (RFC 8838 §12 Rule 1) each had its own comparison;
  both now use `is_above_in_foundation()`. No behaviour change. Three tests
  of the function and one more of a trickled pair that outranks its
  foundation's pair on priority alone.
- **The maintenance retry's deadline is timed by two tests, and the comment
  on it is exact.** `TurnClient` is given a retransmission policy whose
  give-up window is short enough for a second full attempt before
  expiry, with and without `max_total_time`; the retry must go out at
  expiry minus the measured window minus a second, and that attempt must
  give up before expiry. No behaviour change. The comment on
  `kRefreshRetry` no longer says the retry is never armed later than that
  instant: under the default policy it always is, because the first
  attempt at a refresh 60 s before expiry uses up its 39.5 s window.

## [0.17.0] — 2026-12-06

### Added

- **A release check, `tools/release_check/release-check.sh`, which CI runs
  on every push.** It installs the pushed commit and builds a consumer
  against it through pkg-config, `find_package` and FetchContent, and
  requires the version to agree in `CMakeLists.txt`, the README, the
  changelog and the installed package (and in the tag's name, when run on a
  tag by hand). Until now nothing in CI installed the library or built
  against the installed package. Development tooling only; no library code
  changes.
- **`TlsStream::failure()`: why a TLS stream failed.** A `TlsStream` in
  `State::Failed` kept no reason, and its next call began by clearing
  OpenSSL's error queue, so an application could only report "TLS failed".
  It now keeps what OpenSSL reported when the stream turned `Failed`:
  `ssl_error`, from `SSL_get_error()`; `error_code` and `cause_code`, for
  `ERR_error_string()` to decode; and the certificate `verify_result`, for
  `X509_verify_cert_error_string()`. A failing call can queue several
  errors. `error_code` is the newest, the SSL library's own reason --
  `record layer failure` for a corrupt record, on OpenSSL 3.2 and later --
  and `cause_code` the oldest, the deepest cause, where a lower layer
  queued one first. Every rejected certificate gives the same `ssl_error`
  and `error_code`, and differs only in `verify_result`: that is what tells
  an untrusted one from a name that does not match it. Additive; no
  allocation.

### Fixed

- **A crypto provider that failed while the TURN server relayed terminated
  the process.** The transaction id of a server-originated Data indication
  comes from the provider's `random_bytes`, which may throw
  (`OpenSSLCrypto` does when OpenSSL's random generator fails).
  `TurnServerAgent::new_txn()` was declared `noexcept`, so on the relay
  path that exception ended the process instead of reaching the
  application. It is no longer `noexcept`. It takes a failure of the
  random generator, which is rare. Same class as the `core::Cursor`
  readers fixed in 0.16.2, reached through a call instead of a built
  message. With it the rule is written down: no function on a path to
  `random_bytes` is `noexcept`, directly or through a call (the crypto
  README and `CONTRIBUTING.md`).

## [0.16.2] — 2026-12-06

### Fixed

- **mDNS candidates were cited to the wrong document.** RFC 8828 ("WebRTC IP
  Address Handling Requirements") says of itself that no mechanism for hiding
  host addresses was defined when it was written; the mechanism this library
  implements is the Internet-Draft `draft-ietf-mmusic-mdns-ice-candidates-03`,
  which expired in June 2022 without becoming an RFC. The 31 places that cited
  RFC 8828 for it (README, `docs/conformance.md`, the module READMEs, the
  `byoio/ice` headers, the tests and `tools/rfcs/manifest.json`) now name the
  draft. Documentation only.
- **The check of `rfc_tool toc` against every cached RFC misread RFC 8838.**
  Its table of contents prints bare entries like RFC 8656's, but wraps one
  title over two lines; the test read the second line as an entry of its own
  and reported the tool wrong for a table the tool prints correctly. The
  reading is fixed and has a test of its own; a fixture covers the layout.
  Test-only, and visible only where the RFC cache exists (CI skips that
  check).
- **The check of `rfc_tool toc` against the cached RFCs could not take RFC
  4122.** That RFC was added to the manifest and the local cache for the
  UUID bit layout of mDNS names (next item), and the check failed on it
  twice over, both times by the RFC's doing: its table of contents leaves
  out four headings of its section 4.2.1, and it labels its appendices by
  letter ("A. Appendix A - Sample Implementation", where the heading is
  "Appendix A.  Appendix A - Sample Implementation"). The tool prints both
  correctly. The check's reader now reads the letter label, and the four
  unlisted headings are named in the test as the RFC's own omission, where
  the set of unlisted headings must be exactly those: any other missing
  entry still fails, and so does an exception that no longer applies. The
  comparison has tests of its own on a small table, which run in CI; the
  check against the cached RFCs still only runs where the cache exists.
  Test-only.
- **Two attributes were accepted in forms the RFCs do not define.** Behavior
  change: the messages carrying them are now rejected as malformed.
  `PASSWORD-ALGORITHM` is Algorithm (2 bytes) + Algorithm Parameters Length
  (2 bytes) + the parameters (RFC 8489 §14.12), so 4 bytes is its shortest
  well-formed value; 2- and 3-byte values used to decode. TURN's
  `ADDRESS-ERROR-CODE` defines Class and Number as STUN's `ERROR-CODE` does
  (RFC 8656 §18.12, RFC 8489 §14.8: class 3-6, number 0-99); a class-7 code
  used to decode as 790, and the encoder accepted such a code.
- **Two error-reporting helpers could terminate the process.**
  `core::Cursor`'s five readers and `stun::detail::find_attr_value_offset`
  were `noexcept` while building an error that owns a message string, so if
  that allocation failed the library called `std::terminate` instead of
  letting `std::bad_alloc` out like every other allocation in it. They are no
  longer `noexcept`. Reachable only under memory exhaustion; the only
  observable change is that `noexcept(...)` now answers false for them.
- **`OpenSSLCrypto::random_bytes` reported success after filling part of a
  very long span.** `RAND_bytes` takes an `int`, and the span's length was
  narrowed to one before the call: a request of 4 GiB + 64 KiB arrived as
  64 KiB, was filled, and returned normally, leaving the rest unwritten. It
  now throws `std::length_error` without touching the span when it is
  longer than `INT_MAX` bytes. No protocol code draws anywhere near that
  much; this matters to a consumer that calls `random_bytes` directly.
- **The blocking-UDP adapter (`byoio::transport`, example code) mishandled
  three failure paths.** `UdpSocket::open()` on an already-open socket
  leaked the previous descriptor, and a failed one left the object holding
  nothing. It now closes the old socket only once the new one exists, and
  throws `std::system_error` when `SO_REUSEADDR` cannot be set (that error
  was ignored). `resolve()` read a whole `sockaddr_storage` through the 16-
  or 28-byte address `getaddrinfo` returns, and could leak the address
  list; it now copies just that address and releases the list on every
  path. Behavior change: `format_address()` of an address whose family its
  `ip` does not hold returns `<invalid>` instead of throwing, since it
  formats diagnostics. A new `blocking_udp_socket_test` covers these.
- **`TurnServerAgent` sent responses it had failed to sign.** The results of
  appending MESSAGE-INTEGRITY and FINGERPRINT were discarded, and the
  three success handlers ignored `send_response`'s result. A challenge
  whose realm leaves no room for the attribute went out unsigned (or
  without the fingerprint the client asked for) and was cached as the
  answer, while `handle_read` reported success. The errors are now
  returned and nothing is sent or cached. Needs a realm within about 30
  bytes of 65 KiB, so it is rare; the STUN server already behaved this way.
- **A server with a very large realm could leave `TurnClient` stuck.** A
  request is signed with the realm the server last challenged with, and
  one tens of bytes short of 64 KiB leaves no room for MESSAGE-INTEGRITY
  on some requests. The client returned that failure but did not undo
  what it had started. A first 401 too large to re-issue under left it in
  `Allocating` for good, refusing every later Allocate with no transaction
  and no event; a request the application made left an unarmed transaction
  behind; and a refresh fired by a timer was dropped without a word, so
  the permission or binding quietly expired. Requests are now built before
  anything is armed. Behavior change: a challenge that cannot be re-issued
  under ends its transaction with an `Error` event instead of returning an
  error from `handle_read`, as every other transaction that ends on the
  response path is reported, and its credentials are not adopted. A
  timer-fired refresh that cannot be built is reported the same way and
  retried. Found while fixing the `TurnServerAgent` item; not in the
  review.
- **`IceAgent` could hang on a peer with an absurdly long ufrag.** A check
  request carries the peer's ufrag in USERNAME, and nothing bounds its
  length. One that leaves no room for the request made `begin_check()`
  file an unarmed transaction as an active check: nothing was sent, it
  never timed out, the pair stayed `InProgress` and the session hung
  instead of concluding `Failed`. Such a check now fails its pair. It
  takes a ufrag tens of kilobytes long, arriving through signaling. Same
  class as the `TurnClient` item, found by the same sweep.
- **A success response without XOR-MAPPED-ADDRESS was taken for an address
  of 0.0.0.0:0.** `IceAgent` learned a peer-reflexive local candidate at
  that default address and nominated through it (RFC 8445 §7.2.5.3.1 has
  the agent check the mapped address the response carries; with none,
  there is nothing to learn). The pair is now valid from the candidate
  the check was sent from, and `CheckEvent` gained a `has_mapped` field.
  The same shape in `StunClientTransaction` was a spec violation: RFC
  8489 §6.3.3 has the client check that XOR-MAPPED-ADDRESS is present.
  It reported `Success` with an empty address, which `CandidateGatherer`
  emitted as a server-reflexive candidate at 0.0.0.0:0. Behavior change:
  such a response now ends the transaction with an `Error` event. The
  STUN client part was not in the review; it is the sibling of the ICE
  one.
- **`IceAgent` accepted candidates after end-of-candidates.** RFC 8838
  §14 has an agent "MUST ignore any newly received candidates" once it
  has received an end-of-candidates indication, and §13 has it convey no
  more of its own. Both were accepted, paired and checked. Behavior
  change: after `local_candidates_done()`, or after ICE has concluded,
  `add_local_candidate()` now returns an error, since that is the
  application's own doing. After `remote_candidates_done()`, or after
  ICE has concluded, `add_remote_candidate()` is ignored rather than
  refused, so an application can pass on whatever signaling delivers.
  In the default configuration `Start()` marks both sides done, so
  nothing can be added after `Start()` without `trickle`; the README
  already described it that way. Peer-reflexive candidates learned from
  checks are unaffected, and `restart_ice()` reopens both sides.
- **An inbound check without PRIORITY from an unknown source taught a
  candidate of priority 0.** RFC 8445 §7.3.1.3 takes a learned candidate's
  priority from the request's PRIORITY attribute. A request without one,
  from a source that is not a remote candidate, is now answered with 400
  and teaches nothing, as libwebrtc does; from a known remote candidate
  it is still answered, since there is nothing to learn. `InboundCheck`
  gained a `has_priority` field, and `build_check_error_response()` is
  now public (`build_role_conflict_response()` calls it). The RFC binds
  the sender here (§7.2.2), so this is leniency on the receiver's side
  being removed, not a MUST.
- **A remote mDNS candidate lost its port when parsed.** A `.local`
  candidate carries its real port beside the obfuscated name (mDNS
  candidates draft §3.1.2.4). The parser kept the name but left the port
  at 0, so formatting the candidate back wrote port 0. The port is now
  kept in `address` and `base`; their IP part stays the all-zero sentinel
  until the application resolves the name, as before. One existing test
  asserted the whole address was a default-constructed sentinel; its
  assertions now say the IP part is all-zero and the port is the real
  one.
- **Generated mDNS names were not UUIDs.** The mDNS candidates draft
  (draft-ietf-mmusic-mdns-ice-candidates-03) §3.1.1 step 3 has the name be
  "a version 4 UUID as defined in [RFC4122], followed by '.local'."
  `generate_mdns_name()` produced 32 hex digits: no hyphens, and no version
  or variant bits. Both
  overloads now return a lowercase version 4 UUID string with `.local`.
  Behavior change for anything that matched the old shape: the name is
  42 characters, not 38. Whether a browser refuses the old shape was not
  tested. `has_mdns_suffix()`, which decides whether a received
  connection-address is an mDNS name, now also requires exactly one dot
  (§3.2.1 step 1): `printer.example.local` was taken for one and is now
  an ordinary candidate, which here means rejected as a non-literal. The
  UUID shape of a received name is still not checked; §3.2.2 leaves that
  to the agent doing the resolving, which is the application here. Three
  existing tests asserted the 32-digit shape and one the digits of a
  fixed provider; they now assert the UUID shape. Not in the review.
  Found while checking its citations. A comment on
  `parse_candidate_attribute()` said `raddr` was accepted unresolved; it
  never was, and the draft defines no such form (§3.1.2.2), so the
  comment is corrected and a test pins the rejection.

## [0.16.1] — 2026-12-06

### Added

- **A `tools` job in CI runs `tools/test_rfc_tool.py`** on every push. Its
  fixture tests need no network and no RFC cache. The check of every cached
  RFC's table against the headings of its body is skipped there, the cache
  being gitignored, so that part still only runs on a machine that has one.

### Fixed

- **Two statements about compilers were stale or unearned.** The header of
  `ci.yml` said the tree is clean under clang-format 18 and 20; it is
  checked under 18 and 21. The README's "GCC 13+ and Clang 17+" was
  exercised by nothing, CI building with GCC 15 and Clang 21. Both lower
  bounds were checked by hand on 2026-12-05 (Clang 17.0.6: the full tree
  with the examples, no warnings, every test passing that needs no external
  fixture; GCC 13.3: Ubuntu 24.04), and the README now says which compilers
  are checked where.

## [0.16.0] — 2026-12-05

### Changed

- **`ice/agent.hpp` is split by concern** (1,457 lines down to 647). The class
  keeps its public interface, its state and its small helpers; the definitions
  of its 26 larger private members move verbatim into four new headers under
  `ice/detail/` -- start, restart and pair admission; the client-side checks;
  consent freshness; the server-side inbound checks -- which `agent.hpp`
  includes after the class. Nothing a consumer sees changes:
  `#include "byoio/ice/agent.hpp"` is still all it takes.
- **`turn/client.hpp` is split by concern** (1,416 lines down to 701), the same
  way: `TurnClient`'s request builders, its response handling and its timers
  move verbatim into three new headers under `turn/detail/`, which `client.hpp`
  includes after the class.
- **`turn/server.hpp` is split by concern** (1,270 lines down to 669), the same
  way: `TurnServerAgent`'s request dispatch and method handlers, its relay event
  handlers, its timers and its response building move verbatim into four new
  headers under `turn/detail/`, which `server.hpp` includes after the class.
- **The three largest test files are split**: `tests/ice_agent_tests.cpp`
  (2,814 lines), `tests/turn_client_tests.cpp` (2,442) and
  `tests/turn_server_tests.cpp` (2,461) are each several translation units of
  the same executable now, 14 files of 223 to 835 lines, with the fixtures
  they share in `tests/ice_agent_support.hpp`,
  `tests/turn_client_support.hpp` and `tests/turn_server_support.hpp`. No
  case is added, dropped or edited, and none changes suite; the executables
  still pass 59, 66 and 82 cases. Two things are not what they were. The
  fixtures say `inline` and live in `namespace byoio::test` instead of
  anonymous namespaces -- the fake clocks stay one variable for every file,
  which an anonymous namespace in a header would not have kept. And
  doctest's default order sorts cases by file name, so the cases no longer
  run in the order they had as one file (each executable also passes under
  40 random orders).
- **`.clang-tidy`'s `HeaderFilterRegex` covers `tests/*.hpp`**. The job lints
  `tests/*.cpp`; without that the fixtures would have left its scope when
  they moved into headers.
- **Releases up to 0.13.0 moved to `CHANGELOG-archive.md`**, unchanged:
  648 lines, leaving `CHANGELOG.md` with 0.14.0 and later.

### Fixed

- **`tools/rfc_tool.py toc` printed nothing for RFC 8489 and RFC 8656.** It
  recognized one table-of-contents layout, the `. . . . 40` leaders of RFC
  7675, 7983 and 8445; RFC 8489 runs its dots together and RFC 8656 prints
  bare entries. The table is now read as the block between its heading and
  the first section of the body. That also recovers entries the old pattern
  missed in the three RFCs where it did work: a title too long for its
  leaders (two in RFC 7983), the first line of a wrapped entry (two in RFC
  8445). An RFC with no table, or an empty one, is reported with exit 1
  instead of silence. `tools/test_rfc_tool.py` covers each layout and,
  where the cache exists, checks every cached RFC's table against the
  headings of its body; it is not run in CI, which has no cache.

## [0.15.3] — 2026-12-05

### Fixed

- **The constant-time gate missed two shapes of a short-circuiting compare.**
  `tools/check_constant_time.sh` (now `tools/check_constant_time.py`)
  rejected only a conditional jump that followed a compare with a memory
  operand. A call to `memcmp`/`bcmp` has no such instruction, and neither
  does a compare of two registers that hold loaded bytes. This surfaced on
  the first hosted run of the `constant-time compare` job (2026-12-05; the
  job had been registered in v0.14.1 while the Actions quota was exhausted):
  the runner image is Ubuntu 26.04, whose libstdc++ 15 turns `std::equal`
  into a call to `memcmp`, and the gate passed it. The library code was
  never at fault -- the real fold passed on both toolchains -- and is
  unchanged; what failed was the gate's ability to notice a regression. On
  the same run the `msvc` job (first since v0.13.0) and the `thread
  sanitizer` job (first ever) passed, so all 13 jobs have now executed on
  a hosted runner.

### Changed

- **The gate is a taint analysis of the disassembly.** It tracks every
  value read from the compared buffers through registers, stack slots,
  vector registers and EFLAGS, and rejects any conditional or indirect
  jump, or `cmov`, whose condition derives from one. Any call is a
  violation (control flow the gate cannot inspect), except a call to
  `fixed_time_equal` itself, which it follows into the section the
  compiler put it -- so unoptimized (-O0) and size-optimized (-Os, -Oz)
  builds are analyzed for real instead of passing without looking, as they
  did before. The probe covers the run-time-length loop and the two MAC
  lengths the library compares (20 and 32 bytes). A `FAIL` names the
  offending instruction and the load the data came from; anything the
  parser cannot read fails the gate instead of counting as clean.

### Added

- **`tools/test_constant_time_gate.py`**: the analyzer's own tests --
  short functions written directly in disassembly, one per path the
  compared bytes can take to a branch and per shape that must not be
  flagged, plus an end-to-end run of the real header and every mutation
  with the installed compiler.
- **`tools/mutation_test_constant_time_gate.py`**: mutation-tests those
  tests. It breaks the analyzer one rule at a time -- 41 mutants, several
  of them bugs the analyzer had while it was written -- and requires a test
  to notice each. It found three rules that no test could fail, and --
  after a later change to the analyzer -- three mutants that no longer
  applied, or no longer changed anything. CI runs it; it needs no compiler
  and finishes in under a second.
- **`tools/constant_time_negative_control.sh`**, and three more mutations in
  `tools/mutate_constant_time.py` (`memcmp`, `early-exit`, `block-fold`).
  The CI negative control now requires the gate to report a *violation*
  for every mutation; "could not analyze" does not count as detection.
  Pointed at the previous gate, it fails on both toolchains.
- **The gate covers AVX2 and AVX-512.** The first run of the new control on
  the runner found the hosted image's g++ emitting AVX2 with no `-march`
  flag, and an operand spelling the gate could not read: objdump appends
  `# <address>` to a rip-relative operand. The parser now reads that, and
  AVX-512 write masks (`{%k1}`, `{z}`), embedded broadcasts (`{1to8}`) and
  the instructions that set EFLAGS there (`kortest`, `ptest`); a merge
  mask keeps part of the old destination, a zeroing mask does not. CI no
  longer relies on the runner's compiler default: it passes
  `-march=x86-64-v3` and `-march=skylake-avx512` to both the gate and the
  control. The real helper passes for baseline x86-64, v2, v3 and AVX-512
  on both toolchains above, at every level; the control prints each
  compiler's version and default `-march`.

## [0.15.2] — 2026-11-29

### Fixed

- **Documentation only.** A comment block in `.github/workflows/ci.yml`
  describing the clang-tidy job had been stranded above the ThreadSanitizer
  job (inserted between the comment and its job when `tsan` was added in
  v0.15.1). It is back above `clang-tidy`. No job definition changed: all
  eight parsed jobs are identical before and after.

### Changed

- **Documentation only.** The top-level `README.md` now states that every
  `CryptoProvider` method must be `const` (required since v0.15.0) in the
  feature list, the module table, and the `-DBYOIO_CRYPTO=none`
  "bring your own provider" instruction, with the migration note for a
  provider written against an earlier release. The requirement was
  previously documented only in `include/byoio/crypto/README.md` and this
  changelog. The feature list and module table also gain `random_bytes`
  (added in v0.14.0), which they still omitted.

## [0.15.1] — 2026-11-29

### Changed

- **CI runs a ThreadSanitizer job.** A new `thread sanitizer` job builds the
  whole test suite with `-fsanitize=thread` (clang, its own build
  directory) and runs every suite under `TSAN_OPTIONS=halt_on_error=1`.
  The existing sanitizer jobs use AddressSanitizer + UndefinedBehaviorSanitizer,
  which cannot see data races -- the `NullCrypto::random_bytes` race fixed in
  v0.14.1 would have been invisible to them. Verified both ways with the job's
  own scripts: the clean tree passes 25/25 with zero reports; with the race
  deliberately reintroduced the job fails (`byoio_crypto_tests` fails, one
  race reported).
- **The constant-time gate now also checks g++.** The `constant-time compare`
  job runs `tools/check_constant_time.sh` with g++ at `-O2` and `-O3` in
  addition to clang, and its negative control now runs for every
  compiler/level pair (a `std::equal` body must make the gate fail on each)
  rather than on clang alone.

### Removed

- The four per-suite `StubCrypto` test doubles (`stun_client`, `stun_server`,
  `turn_client`, `turn_server` tests) were byte-for-byte identical to
  `byoio::crypto::NullCrypto` apart from namespace spelling. They are gone;
  the suites use `NullCrypto` directly. The duplication was why the v0.14.1
  race fix had to be applied five times.

## [0.15.0] — 2026-11-29

### Changed (breaking while 0.x)

- **`CryptoProvider` now requires every method to be `const`.** The
  concept is spelled `requires(const C& c, ...)`, so `hmac_sha1`,
  `hmac_sha256`, `sha256`, `md5`, `crc32` and `random_bytes` must all be
  declared `const`. A provider with a non-`const` method fails
  `static_assert(CryptoProvider<...>)` and no longer compiles. Crypto is a
  pure computation, so nothing needs to mutate the provider; before this
  change the concept accepted such a provider but most of the library
  already took the provider by `const CP&`, so it compiled only until it
  reached a function that needed `const`. To migrate, add `const` to each
  method; if the provider must mutate internally, keep that state in a
  `mutable` / atomic member.
- **`byoio::stun::ServerNonces` takes the provider by `const CP&`** in its
  constructor, `issue()` and `valid()` (previously `CP&`). This is the
  other side of the same change: a `const` provider instance can now
  construct and drive a `ServerNonces`. Existing callers passing a
  non-const provider bind to the `const&` and need no change.

## [0.14.1] — 2026-11-29

### Fixed

- **`NullCrypto::random_bytes` had a data race.** Its shared id counter was
  a plain `static std::uint64_t` incremented with `++`, yet the library
  documents that machines may run on separate threads. Under
  ThreadSanitizer, 8 threads drawing 20 000 ids each produced only ~48 000
  distinct values out of 160 000 -- lost updates made the "unique" id
  collide, the exact failure the counter exists to prevent. It is now
  `std::atomic<std::uint64_t>` with relaxed ordering (only uniqueness is
  required, never ordering); the four per-suite test stubs use the same
  counter and were fixed the same way. A regression test in
  `tests/crypto_tests.cpp` asserts uniqueness across 8 threads and fails
  on the old code without needing ThreadSanitizer.
- **The server nonce secret is one 32-byte draw from the provider**, the
  HMAC-SHA256 key size. It was previously assembled from two 12-byte
  transaction IDs. No behavioural change (the secret is never serialized).

### Changed

- **CI runs the constant-time gate.** A new `constant-time compare` job runs
  `tools/check_constant_time.sh` at `-O2` and `-O3`, and also runs the
  gate's NEGATIVE control: it mutates a copy of `fixed_time_equal` back to
  `std::equal` (via the new `tools/mutate_constant_time.py`) and requires
  the gate to FAIL on it, so a gate that stops detecting cannot pass
  vacuously. The job's scripts were executed locally, verbatim from the
  workflow, since hosted CI is currently unavailable.

## [0.14.0] — 2026-11-29

### Security

- **All security-relevant randomness now comes from the `CryptoProvider`.**
  STUN/TURN transaction IDs, ICE tiebreakers, mDNS obfuscation names and
  server nonce secrets are drawn from a new `CryptoProvider::random_bytes`
  (`RAND_bytes` in `OpenSSLCrypto`). They previously came from
  `std::random_device`, which the C++ standard only requires to be a
  uniformly-distributed generator, not a cryptographic one -- and the mDNS
  name generator seeded a `std::mt19937_64`, whose state is recoverable
  from its output, so one observed name would have predicted later ones.
  RFC 8489 §5 requires transaction IDs to be cryptographically random and
  RFC 8445 §16.1 makes an unpredictable tiebreaker load-bearing (it decides
  the role in a glare). The provider-free generators have been **removed**
  so that no insecure default remains to be called by accident. The
  routing is verified by tests using a provider that records what it was
  asked to draw (and shown to fail when a site bypasses the provider).

### Changed (breaking while 0.x)

- **`CryptoProvider` gained a required method.** A provider must now
  define `void random_bytes(byoio::core::MutByteSpan) const`, which fills
  every byte or throws. A custom provider written against an earlier
  release fails the `static_assert(CryptoProvider<...>)` with a compile
  error until it adds this method. This is deliberate: the alternative is a
  provider that silently cannot supply secure randomness. What to add:

  ```cpp
  void random_bytes(byoio::core::MutByteSpan out) const {
      if (!out.empty()) {
          if (RAND_bytes(reinterpret_cast<unsigned char*>(out.data()),
                         static_cast<int>(out.size())) != 1)
              throw std::runtime_error("random_bytes failed");
      }
  }
  ```

  Never let it return a partly filled buffer or fall back to a weaker
  source. `NullCrypto` uses a deterministic shared counter (not zeros:
  identical transaction IDs collide in the id-keyed pending and retransmission
  caches -- measured as 51 of 66 TURN client tests failing).
- **Removed `byoio::stun::random_txn_id()` (no arguments).** Use
  `random_txn_id(crypto)`, passing the machine's `CryptoProvider`.
- **Removed `byoio::ice::generate_mdns_name()` (no arguments).** Use
  `generate_mdns_name(crypto)`. The seedable `generate_mdns_name(RNG&)`
  overload is kept for tests and is now constrained to
  `std::uniform_random_bit_generator` so it cannot capture a provider
  argument.
- **`byoio::stun::ServerNonces` is no longer default-constructible.** Its
  constructor takes the provider (`explicit ServerNonces(CP&)`) because the
  HMAC secret that makes nonces unforgeable is drawn from it. In
  `StunServerAgent` and `TurnServerAgent` the `crypto_` member now precedes
  `nonces_` (members initialize in declaration order).
- `CandidateGatherer` holds a `CP` member (for mDNS names), and `IceAgent`
  exposes it as `const CP& crypto() const`.
- `tests/ice_mdns_tests.cpp`: the test of the removed no-argument overload
  was replaced by three tests of the provider overload. This is a behavior
  change in what the suite covers, not a silent weakening.

- **MESSAGE-INTEGRITY and MESSAGE-INTEGRITY-SHA256 are compared in constant
  time.** `verify_message_integrity` and `verify_message_integrity_sha256`
  compared the recomputed MAC with `std::equal`, which stops at the first
  differing byte -- a timing oracle on a value an attacker chooses guesses
  for. Both now use a new `byoio::stun::fixed_time_equal` (an XOR-fold
  that branches only on the public length); the nonce validator's
  hand-rolled constant-time compare was folded onto the same helper. The
  property is one of the optimized machine code, not the source, so it
  cannot be unit-tested: it is checked by the new
  `tools/check_constant_time.sh`, which disassembles the helper and rejects
  any conditional branch keyed on loaded data. Verified green for clang and
  gcc at `-O0`..`-Os`, and verified to FAIL when the helper body is
  reverted to `std::equal` (at `-O1` and above on both compilers).
  Real-interop confirmation against coturn and libnice.

### Added

- `SECURITY.md`: vulnerability reporting policy, supported-versions table,
  in-scope / out-of-scope definition, and hardening notes for integrators.
- `.github/dependabot.yml`: monthly version updates for the GitHub Actions
  used by CI. (The vendored doctest header cannot be tracked by Dependabot
  -- there is no `vendored` ecosystem; its README documents the manual
  bump, which must re-verify the header's SHA-256.)
- "API stability" statement at the top of this file: there is no stable API
  while the version is `0.x`; pin an exact tag.

### Changed

- Documentation: `AGENTS.md` and `CONTRIBUTING.md` gain two verification
  rules learned from the last review rounds -- a regression test must
  assert the observable its comment names (never a discarded poll or a bare
  "Completed", and it must be seen to fail before it is trusted), and
  properties of the optimized machine code must be gated mechanically
  rather than covered by a behavioral test. CONTRIBUTING's PR checklist is
  renumbered (three items shared two numbers).

### Fixed

- **Installed-permission timeout coverage** (test-only, follow-up): the
  cross-entry timeout sub-case first installs permission B successfully
  (the give-up retry re-arm path only fires for an existing map entry)
  and REQUIREs B's eventual PermissionError before asserting retry
  silence — the prior variant never installed B, so it could not
  exercise the claimed re-arm property. The kind-wide eligibility
  mutation now fails both sub-cases.
- **ICE timer-first fixture fidelity** (test-only): the adverse-ordering
  responder test now routes each outbound datagram by its DESTINATION
  with the inbound source set to the sender's local address — the
  destination-as-source shortcut let the fixture complete after Bob
  learned his own address as a peer-reflexive remote. Events are
  accumulated instead of discarded per iteration, and the test asserts
  reciprocal nominated endpoints (Bob's remote is Alice's address and
  vice versa). The destination-as-source mutation fails it.
- **Cross-entry permission test correlation** (test-only): B's success is
  delivered against the REISSUED transaction id (the 438 retired the
  original — answering it was ignored, so the claimed success coverage
  was vacuous) and PermissionOk is REQUIRED; a separate unanswered-
  reissue timeout sub-case keeps the give-up coverage. The retired-id
  mutation now fails the REQUIRE.


## Earlier releases

0.13.0 and everything before it are in
[`CHANGELOG-archive.md`](CHANGELOG-archive.md), moved there unchanged.
