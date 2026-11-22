# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/), with the pre-1.0 caveat that
**minor versions are the compatibility boundary** (see README's "Using this
as a dependency").

## [Unreleased]

_Nothing yet._

## [0.6.0] — 2026-11-22

_Nothing yet._

## [0.5.0] — 2026-11-21

### Added

- `byoio::ice::RelayBridge` (relay_bridge.hpp): the reusable sans-IO
  translation between an IceAgent and the TurnClient behind one of its
  relay candidates — relay-local agent outbounds become SendTo (or
  ChannelData via `bind_channel`), others pass through for direct
  sendto(), and DataFromPeer becomes an agent inbound datagram. This
  was previously "reconstruct the RelayPeer pattern from the netsim
  test yourself".
- Stateful fuzz target (`stun_client_stateful_fuzz`): one long-lived
  StunClientTransaction driven by arbitrary datagrams and timer jumps,
  exercising the shared response validator and retransmission machinery
  on hostile bytes end-to-end, beyond the decoder-only fuzzers.
- CI: a coturn interop job builds the Boost.Asio TCP/TLS stream tests
  against a real provisioned coturn (`BYOIO_BUILD_ASIO_TESTS=ON`), so
  the interop suites can no longer silently skip.

### Fixed

- The security-attribute append helpers (`add_message_integrity`,
  `add_message_integrity_sha256`, `add_fingerprint`) refuse to exceed the
  16-bit message length instead of appending and clamping — a 65,520-byte
  body previously "signed successfully" with a wire length that had wrapped
  to 0. Also fixes `encode_frame`'s own capacity check, which bounded
  header+body (capping the body at 65515 instead of 65535).
- A timed-out Allocate returns `TurnClient` to Idle for reuse (the 437 and
  error-response paths already did; the timeout path emitted Error but
  stayed Allocating, wedging every subsequent Allocate).
- `StunServerAgent` and `TurnServerAgent` accept an optional `TimePoint*`
  at construction (per-instance clocks; the process-wide statics are now
  `default_now()` — breaking for direct callers). Generic adapters
  following the documented push/poll contract get correct deadlines and
  nonce validation without externally mutating a static; concurrent
  servers no longer share one mutable clock.
- RFC 8656 §11.3: peer-to-client relaying (datagrams and ICMP) is gated by
  the permission set *before* channel selection — a channel outlives its
  permission (600s vs 300s), and the old channel-first order kept
  forwarding peer traffic for 300s after authorization expired.
  Client-to-peer ChannelData is deliberately unchanged (§12 governs that
  direction).
- TURN allocation quota in anonymous mode (no credential policy) uses one
  shared bucket instead of the request's unverified USERNAME — varying the
  attribute minted fresh buckets and bypassed the limit. A global
  allocation limit (default 10000, `set_global_allocation_limit`) backs
  the per-username quota as defense in depth.
- TURN relay-bind callbacks carry an operation token (copied from the
  `AllocateRelaySocket` action into `RelaySocketBound`/`RelaySocketError`;
  0 = legacy untokenized). A late callback for an expired allocate is
  rejected and its socket freed instead of completing — or 508-failing —
  the successor request on the same 5-tuple.
- RFC 8445 §7.3.1.4: a triggered check that replaces an in-flight one now
  *retires* the old transaction instead of discarding it -- retransmissions
  cease, but its response is accepted until timeout. Discarding made
  repeated triggers on slow (relay-routed) paths drop every in-flight
  response and livelock the pair; the TURN-rescue netsim scenario no
  longer needs its 1s pacing workaround and runs at the default 50ms ta.
  A retired nomination's success completes the nomination (attributed via
  the transaction's own USE-CANDIDATE flag).
- CandidateGatherer routes inbound datagrams to *every* machine matching
  the (interface, server) pair and lets transaction-id correlation decide
  ownership: STUN and TURN on one shared endpoint (coturn-style :3478)
  previously starved TURN, whose responses were swallowed by the STUN
  transaction's first-match routing.
- CandidateGatherer::cancel() flushes queued candidates, requests and
  datagrams -- cancellation is terminal, nothing stays observable.
- RFC 8445 §7.2.5.3.4 (correcting behavior shipped since v0.2.0): a failed
  nomination is terminal — the pair leaves the valid list, is set Failed,
  and the checklist is latched Failed, in both roles (a nomination the
  agent sent, and a check the peer's USE-CANDIDATE triggered). The
  previous keep-valid/retry-next-pair semantics contradicted the RFC, and
  could leave negotiation running forever against a peer that vanished
  between the successful check and the nomination.
- RFC 7675 §5.2: an authenticated 403 Forbidden response to a consent
  check revokes consent immediately (ConsentLost is emitted at once);
  spoofed/unverifiable 403s are discarded by response validation and
  revoke nothing.
- `IceAgent::close()` is terminal: commands are rejected and reads,
  timeouts and events are ignored afterwards (previously a later timer
  drive could resume scheduling checks and emit traffic).

## [0.4.0] — 2026-11-21

### Fixed

- RFC 8656 §12 rebinding quarantine: after a channel binding expires, the
  client rejects for five minutes any attempt to bind that channel number
  to a different peer (or that peer to a different number); re-binding the
  exact same pair remains a plain refresh.
- `prune_pairs()` keeps same-base/same-remote pairs of *different*
  components distinct (RTP/RTCP): the redundancy key omitted the component
  and collapsed a component's pair away, which would leave the second
  component checkless for hand-built checklists.
- `IceAgent::bounded_pairs()` is now literally `form_pairs()` →
  `prune_pairs()` → the new exported `cap_pairs()` — one §6.1.2 pipeline
  instead of a private reimplementation that had already drifted from the
  exported one.

### Changed

- Per-instance clocks: `StunClientTransaction`, `TurnClient`,
  `CheckClientTransaction` and `CandidateGatherer` accept an optional
  `TimePoint*` clock at construction; `IceAgent` and `CandidateGatherer`
  feed their own clock to every machine they create, so two agents (or an
  agent next to a gatherer) no longer share one process-wide mutable
  static — that was a data race with concurrent agents on two threads.
  The old statics remain as `default_now()` for standalone/test use.
  Breaking for code that called the statics `now()` directly.

## [0.3.0] — 2026-11-21

### Fixed

- Server request processing order per RFC 8489 §6.3: the unknown-attribute
  (420) scan now runs *after* authentication in both `StunServerAgent` and
  `TurnServerAgent`, so an unsigned request carrying unknown attributes is
  challenged with 401 instead of getting a free 420 oracle.
- DONT-FRAGMENT is enforced (RFC 8656 §7.2 step 4 / §11.2): a server that
  cannot send DF UDP (the default — a plain `sendto()` adapter cannot)
  rejects a DONT-FRAGMENT Allocate with 420 and silently discards DF Send
  indications; opt in via `set_df_supported(true)`, after which
  `ServerAction::SendToPeer` carries the `df` flag for the adapter.
- ERROR-CODE values are range-validated (RFC 8489 §14.8: class 3–6, number
  0–99 on decode; 300–699 on encode) instead of decoding non-canonical codes.
- `TurnClient` validates channel numbers locally (0x4000–0x4FFF) before
  sending a ChannelBind, and discards a Data indication without
  XOR-PEER-ADDRESS instead of delivering it with a fabricated 0.0.0.0:0 peer.
- `CandidateGatherer` no longer signals a server-reflexive candidate equal
  to its base (the no-NAT case) — redundant with the host candidate per
  RFC 8445 §5.1.3.
- `StunServerAgent::send_response` signs exactly once (a duplicated USERNAME
  attribute used to append two MESSAGE-INTEGRITY attributes) and propagates
  signing failures instead of sending an unsigned response.

### Changed

- `Writer::buffer()` is ref-qualified: `std::move(w).buffer()` now moves
  (it previously *copied*, charging every message encode and integrity
  append a full buffer copy). `pad_to(0)` is a no-op instead of a
  modulo-by-zero.

### Performance

- `OpenSSLCrypto` fetches the OpenSSL HMAC method once per process instead
  of once per MAC call, and clears the OpenSSL error queue around digest
  operations so a caught exception cannot pollute the thread's next error
  diagnostic.

### Removed

- Internal duplication: `permission_key()` now lives in `turn/codec.hpp`
  (shared by client and server); `TurnServerAgent`'s indication transaction
  ids are random per RFC 8489 §6.2.2 instead of a predictable sequence.

## [0.2.0] — 2026-11-16

Protocol-correctness release; full details in the `v0.2.0` tag message.

### Added

- One shared client-side response-validation pipeline (`stun/validate.hpp`)
  used by `StunClientTransaction`, `TurnClient` and ICE
  `CheckClientTransaction`; all three now report the RFC 8489 §9.2.5
  integrity-violation outcome at terminal timeout, and long-term clients
  discard unsigned Success responses.
- IPv6 scope-id is preserved through the sockaddr conversions (link-local
  candidates round-trip correctly); `from_sockaddr` rejects unknown
  families.
- TURN allocation quota is per username (RFC 8656 §7.2); pending allocates
  expire with 508 instead of 437-locking the 5-tuple; CreatePermission
  installs a permission for every XOR-PEER-ADDRESS.
- ICE: role-switch-to-Controlling nominates already-valid pairs (glare
  repair can no longer deadlock); failed nominations keep validity and move
  to the next valid pair; per-foundation unfreezing per §6.1.4.2; random
  tiebreaker default per §16.1.

### Changed (breaking)

- `stun::encode`, `turn::encode` and `encode_channel_data` return
  `result<Bytes, Error>` — attribute values / message bodies / ChannelData
  over 65535 bytes fail instead of silently truncating a 16-bit length
  field.
- `TurnServerAgent::send_response`/`finish_response` are `result`-returning.
- `NatBox::permits()` takes the clock and refuses expired mappings.
- Nonces are base64url-encoded (102 chars) to fit RFC 8489 §14.10's
  <128-character budget; servers echo FINGERPRINT and clients verify it
  where the RFCs require.

### Fixed

- netsim: address pools exhaust instead of wrapping; topology cycles are
  rejected at construction; wildcard-host `bind()` keeps its port;
  `permits()` honors mapping expiry. blocking-UDP `sendto`/`wait_readable`
  survive `EINTR`; over-24.8-day poll waits clamp instead of going negative.
- CI replaced the never-working autotools template with a gcc/clang matrix
  (base, sanitizers, examples, fuzz smoke), coverage, clang-format
  enforcement and an MSVC job.

## [0.1.0] — 2026-11-15

Initial tagged release: sans-IO STUN (RFC 8489), TURN (RFC 8656) and ICE
(RFC 8445) for C++20, with the netsim NAT-traversal test fabric, libFuzzer
targets, CMake install + pkg-config packaging, and CI. See the `v0.1.0` tag
message and `docs/conformance.md` for the per-feature status.
