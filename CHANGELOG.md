# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/), with the pre-1.0 caveat that
**minor versions are the compatibility boundary** (see README's "Using this
as a dependency").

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

## [0.13.0] — 2026-11-22

### Fixed

- **Empty-checklist behavior is order-independent**: `maybe_conclude()`
  applies the same peer-reflexive-waiting policy as Start — an EMPTY
  checklist never latches terminal failure (failure requires a non-empty
  exhausted checklist). A responder whose own advertised pacing deadline
  fires before the peer's first check arrives used to latch Failed and
  never complete (pure event-ordering dependence); both orderings now
  complete (tested). The empty-checklist pacing deadline is kept and its
  purpose documented (it wakes the adapter to dispatch the triggered
  check once an inbound request teaches a pair). The trickle
  end-of-candidates-with-nothing-paired expectation changed accordingly:
  empty stays Running and the application owns any hard deadline —
  a deliberate behavior change, replacement coverage included.
- **Each Delete revokes all earlier resume authorizations**: resume
  stamps are zeroed when a Delete begins, so a request resumed after a
  previous Delete but still pending across this one cannot re-enable
  maintenance after this Delete fails without a fresh application
  resume (tested with the 438-reissue construction; mutation red).
- **Resume authorization is per entry, not per kind**: permission and
  channel resume markers are keyed by peer address / channel number.
  Permission A's explicit resume no longer re-enables permission B's old
  pending outcome (cross-entry test asserts B's requests stay silent by
  XOR-PEER-ADDRESS; mutation red). An accepted ChannelBind stamps both
  its channel entry and its peer's permission (§12.2 installs it) —
  documented.
- **The 487 reachability gate asserts causal repair**: the counter now
  requires the agent's observed role to differ from the role recorded
  at 487 delivery (in addition to pre-completion, same-generation and
  different-transaction conditions), and the marker is cleared when the
  original transaction is answered instead. The reviewer's
  withheld-delivery control (marker set, no delivery) fails the gate;
  the loose different-txn form is shown insufficient alongside.

## [0.12.0] — 2026-11-22

### Fixed

- **Resource-local resume is outcome-correlated**: maintenance
  eligibility is tracked per resource against a Delete-generation
  counter — each accepted explicit resume stamps its own resource, and a
  pending success or timeout may only re-arm maintenance for a request
  that was armed after the last Delete or under that resource's explicit
  resume. One resource's resume can no longer re-enable an unrelated
  old pending outcome (kept alive past the Delete by a challenge
  reissue); both directions (permission↔allocation) tested with the
  438-reissue construction and red-proven against global-boolean
  semantics.
- **Start concludes every finalized path**: the unified tail conclusion
  no longer requires accepted pre-Start nominations — an insufficient
  non-empty checklist (the ordinary capped two-component both-lite flow
  with no pre-Start USE-CANDIDATE) emits its terminal `Failed` at Start.
  An empty checklist deliberately stays Running: peer-reflexive remotes
  can still be learned from inbound checks (asserted by a test that
  completes such a session).
- **The 487 reachability gate counts transaction-specific pre-completion
  repair**: the counter fires only when a 487 delivered to an ordinary
  (pre-completion) check is followed by the agent dispatching a
  replacement request with a different transaction id in the same
  generation. The previous marker counted post-completion consent
  traffic (the reviewer's trace showed the corpus's only "repair" was
  exactly that false positive); the seed set gained a bootstrap-487
  seed (the peer answers one conflict per session cooperatively), and
  both negatives — 487s withheld, and 487s delivered only
  post-completion — fail the gate.
- **Long-grant expiry test boundaries**: absolute-time assertions — live
  at t=601 (past the stale 600 deadline where the old code closed) and
  closed by t=1010 — with each direction independently sensitive to the
  expiry-update mutation; the inaccurate "Delete fails at t=11" comment
  corrected.

## [0.11.0] — 2026-11-22

### Fixed

- **Suspended Refresh success still updates allocation expiry**: expiry
  bookkeeping is now separated from maintenance scheduling — a sibling
  Refresh's grant extends the allocation's truthful deadline even while
  maintenance is suspended (the v0.10.0 latch had left the stale
  pre-Delete expiry, closing a live allocation early on short grants or
  staying Allocated past the real deadline on long ones). Tests cover
  both grant directions past the original deadline.
- **Rejected commands no longer resume maintenance**: the suspension
  latch clears only after an application command is *accepted* — a
  rejected Allocate/Refresh/CreatePermission/ChannelBind (wrong state,
  invalid arguments) changes no policy. Negative test: a rejected
  Allocate during Delete leaves the latch intact.
- **Lite Start concludes loudly**: `start()` finalizes `started_` and the
  end-of-candidates flags *before* running conclusion, so an
  intrinsically insufficient restored checklist (capped two-component
  lite session) emits a terminal `Failed` event at Start instead of
  exposing a silent Failed state with no event and — for a lite agent,
  which has no pacing timer — no later drive to conclude.
- **The 487 reachability gate counts repair processing**: the counter
  increments when a delivered 487 is followed by the agent dispatching a
  replacement request, not when a response is generated — withholding
  every 487 now fails the gate (the v0.10.0 review's control passed it).

### Changed

- **Documented resource-local resume semantics**: after a failed Delete,
  an accepted explicit command restores *its own* resource's maintenance
  only; still-live subordinates keep their cleared refresh timers until
  each gets its own explicit command. Contract documented on the latch
  and exercised by a resource-local resume test (allocation refresh
  resumes, permission maintenance stays suspended until explicitly
  re-issued).

## [0.10.0] — 2026-11-22

### Fixed

- **Nomination identity is component-aware**: the pre-Start
  protection/restoration key now carries the component (matching the
  checklist's own redundancy key), so two components sharing a local
  base and remote address can no longer have one component's nomination
  protect or restore the other's pair; the pair cap is enforced outright
  when every retained pair is protected (the newcomer is dropped, never
  an overflow).
- **Admission protects pending nominations**: `admit_pair()` refuses to
  replace a slot holding a deferred nomination (a higher-priority
  inbound pair used to evict it and silently erase the pending
  nomination before Start could snapshot the identity); with no
  evictable slot the newcomer is rejected — bounded, never a loss.
- **Delete maintenance suspension is a latch**: a `maintenance_suspended_`
  flag set by Delete is honored at every re-arm site (sibling
  Refresh/CreatePermission/ChannelBind successes, give-up retries), so
  requests straddling the Delete can no longer restart automatic
  maintenance for an allocation the application asked to close. Resource
  expiry timestamps stay truthful; outcomes are still reported. Resumed
  only by an application-issued Allocate/Refresh/CreatePermission/
  ChannelBind.
- **Consent reachability is current-generation-aware**: the ICE seed
  gate's counter resets on restart and counts only requests answered
  while the current generation is Completed; the bootstrap's consent
  drive runs after the feedback loop completes the connectivity check.
  The reviewer's false-positive scenario (restart + bootstrap with
  consent disabled) now counts zero; the corpus coupling (post-completion
  487 traffic rides consent requests) is documented in the gate.
- Documentation: the `peer_is_lite` knob comment describes dual-role
  single-pair behavior and the both-peers requirement;
  `terminal_recover`'s comment matches the transaction-owned code; a
  cap-test comment no longer overstates its coverage.

### Added

- Self-audit follow-up closing the v0.11.0 review's action-clause gaps:
  the TIMEOUT outcome of a cross-resource resume (an installed
  permission's reissued refresh giving up after another resource's
  explicit resume — its retry re-arm stays refused; mutation red), and
  the empty-lite-checklist contract (Running, no events, no wake-up,
  non-trickle and pre-Start-end-of-candidates trickle variants).
- Client-originated ChannelData on an expired channel binding is dropped
  (isolated: permission and allocation live), completing the
  direction-specific §11.3/§12 expiry coverage alongside the peer-side
  fallback test.

## [0.9.0] — 2026-11-22

### Fixed

- **Both-lite single-pair completion on both roles**: with one pair per
  component the §6.2 selection is identical for either role (nothing to
  reconcile; §8.2's exchange applies to the multiple-pair case), so the
  Controlled endpoint completes again — the v0.8.0 Controlling-only gate
  had left it Running forever, and a shipped test asserted that
  regression. Multi-pair completion remains Controlling-only and
  conformance-partial, now accurately documented.
- **Pair-cap victim ordering**: a protected nomination now displaces the
  *lowest*-priority unprotected pair (the descending-sorted list is
  scanned from the back; the v0.8.0 forward scan evicted the best
  unprotected route), and deferred (full-agent pending) pre-Start
  nominations receive the same cap protection as accepted ones.
- **Refresh-success/Delete ownership**: only the Delete transaction's own
  success (a Refresh with LIFETIME=0) closes the allocation — an ordinary
  Refresh already pending when the Delete started reported
  `AllocationClosed` and `cancel_all()` discarded the real Delete.
- **Delete suspends maintenance**: beginning a Delete clears the
  allocation-refresh and permission/channel refresh timers; a failed
  Delete no longer silently resumes extending an allocation the caller
  asked to close (the original 540 s refresh deadline used to fire
  afterwards). Expiry timers stay armed; the application may re-issue.
- **Clock sweep completed**: the remaining unsynchronized inputs — writes
  in turn_echo/turn_coturn_test, the relay-bound event in turn_echo, the
  ICE examples (ice_echo, ice_nice_interop_test now use the composite
  `set_now` APIs), and the netsim harnesses' initial commands — are
  stamped before use; the README's claim of automatic gatherer child
  re-stamping (removed code) is gone.
- **Clock-contract test now guards the clock**: the delayed response is a
  401 challenge that re-arms the transaction, and an idle gap precedes
  the initial arming — with every explicit `set_now` removed the test
  fails (verified), where the previous terminal-Success leg passed
  clockless.
- **CI failure diagnostics**: the coturn gate's capture is errexit-safe
  (`|| status=$?`; the runner's inherited `bash -e` used to exit before
  printing any ctest output) — negative-tested under `bash -e`: failure
  output preserved, exit status propagated, green path 0.
- **Reachability gates tightened**: the TURN gate separately asserts
  use-time retirement (`use_time_retirement_count()`; a sweep-only seed
  corpus fails it — verified), and the ICE gate asserts role-conflict
  (487) repair traffic (mutation red-proven). The clock-only seed set was
  corrected (a parity-byte error made the "clock-only" jumps sweep).
- **`give_up_estimate()` matches RetxState's actual schedule** (geometric
  sum + final wait; min with a configured wall cap) instead of
  overcounting an extra interval.

### Added

- Self-review follow-ups closing the v0.8.0 review's action-clause test
  gaps: multi-component and default-cap pair-capping coverage (each
  component's best unprotected pair provably survives a protected
  displacement), a consent-reachability assertion in the ICE seed gate
  (the bootstrap seed now drives past the consent interval; two
  negative controls), and default-policy maintenance-retry tests for
  the allocation and the channel binding alongside the permission one.
- Isolated expiry tests for the TURN permission (Send dropped while
  client ChannelData still forwards, §12's direction-specific rules) and
  channel binding (peer reply falls back to a Data indication, asserted
  by framing) with the allocation and the other subordinate live.

### Documentation

- README fuzz-run counts corrected (7 + 2 reachability); the blocking
  driver's clock-concept comment describes the v0.6+ instance-clock
  model instead of the removed static clock; an agent-test comment no
  longer cites lite semantics in a full-agent glare setup.

## [0.8.0] — 2026-11-22

### Added

- `IceAgent::set_now(t)` and `CandidateGatherer::set_now(t)`: the composite
  machines now follow the same clock contract as the plain STUN/TURN
  machines — one call stamps the composite and propagates to every embedded
  transaction, never dispatching. The gatherer's hidden real-clock read on
  interface supply is gone, so virtual-time operation works end to end.
- Deterministic seed-reachability checks (`seed_reachability_turn/ice`)
  next to the crash-smoke fuzz gates: they replay the committed seeds in
  sorted order and assert observable-effect counters (authenticated
  allocations, relayed data, use-time retirement, nomination/completion),
  so a do-nothing fuzz target can no longer pass as "coverage". Both were
  proven to fail with their target's feedback loop disabled.
- A clock-only advance mode in the TURN fuzzer (half the timer jumps no
  longer drive the sweep), making the expired-but-unswept use-time state
  reachable; ICE gained a self-contained bootstrap op so one seed input
  walks a full session regardless of libFuzzer's seed shuffling.

### Fixed

- **Consent spin after terminal failure**: declaring Failed now closes
  in-flight consent transactions and clears their scheduling state —
  `poll_timeout()` previously kept reporting consent deadlines nothing
  would ever service (a README-style loop spun at full CPU).
- **Pre-Start end-of-candidates**: checklist failure can no longer be
  inferred before `start()` (trickle signalling both sides done used to
  latch `agent_failed_`, silently disabling consent for a session that
  then completed).
- **Two latent conclusion bugs** found while hardening the above: the
  inbound-USE-CANDIDATE nomination path never called `maybe_conclude()`
  (a Controlled session concluded only on the next timer drive — the
  stale pacing deadline was accidentally load-bearing), and finished
  check transactions lingered in `active_checks_` until the next sweep,
  holding the conclusion gate shut.
- **Accepted nominations survive the pair cap**: `start()`'s rebuild
  protects accepted pre-Start nomination identities from priority-based
  eviction (they displace the lowest unprotected pair; the bound holds).
  Restoration no longer replays `Nominated`/`Completed` the consumer
  already saw for the same generation.
- **Retired transactions keep a cleanup wake-up**: `poll_timeout()`
  advertises retired-check deadlines (only timeout drives remove them);
  after conclusion with consent off the agent previously reported no
  wake-up while retired state stayed live forever.
- **Lite agents schedule no idle Ta wake-ups** (§2.5: they generate no
  checks at all).
- **TURN peer/ICMP allocation liveness at use time**: peer datagrams and
  ICMP relaying gate on allocation expiry like the client-side paths, and
  retirement is centralized (`retire_allocation`) so the timer sweep and
  every use-time check share one-shot cleanup. An expired-but-unswept
  allocation no longer blocks a fresh Allocate with 437 nor counts
  against the quota.
- **Delete transaction ownership**: `terminal_recover` keys its
  `Deleting → Allocated` recovery to the failing transaction (a Refresh
  with LIFETIME=0), so a sibling permission failure — error response or
  timeout — can no longer undo an in-flight Delete whose success then
  read as an ordinary refresh. A timed-out Delete arms no allocation
  refresh (it must not start extending an allocation the caller asked to
  close).
- **Maintenance retries are lifetime-bounded**: the retry deadline is
  clamped to the resource's remaining lifetime minus the retransmission
  budget, so retries fire while the resource is still live under the
  default policy too (fixed 30 s backoff + 39.5 s give-up overran the
  60 s refresh margin; permissions died unretried).
- **Both-lite bounded honestly**: `lite + peer_is_lite + trickle` is
  rejected at `start()` (the §6.2 selection runs once; trickled
  candidates would silently stall); the selection is gated to the
  Controlling role; documentation states `peer_is_lite` belongs on both
  peers and conformance marks multi-pair completion partial (§8.2's
  updated candidate exchange is not implemented).
- **Clock-contract sweep**: custom example loops (turn_echo,
  turn_coturn_test) and the netsim harnesses stamp the machine clock
  before reads/writes/events; the loopback clock-contract test gained a
  real delayed-response leg so the pre-read synchronization actually
  executes.
- **CI no-skips gate**: `--no-tests=error` (zero matching tests used to
  pass vacuously) and failure diagnostics are preserved (output prints
  before propagating a non-zero ctest status).

### Documentation

- README: the clock contract covers `handle_event` inputs and names the
  composite `set_now` APIs; clang-tidy described as blocking (it has
  `--warnings-as-errors=*` since v0.6.0); fuzz run counts corrected.
- conformance.md: the ICE-lite row no longer claims the both-lite flag
  forces a role; the both-lite row is marked partial with the §8.2
  limitation and the both-peers requirement.

## [0.7.0] — 2026-11-22

### Added

- `IceAgentConfig::peer_is_lite`: the both-lite assertion (RFC 8445 §6.2)
  is now an explicit opt-in. Setting only `lite = true` always means
  Controlled regardless of `role` — the "ICE-lite server facing a full
  peer" default works again.
- Committed seed corpora for the two stateful fuzz targets
  (`fuzz/seeds/`): each seed walks one full authenticated session
  (401 → signed Allocate → tokened relay callback → permission →
  channel), so regression runs reach those states on every clean
  checkout instead of hoping coverage feedback rediscovers them.

### Fixed

- **ICE-lite default regression**: `lite = true` with the default
  (Controlling) role reported Nominated/Completed at Start with no STUN
  exchanged — the both-lite path had swallowed the standard lite
  deployment. Both-lite now requires `peer_is_lite = true`; `lite` alone
  forces Controlled. (Behavior change for anyone relying on
  `lite`+Controlling to self-conclude.)
- **Clock contract**: the README push/poll loop is now a documented,
  tested contract — adapters must `set_now(real_now)` before *every*
  input, not just timeouts. Both stock blocking drivers resync before
  `handle_read` (fixes a 401 retransmission armed from a stale clock, and
  an idle TURN server expiring allocations on the first timer drive);
  the gatherer stamps its arming time when interfaces are supplied. A
  loop-conformance test (`stun_loopback_test`'s `clock_contract_check`)
  implements the documented loop verbatim.
- **Post-completion spin**: `IceAgent::poll_timeout()` no longer reports
  an already-due pacing deadline after the session concludes (a
  README-style loop would spin at full CPU; consent timers still run).
- **Pre-Start nomination**: a USE-CANDIDATE accepted before `start()` now
  survives the checklist rebuild — the lite conclusion is re-anchored and
  re-concluded instead of hanging in Running, and the full-agent snapshot
  matches by local base *and* remote address (two local candidates to one
  peer no longer nominate the wrong base).
- **TURN server use-time expiry**: Send indications on expired
  permissions, ChannelData on expired bindings, and peer replies through
  expired channels are dropped at use time; non-Allocate methods arriving
  for an expired allocation emit `AllocationExpired` + `FreeRelaySocket`
  instead of resurrecting it.
- **Stateful fuzzer reachability**: both stateful fuzzers now harvest
  what the machine under test actually issued (challenge nonce/realm,
  relay operation tokens, bound relayed addresses, the agent's own
  outbound checks) and feed it back — on a fixed input set,
  turn/server.hpp line coverage went from 26% to 70% and
  ice/agent.hpp from 19% to 43%, with the allocate/bind/permission/
  channel/nomination/487-repair paths now actually executed.
- **CI no-skips gate**: the coturn job's gate now parses the ctest output
  and fails on any `Skipped` line (previously a skip counted as pass, so
  a missing `turnserver` was invisible); fuzz run count corrected to 7.
- **`release_turn_client` used early**: releasing a TURN allocation still
  in flight is refused (returns nullopt until that (interface, server)
  slot finishes), and gatherer completion is tracked per key — the old
  size comparison could signal Complete over a slot that never resolved.
- **TurnClient timeout consistency**: all terminal-failure paths
  (error response, challenge give-up, 300-alternate, integrity failure,
  timeout) now share one `terminal_recover` transition; a timed-out
  CreatePermission reports `PermissionError` (matching the error paths);
  one-shot refresh timers are re-armed after a Refresh/CreatePermission/
  ChannelBind timeout (30 s retry) instead of silently stopping
  maintenance.

### Documentation

- README and include/byoio/ice/README.md: ICE-lite rewritten for the
  `peer_is_lite` semantics with correct RFC citations (§4.2/§2.5/§6.2/
  §7.3.2); the checklist-scheduler test suite renamed to the real
  section (§7.2.5.4; "§8.2.1/§8.2.2" do not exist in RFC 8445); the
  value-clock contract documented with updated loop pseudocode.

## [0.6.0] — 2026-11-22

### Added

- `byoio::ice::RelayBridge` (relay_bridge.hpp): the reusable sans-IO
  translation between an IceAgent and the TurnClient behind one of its
  relay candidates — relay-local agent outbounds become SendTo (or
  ChannelData via `bind_channel`), others pass through for direct
  sendto(), and DataFromPeer becomes an agent inbound datagram.
- `CandidateGatherer::release_turn_client`: move a finished allocation's
  TurnClient out so the application can keep driving it (permissions,
  channels, data) instead of the gatherer dropping its events.
- Stateful fuzz targets for the STUN client, ICE agent and TURN server
  (in addition to the decoder fuzzers), and a CI coturn interop job that
  builds the Boost.Asio TCP/TLS stream tests against a real coturn.
- Enforcing clang-tidy (`--warnings-as-errors=*`) in CI.

### Changed (breaking while 0.x)

- The clock model is values end to end: `TimePoint*` constructor
  parameters and `default_now()` statics are gone; machines seed
  `Clock::now()` at construction, advance on `handle_timeout(t)`, and
  expose `set_now()`.
- `lite = true` no longer forces Controlled when `role` is Controlling:
  that combination now performs the both-lite §6.2 assertion
  (self-selects a pair at Start and concludes with no STUN).
- `UdpSocket::sendto` is virtual.
- Relay-bind callbacks must carry the operation token copied from the
  `AllocateRelaySocket` action; untokenized callbacks are rejected while
  a pending allocate exists.

### Fixed

- Retired-transaction regressions: retired entries carry checklist
  generation and pair identity, so a response to a superseded check can
  neither complete nor fail its successor (RFC 8445 §7.3.1.4).
- Protocol machines are move-safe (no owner-member pointers or statics;
  ASan-verified move-then-destroy probes).
- Terminal nomination failure latches the agent (no consent or
  nomination after Failed); inbound USE-CANDIDATE idempotence no longer
  refreshes consent (RFC 7675 §5.1).
- 487 role-conflict repair switches to the opposite of the *request's*
  role attribute (§7.2.5.1) and re-randomizes the tiebreaker;
  response-address symmetry applies to active, consent and retired
  checks.
- ICE-lite procedures implemented (§2.5 no generated checks; §7.3.2
  direct valid/nominated pair on accepted USE-CANDIDATE; §6.2 both-lite).
- TURN client terminal recovery (Allocate integrity failure, Delete
  timeout); permission-gated peer relay; deferred-response FINGERPRINT
  echoed on success, error and expiry; encoder and integrity-append
  length bounds enforced.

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
