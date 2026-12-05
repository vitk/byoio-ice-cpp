# Agent rules — byoio-ice-cpp

## RFC lookups

When you need an RFC's exact wording (a specific section, an attribute's
wire format, a MUST/SHOULD requirement) while working in this repo, use
`tools/rfc_tool.py` instead of a generic web-fetch tool:

- `python3 tools/rfc_tool.py list` — see what's already cached, with real
  titles.
- `python3 tools/rfc_tool.py fetch <NNNN>` (or `--all` for every RFC in
  `tools/rfcs/manifest.json`) — cache an RFC's plaintext locally.
- `python3 tools/rfc_tool.py toc <NNNN>` — table of contents.
- `python3 tools/rfc_tool.py section <NNNN> <dotted-id>` — print one
  numbered section verbatim, e.g. `section 8445 7.2.4`.
- `python3 tools/rfc_tool.py grep <NNNN> <pattern> [-C N]` /
  `search <pattern>` — regex search within one or across all cached RFCs,
  with running page headers/footers/form-feeds stripped out.

Generic URL-fetch tools tend to re-render/paginate long RFCs and keep
returning the same front matter instead of the section actually needed.
Prefer `rfc_tool.py` for anything beyond a one-off fact check, especially
when an exact quote is needed (e.g. confirming a MUST/SHOULD) or when
searching across multiple RFCs. Full usage: `tools/README.md`.

If an RFC you need isn't yet in `tools/rfcs/manifest.json`, add it there
with a one-line note on why it's relevant, then fetch it, so the manifest
stays the authoritative list for future sessions.

## Fix verification discipline

Rules added after the v0.6.0 re-review found several "closed" items were
partial, or had introduced regressions invisible to the shipped tests:

- **Never silently edit an existing test's assertions or configuration to
  make a fix pass.** If a fix requires changing a test, that is a behavior
  change: call it out in the commit, and provide replacement coverage for
  the scenario the old test protected (e.g. when the lite role semantics
  changed, editing the old test's `role` instead of adding a
  default-configuration test let a regression ship).
- **Test the default configuration of any knob a fix touches**, not only
  explicit setups: a test that sets every field explicitly proves nothing
  about the config a real consumer writes (`cfg.lite = true` and nothing
  else).
- **Negative-test every verification gate you add.** A no-skips CI step, a
  warnings-as-errors flag, a fuzzer's regression run -- each must be proven
  to FAIL under the condition it guards (hide the dependency, inject a
  warning, assert state was reached) before claiming it enforces anything.
  "It passed when everything was fine" is vacuous.
- **Record the sweep for "fixed everywhere" claims.** When a fix applies
  to every sibling/citation/site, run the grep across the whole tree and
  include its output in the commit message; reviews have twice found
  "corrected everywhere" misses (stale RFC citations in README and
  sub-READMEs after only include/ and conformance.md were swept).
- **The README's push/poll loop is a contract.** When a change affects
  time handling, run a test that literally implements the documented loop
  (no undocumented `set_now` calls) and asserts timing -- documentation
  drift is a defect, not a cosmetic issue.
- **A regression test asserts the observable its comment names, not a
  proxy.** Three consecutive review rounds found only test-fidelity
  defects: a fixture that reported the destination as the sender and
  still "completed"; a success delivered to a transaction id a 438 had
  already retired (silently ignored); a timeout case that never installed
  the resource whose re-arm it claimed to cover. Each test was green the
  whole time. So: REQUIRE the event you claim happened -- never
  `(void)`-discard a poll and move on; assert the specific endpoint /
  resource / id, not just "state == Completed"; and before trusting a new
  test, break the thing it guards and watch it fail. A test that cannot be
  made to fail by the regression it names is not a test. Same for
  filters: a doctest `-tc`/`-ts` pattern that matches nothing prints
  `test cases: 0` and exits 0 -- always check the count, not the status.
- **Some properties cannot be unit-tested; gate them mechanically
  instead, and say so.** Constant-time comparison, freedom from
  data-dependent branches, and other properties of the *optimized machine
  code* are invisible to behavioral tests (an XOR-fold and `std::equal`
  are functionally identical). Do not ship a unit test next to such code
  and call it coverage. Disassemble and check (`tools/
  check_constant_time.py` is the pattern: noinline wrapper, production
  optimization level, taint analysis of the disassembly), prove the
  check FAILS on the thing it replaces, and document in the code that the
  property lives in the binary.
- **A negative control is only as wide as the shapes it was run against,
  and only as real as the runner it ran on.** The constant-time gate
  looked for a compare instruction, and its control mutated the helper to
  `std::equal` -- which libstdc++ 13 turns into a compare loop, so the
  control passed locally. On the runner (libstdc++ 15) `std::equal` is a
  call to `memcmp`, and the control failed on its first real run. Mutate
  several shapes (a compare loop, a library call, a branch on an
  accumulator), run the control on every compiler of the matrix, and call
  a job that has never executed on a runner "registered", not "passing".
  An analyzer's own tests get the same treatment mechanically:
  `tools/mutation_test_constant_time_gate.py` breaks each of its rules and
  requires a test to notice.


Lessons from a repo recheck that found several prior "fixed" P1/P2 items
were incomplete, inconsistent, or had introduced a new bug of their own:

- When fixing a bug in one of several duplicated/parallel implementations
  (e.g. the same response-validation check across `StunClientTransaction`/
  `TurnClient`/`CheckClientTransaction`), grep for all sibling
  implementations and apply the identical fix to each one before
  considering the fix complete. Fixing and testing only one instance is
  the single most common way a fix ships incomplete.
- Validate a fix via the exact end-to-end workflow a consumer would use
  (e.g. actually compile and link a pkg-config consumer with the
  documented command), not just that the underlying mechanism or config
  output looks correct in isolation.
- When a fix bounds/caps a failure mode (e.g. turning an infinite retry
  loop into a bounded one), explicitly check whether the cap can itself
  cause a false failure in an edge case (e.g. sampling-with-replacement
  under near-full occupancy) rather than just confirming the original
  hang/crash is gone.
- When an RFC citation grounds a fix, read sibling clauses in the same
  section/section family (not just the clause the bug report pointed at)
  for related MUST/SHOULD rules that interact with the same mechanism --
  e.g. a rule about verifying an integrity attribute and a separate rule
  about ignoring attributes beyond it are easy to find one of and miss
  the other.
- If a fix is deliberately scoped down (a known limitation left for
  later), say so explicitly in any summary of "what's fixed" -- don't let
  the caveat get dropped and the item reported as closed.
