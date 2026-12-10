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
- `<NNNN>` is an RFC's number or a draft's file name, in every command --
  `section draft-ietf-mmusic-mdns-ice-candidates-03 3.1.1` reads a draft.
  A manifest entry for a draft is `{"draft": "draft-...-NN", "note": "..."}`.

Generic URL-fetch tools tend to re-render/paginate long RFCs and keep
returning the same front matter instead of the section actually needed.
Prefer `rfc_tool.py` for anything beyond a one-off fact check, especially
when an exact quote is needed (e.g. confirming a MUST/SHOULD) or when
searching across multiple RFCs. Full usage: `tools/README.md`.

If an RFC you need isn't yet in `tools/rfcs/manifest.json`, add it there
with a one-line note on why it's relevant, then fetch it, so the manifest
stays the authoritative list for future sessions. The quotation gate reads
that cache: a cited document it does not have fails the check.

**A section number belongs to the document that printed it.** RFC 8445
renumbered RFC 5245's sections and RFC 8489 renumbered RFC 5389's (the STUN
attributes are §14, where RFC 5389 had §15), and one review found 28 files
citing one under the other's name. Print the section with `section` before
its number goes into a comment.

**Double quotes are for what the document wrote.** In a comment or a
document that cites an RFC or a draft, a phrase in double quotes is read as
that document's words, and `tools/check_rfc_quotes.py` holds the tree to
that (CI runs it on every push). Mark a mention -- a term, a test's name,
ABNF, an example of a page header -- with single quotes or backticks. Copy
a quotation from `section` output, then run
`python3 tools/check_rfc_quotes.py check` before committing. The gate
forgives a line wrap, a page header or footer, a hyphen at a line end, a
quote inside the quotation marked another way, an elision, the case of the
quotation's first letter and a full stop that ends it where the document
goes on; any other difference fails. In Markdown keep a code span on one
line.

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
- **Evidence belongs to the tree it was taken on, and after its last
  edit.** A commit message quotes commands run on the tree it commits; a
  count measured somewhere else (a tool that lands later, the final tree of
  a series) says so. If anything changed after the evidence was taken, run
  again what reads it -- a documentation line counts when the check reads
  documentation. Counts come from a command, never from counting by hand.
- **A check that found nothing says what it looked at.** Give a count a
  floor (`check_headers.py --min 50`, `check_rfc_quotes.py --min 100`) and
  read a doctest filter's count, not its exit status; the pattern is
  comma-separated, so a test name that contains a comma matches nothing. A
  new checker's first 'clean' is a claim about the part of the tree it
  could read: the quotation gate's Markdown reader dropped every paragraph
  that ended at a blank line, so its first counts covered part of the
  prose. Try a new reader on shapes that end in every way a file can end
  before trusting its silence.
- **A behaviour change updates every place that described the old one.**
  Grep the tree for the old claim: the READMEs, `docs/conformance.md`,
  header comments, the comments of tests, and the unreleased changelog
  entries. Both happened in one round: an entry said there is no
  `alternate_server()` accessor while another added it, and one said a test
  policy was unchanged while another removed it.
- **An exact-match edit takes its anchor from a fresh read.** An `old`
  string retyped from memory, or copied from a tool result still in context
  after a context summary, is not the file's bytes; three times in one round
  it matched nothing. Read the lines, copy from that read, and dry-run the
  batch: every anchor exactly once, or nothing is written.
- **A pattern is taken from the data it must match, as an anchor is taken
  from a fresh read.** A regex, an expected tuple or a reader written from
  memory of a format fails on shapes the data shows all along: a scanner of
  clang's text dump, written for the 0.20.0 release, was wrong about
  `line:N`, about `col:N`, about a `parent 0x...` before a range and about
  a range ending in `<built-in>`, and each was in the dump it read. Print
  the lines a pattern must match, and what can follow the thing it looks
  for (`grep -o`, then `sort | uniq -c`), before writing it; when it fails,
  print the line it failed on before changing it.
- **A formatter is given files by extension.** `clang-format -i` over 'the
  changed files' reformatted two Markdown files as C++ (`# Changelog`
  became `#Changelog`): pass `.cpp` and `.hpp` only, and let
  `git diff --numstat -- '*.md'` show the expected counts afterwards.
- **Run the repository's own checks before a push, and look there before
  saying nothing checks something.** They are in `tools/` (`tools/README.md`)
  and CI runs them: every public header compiled alone (`check_headers.py`,
  so a header includes what it uses), the quotation gate and the RFC
  tool's tests in the `tools` job, the constant-time gate and the release
  check in jobs of their own.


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
