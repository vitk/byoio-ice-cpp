# tools/rfc_tool.py — local RFC cache and search

Fetches the IETF's own plaintext RFCs directly
(`https://www.rfc-editor.org/rfc/rfcNNNN.txt`) with a plain HTTP GET, caches
them under `tools/rfcs/cache/` (gitignored), and provides line-accurate
commands for finding exactly the text you need -- table of contents, one
numbered section, or a grep with context and page-boilerplate stripped out.

This exists because generic "fetch this URL" tooling tends to go through a
rendering/pagination pipeline that, for a long plaintext document, keeps
returning the same front matter (title page + table of contents) instead of
the section you actually need, and gives no way to search across everything
you've already looked up. Downloading the raw text once and grepping it
locally sidesteps that entirely.

No third-party dependencies (stdlib only). Run it with `uv run` (per-project
convention -- see the `# /// script` block at the top of the file) or with
plain `python3`, interchangeably:

```sh
uv run tools/rfc_tool.py fetch --all      # fetch every RFC in rfcs/manifest.json
python3 tools/rfc_tool.py fetch 8445 8489 # fetch specific RFCs
python3 tools/rfc_tool.py list            # what's cached, with titles
python3 tools/rfc_tool.py toc 8445        # table of contents
python3 tools/rfc_tool.py section 8445 7.2.4   # print one numbered section verbatim
python3 tools/rfc_tool.py grep 8445 FINGERPRINT -C 2   # grep with context
python3 tools/rfc_tool.py search "FINGERPRINT mechanism MUST"  # across all cached RFCs
```

`tools/rfcs/manifest.json` is the curated, committed list of RFCs this
project cares about (with a one-line note on why); `tools/rfcs/cache/` is
the gitignored, re-fetchable download cache plus an auto-generated
`index.json`. Add a new RFC by appending an entry to the manifest, then
`fetch --all` (or fetch just that number) to pull it in.

`toc` prints the table of contents as the RFC lays it out. Four layouts
are in use: RFC 7675, 7983 and 8445 follow each title with `. . . . 40`
leaders, RFC 8489 runs the dots together against the page number, RFC 8656
prints bare entries (RFC 8838 does too, and wraps one title over two
lines), and RFC 5389 prints its entries flush left with the dots run
together, so that only the page number at the end of an entry tells it
from the first heading of the body. The table is taken as the block
between its heading and the first section of the body; an RFC with no
table (RFC 2202), or an empty one, is reported with exit 1 rather than
printed as nothing.
`tools/test_rfc_tool.py` has a fixture per layout and reads every cached
RFC's table against the headings of its document. Three things an RFC does
itself are known to the test: five RFCs (4122, 3986, 4291, 6335, 8839) set
sub-subsections as headings that their own tables leave out (they are
named in `UNLISTED_HEADINGS`, and no other heading may go missing), two
(4122, 3986) label their appendices by letter (`A. Appendix A - Sample
Implementation`, where the heading is `Appendix A.  Appendix A - Sample
Implementation`), and RFC 2202 has no table.

```sh
python3 tools/test_rfc_tool.py
```

CI runs the suite on every push (`tools` job), after `fetch --all` has
cached the whole manifest, and fails on a skipped test, so the check of
the cached RFCs runs there and not only where a developer has a cache.
`fetch` exits 1 when a download fails, for the same job.

# The constant-time gate

`include/byoio/stun/integrity.hpp` compares MESSAGE-INTEGRITY values with a
fold that takes the same time wherever the inputs differ. Whether the
*compiled* code really does is a property of the optimized machine code: an
XOR-fold and `std::equal` are functionally identical, so no unit test can
tell a regression from the real thing (a `std::equal` mutation passed every
unit test). Five tools check it instead:

| Tool | Role |
|---|---|
| `check_constant_time.py [compiler] [flags]` | The gate. Compiles noinline callers of the helper, disassembles them and runs a taint analysis over the instructions: any jump or `cmov` whose condition derives from the compared bytes is a violation, and so is any call (a `memcmp` is how a short-circuiting compare comes back after the compiler is done with it) or string compare. Exit 0 clean, 1 violation, 2 could not analyze. |
| `constant_time_negative_control.sh` | Proves the gate still detects: applies every mutation to a copy of `include/` and requires the gate to report a violation for each, with every compiler it is given at -O2 and -O3, and to name the branch or the call it saw: exit 1 alone is not detection (the requirement the end-to-end control in `test_constant_time_gate.py` always made). An argument is a compiler plus flags, so instruction sets can be covered explicitly (`"g++ -march=x86-64-v3"`). |
| `mutate_constant_time.py <integrity.hpp> [mutation]` | Replaces the helper with a short-circuiting compare. Four shapes, because each compiles differently: `std::equal`, `memcmp`, `early-exit`, `block-fold`. `--list` names them. |
| `test_constant_time_gate.py` | The analyzer's own tests: short functions written directly in disassembly, one per path the bytes can take to a branch and per shape that must not be flagged; plus the end-to-end run of the real header and every mutation with the installed compiler. |
| `mutation_test_constant_time_gate.py` | Breaks the analyzer one rule at a time and requires a test to notice each break; two controls that cannot change a verdict must go unnoticed, or the kills prove nothing. Runs in under a second; `--full` also runs the end-to-end tests per mutant; `--selftest` runs the harness against outcomes that are known and requires each to be rejected for its own reason (CI runs it first). |

```sh
python3 tools/test_constant_time_gate.py               # the analyzer's tests
python3 tools/mutation_test_constant_time_gate.py      # ...and whether they can fail
python3 tools/mutation_test_constant_time_gate.py --selftest   # ...and whether that harness can be trusted
tools/check_constant_time.py clang++ -O2               # the gate; default clang++ -O2
tools/constant_time_negative_control.sh "g++ -march=x86-64-v3"
```

CI runs all of them on every push. The gate is x86-64 only: it reads AT&T
disassembly, from the baseline ISA to AVX-512.

To check that the negative control itself fails when the gate is broken,
point it at another gate with `GATE=<path>`. It reports a gate that passes a
mutation as "no longer detects what it exists to detect", a gate that cannot
analyze one as "not detection", and one that exits 1 without naming a branch
or a call as "not detection" too.

# The release check

`tools/release_check/release-check.sh` looks at a commit the way a consumer
does. CI runs it on every push (`release-check`, the only job that installs
the library and builds against the installed package); by hand, it is for the
moment between a green bump commit and its tag, because CI does not run on
tags:

```sh
tools/release_check/release-check.sh check <commit-or-tag>
```

`check` exports the tree with `git archive` (no `.git`, and nothing
gitignored comes along) and follows the README's "Install + pkg-config" and
"Using this as a dependency" against a scratch prefix: configure, build,
ctest, install, then a consumer built three ways -- through pkg-config,
through `find_package`, and through FetchContent pinned to that commit. The
consumer checks what it computes and exits non-zero when an expectation
fails. ctest must report all 25 suites passed: "0 tests failed out of 0" is
a run that registered nothing. A compiler warning anywhere fails the run.

The version must also agree wherever it is written: the three sites in the
tree (`CMakeLists.txt`'s `project(... VERSION x.y.z)`, the README's "This is
a `x.y.z`, pre-1.0 library:", the newest CHANGELOG heading), the installed
`byoio.pc` and `byoioConfigVersion.cmake`, what `pkg-config --modversion
byoio` reports and, for a `vX.Y.Z` tag, the tag's own name. Each line is
matched whole, so one that is truncated or reworded reads as empty and fails
like a wrong number. That comparison is the point of the job: a bump that is
wrong only in README.md or in the changelog builds, passes every test and
installs cleanly, and nothing else in CI can see it.

The check is a program, so it carries the tests of its own comparisons, and
CI runs them all before it:

| Command | Role |
|---|---|
| `selftest` | Every comparison the check makes, given the input it must refuse: a wrong version at each site, a line truncated, reworded or with text after it, a ctest summary with the wrong number of suites, a rejection that says nothing. No build; seconds. |
| `mutation_test.py` | Breaks the check, one comparison at a time, and requires `selftest` to notice each break. A mutant whose text no longer occurs in the script, because the comparison moved, is an error and the mutant is to follow it. |
| `control` | HEAD exported three times, each copy with one version site broken, each put through `check`, which must reject it before building. Seconds. |

```sh
tools/release_check/release-check.sh selftest
python3 tools/release_check/mutation_test.py
tools/release_check/release-check.sh control
```

`RELCHECK_DIR` moves the scratch directory (default `tmp/release-check`,
git-ignored); `JOBS` is the number of parallel compile jobs (default 4);
`BYOIO_REPOSITORY` is what FetchContent clones from (default: this clone --
CI passes its own checkout, so the job needs neither a second copy of the
repository nor a credential).
