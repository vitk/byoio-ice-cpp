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
uv run tools/rfc_tool.py fetch --all      # fetch everything rfcs/manifest.json names
python3 tools/rfc_tool.py fetch 8445 8489 # fetch specific RFCs
python3 tools/rfc_tool.py list            # what's cached, with titles
python3 tools/rfc_tool.py toc 8445        # table of contents
python3 tools/rfc_tool.py section 8445 7.2.4   # print one numbered section verbatim
python3 tools/rfc_tool.py grep 8445 FINGERPRINT -C 2   # grep with context
python3 tools/rfc_tool.py search "FINGERPRINT mechanism MUST"  # across all cached RFCs
python3 tools/rfc_tool.py section draft-ietf-mmusic-mdns-ice-candidates-03 3.1.1  # a draft, by its name
```

`tools/rfcs/manifest.json` is the curated, committed list of RFCs this
project cares about (with a one-line note on why); `tools/rfcs/cache/` is
the gitignored, re-fetchable download cache plus an auto-generated
`index.json`. Add a new RFC by appending an entry to the manifest, then
`fetch --all` (or fetch just that number) to pull it in.

An entry is `{"number": 8445, "note": "..."}` or, for an Internet-Draft the
tree cites,
`{"draft": "draft-ietf-mmusic-mdns-ice-candidates-03", "note": "..."}`.
A draft is not kept by the RFC Editor: it is downloaded from the
IETF's own archive, under its own name, and every command that takes an RFC
number takes a draft's name too (`grep`, `section`, `toc`, and `fetch` by
hand). `list` shows drafts after the RFCs, and `search` covers them.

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

Every job installs its packages through `.github/scripts/apt-install.sh`.
Twice in four runs on 2026-12-10 a runner had no Ubuntu package sources
when its job began (`apt-get update` fetched only `packages.microsoft.com`),
and the job ended at `E: Unable to locate package`; a re-run passed each
time. The helper tries an install up to five times, twenty seconds apart,
and still fails the step when the package is not there. Its selftest puts
a stand-in `apt-get` through five outcomes, among them the fault as met
and a package that never arrives; the `tools` job runs it before its own
install.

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

# The header check

A header that relies on another one being included before it compiles in this
tree for as long as each translation unit in it has that other one first, and
fails for a consumer who includes it alone. A build sees some such breaks and
not others: it catches a broken header as soon as one translation unit
includes it without the header it leans on having come first, and is blind to
a header that is only ever included after the one it leans on.
`tools/check_headers.py` compiles each public header in a translation unit
that holds nothing but its `#include`, with the project's warning flags
(`-std=c++20 -Wall -Wextra -Wpedantic -Werror`), and fails if any does not
compile.

| Command | Role |
|---|---|
| `check [--cxx CXX] [--min N] [--include-dir DIR] [--subdir NAME] [--flag FLAG …] [-j N] [-v]` | The check. Every `*.hpp` under `include/byoio/`, the directory CMake installs whole, so the set is what a consumer receives. Exit 0: all compiled. Exit 1: at least one did not, each named with the compiler's first error. Exit 2: the run proved nothing -- no header found, fewer than `--min`, or a compile the compiler never ran -- which is not a pass. The compiler is `$CXX`, else `c++`; GCC or Clang. |
| `selftest` | The tool on trees it writes itself: every verdict it must give, and the output each must print. A self-contained tree passes; a header that needs a prior include is the only one named; nothing to check, a directory that is not there, `--min` not met, a compiler that is not there and a compile the compiler never ran are each exit 2, never a pass; the warning flags reach the compiler; `--subdir` keeps a broken header outside it out of the run. |
| `control` | A copy of this repository's `include/` with four headers added, two of them broken in the two ways the check must see: one that uses a name without including the header that declares it, and one with a warning. The check must fail on exactly those two. |
| `mutation_test_check_headers.py` | Breaks the check one rule at a time and requires `selftest` to notice each break, naming the scenario that did: a failing compile counted as success, an exit of 0 whatever happened, nothing found taken as a pass, the flags dropped, a preamble before the include, `--min` not enforced, a summary that counts something else, a header not named, its error not shown, a compile that never ran taken for a failed header, and one reported only when it happened to every header. A control that changes only a comment must survive. `--selftest` runs the harness against outcomes that are known; CI runs it first. |

```sh
python3 tools/check_headers.py check                 # the headers under include/byoio
python3 tools/check_headers.py check --cxx clang++
python3 tools/check_headers.py selftest
python3 tools/mutation_test_check_headers.py --selftest
python3 tools/mutation_test_check_headers.py
python3 tools/check_headers.py control
```

CI runs all of it in the `tools` job on every push, with g++ and clang++, in
the const-time job's order: the tool's own tests, the mutation test of those
tests, the check on the real tree with `--min 50`, and the negative control.

It compiles, it does not link: a template that fails only on instantiation,
and a symbol without a definition, are not this check's to find (the build,
the tests and [the fixture check](#the-fixture-check) are). GCC and Clang
only. `transport/tls_stream.hpp` includes OpenSSL's headers, so the check
needs them too (`libssl-dev`).

# The quotation gate

A comment or a paragraph that cites an RFC and puts a phrase in double quotes
claims those are the RFC's words. The self-review after v0.17.0 found fourteen
that were not. `tools/check_rfc_quotes.py` reads the tree's comments and
prose, finds each quoted phrase that sits in a block citing an RFC or a
draft, and requires the phrase to be in that document's text, word for word.

| Command | Role |
|---|---|
| `check [--root DIR] [--cache DIR] [--min N] [-v]` | The gate. A quotation is text in double quotes, three words or more, in a C++ comment (a run of `//` lines, or a `/* */` block), a Python comment or docstring, a `#` comment of a YAML, shell or CMake file, or Markdown prose (a paragraph, list item, table row, heading or blockquote). The block must name an RFC (`RFC 8445`, across a line wrap too) or a draft by its file name; a bare section reference (`§6.1.2`) sends the gate to every cached document. Exit 0: every quotation found. Exit 1: one was not, each reported as `path:line` with what helps fix it. Exit 2: the run proved nothing -- a cited document is not cached, there is no cache, or fewer quotations than `--min` were checked. |
| `selftest` | 47 scenarios on a cache and files it writes: what is found and what is forgiven (line wraps, page breaks, hyphens, an inner quote marked another way, a first letter's case, a closing full stop, an elision); what is reported (a wrong word, case, a missing piece); what attributes a quotation; what is not a comment (literals, raw strings, code, inline code); and what the run must refuse (an uncached RFC, `--min`). |
| `control` | A copy of the tree with three accepted quotations broken, one per kind of block -- a Markdown paragraph that ends at a blank line, a C++ comment, a Python docstring -- and one way each: a word inserted, a letter's case changed, a piece hidden behind an elision. The gate must report exactly those three, at their lines; a gate that reads too little of the tree to find the three is caught by that too. |
| `mutation_test_rfc_quotes.py` | Breaks the gate one rule at a time (26 mutants: the verdict, what is forgiven, what is read as a comment, the line reported) and requires the selftest to notice each; and puts the control to every mutant: under each one that could let a broken quotation through, or that reads the tree differently, the control must fail. A comment-only control must survive both. `--selftest` judges the harness on outcomes that are known; CI runs it first. Needs the RFC cache. |

```sh
python3 tools/check_rfc_quotes.py check
python3 tools/check_rfc_quotes.py selftest
python3 tools/mutation_test_rfc_quotes.py --selftest
python3 tools/mutation_test_rfc_quotes.py
python3 tools/check_rfc_quotes.py control
```

CI runs all of it in the `tools` job on every push, on the cache the RFC
tool fetched: `check --min 100`, then the negative control.

It forgives the RFC's layout and the sentence a quotation sits in, and
nothing else: case is letter for letter (`MUST` and `must` are different
requirements). It does not check that the section cited is the one holding
the phrase; `rfc_tool.py section` does that by hand. By convention a phrase
the gate should not read as a quotation -- a test's name, what an old comment
said, a term, ABNF -- is in backticks or single quotes.

# The interleaving test's control

`tests/turn_client_interleave_tests.cpp` is one case: every sequence of
answers, ticks and a failed connection on a `TurnClient` with an allocation
granted 600 seconds and a Refresh, a CreatePermission, a ChannelBind and a
Delete in flight together, on a datagram transport and on a reliable one,
held against fifteen invariants (one end per run, and it is the Delete's
own, what says the allocation is over, a connection's or the deadline's; each
request answered for itself, by peer, by channel and by the kind of event;
what a tick says is of what happened in it, each request that gave up named
once; nothing installed on an allocation the server has said is
over; no wedge; a connection that fails ends everything in flight; a
resource's refresh by timer is sent or is said; peer data delivered under a
live permission and then only, a Data indication and a ChannelData let in
after each event and after the end; a Data indication said as what it carries,
three of them let in after each event -- an ICMP attribute as an ICMP from the
peer, and neither attribute as nothing; and the rest, listed at the top of the
test). It takes about twenty-two seconds in a Debug build and about
eighty-three seconds under the sanitizers. It is an opt-in suite,
`byoio_turn_client_interleave_tests` (`BYOIO_BUILD_INTERLEAVE_TESTS=ON`), which
CI leaves off: three events deep in a Debug build, four where `NDEBUG` is
defined (`BYOIO_INTERLEAVE_DEPTH` names another depth at compile time, from 1
to 4: its floors have a column per depth, and a build naming another does not
compile). A pass
of it says something only if it can tell a broken client from the real one,
and only if it looked at enough: the runs it explored, every answer it
delivered and every situation the invariants are about are held to floors of
its depth, so a build that explored too little fails on its own.

`tools/turn_interleave_control.py` is the proof that it can fail:

| Command | Role |
|---|---|
| `control [--cxx CXX] [-j N]` | Builds the test optimized, so at its fourth depth (seventeen seconds on the tree, less on a change: a run is cut at its first violation), against the tree -- it must pass there first -- and against twenty-six copies of the client's four headers, each with one change in one of them: one per invariant at the least, the kind of a request's failure twice (the rule itself, and a 300 that names no request), a refresh by timer not sent, not said and not retried, an allocation ended by a permission's success and one its deadline never ends, a challenge naming a large realm re-issued under the old one, a request that does not fit under it re-issued all the same, peer data delivered with no permission standing, a ChannelData delivered once its permission is gone and its binding still stands, peer data delivered on an allocation the server has said is over, an ICMP said as data from the peer, an indication with neither attribute said as data, an ICMP said with no permission standing, and the data beside an ICMP delivered with it. Against each, the test must fail by the check that holds the invariants, and its report must name the invariant the change breaks. Which copy the compiler opened is read from the dependency file: a test built on the real headers is no evidence. Exit 0: every change detected. Exit 1: one was not told from the real tree. Exit 2: the run proved nothing -- a change whose text is no longer in its header exactly once (the header moved: the control needs rewriting, and this is not a pass), a build the compiler never ran or refused, a copy it did not open, or a test that does not pass on the tree itself. |
| `selftest` | Builds the tree and the first change once, at the test's first depth, then gives the control outcomes it must refuse, each over what they really said: a test that passes on the change; one that fails by a floor while its report names the invariant; one that crashes, or does not end; a dependency file that names the tree's header and not the copy; a build the compiler never ran, or refused, the change's and the tree's own; a tree whose own test fails; a change looked for under another invariant. And outcomes written whole: a gate that explored nothing (a copy of the test with its subsets cut to none), a change whose text is in no header, a compiler that is not there, a dependency file's three verdicts. A refused run must stop at its diagnosis -- its message is the last line said -- since one refused further on, by another check, has the exit status without the reason. And one it must accept: the tree and the change as they are. 16 cases. |

```sh
python3 tools/turn_interleave_control.py selftest
python3 tools/turn_interleave_control.py control
```

CI runs neither, and the default build does not have the suite: with the
control and its selftest in the `tools` job, that job took six minutes and a
half longer on a runner, and the whole run half again as long. Both are run by
hand -- the control before a commit that touches the TURN client's four
headers, its selftest before one that touches the control. GCC and Clang only
(the flags are theirs). The control has no mutation test of its selftest: each
scenario is one of the control's own checks, broken by hand when the control
was written, and not by a test that stays in the tree.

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
fails. ctest must report all 26 suites passed: "0 tests failed out of 0" is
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

# The declaration delta

A release's notes say what it changed in the public headers; `tools/api_delta.py`
reads the change out of them. Every declaration in the public headers -- each
namespace, class, function, function and class template, concept, type alias,
enum and enumerator, constant, using-declaration and member, with its type, its
access and its default arguments -- is read from each of two trees through
libclang, and the two lists are compared: a declaration on one side only is
new or gone, and a name with its kind on both sides and another type, access or
set of defaults is changed. The report ends with the counts the notes quote, by
access.

| Command | Role |
|---|---|
| `api_delta.py OLD [NEW] [--min N] [--resource-dir DIR]` | The report. `OLD` is a git revision, read with `git show`; `NEW` is one too, or else the working tree as it is on disk. Exit 0: a report was printed, whatever it says -- it is a report, not a gate, and a public declaration that went is printed with the exit status still 0. Exit 2: the run proved nothing (no binding or one whose library does not load, no `clang++`, a revision git does not know, fewer headers under `include/` than `--min`, or a header that does not parse). `--min 50` is the floor for a real tree. |
| `api_delta.py --list REV` | Every declaration of one tree, one per line. |
| `test_api_delta.py` | The tool's tests. A fixture tree of three headers holds every shape the reader has a rule for, and every kind it counts, and its reading is compared line for line with a list of known rows. Then each rule is replaced by a wrong one in-process, and a named row is required to move. The command is run as a program for each way it has of proving nothing, and each must be exit 2. Last, the acceptance: the delta of v0.19.2 against v0.20.0 as the 0.20.0 release recorded it, 72 declarations by status, access and name, and the three lines of it that carry a default, read from the two releases' headers. |

```sh
uv run tools/api_delta.py --min 50 v0.27.0   # the last tag against the working tree
uv run tools/api_delta.py --list v0.20.0
uv run tools/test_api_delta.py
```

Both scripts carry a script block that pins `libclang==18.1.1`, so `uv run`
installs the binding itself; with plain `python3` it has to be there already.
The wheel carries its own libclang, so the reader is the same version on every
machine, whatever `clang++` it has -- one is still needed, for the resource
directory that libclang does not find by itself -- as are the headers the
public ones include (OpenSSL's, with `libssl-dev`). By hand the tool is run at
a release, like the release check, between a green bump commit and its tag:
the previous tag against the working tree.

CI runs the tests in the `tools` job on every push, then the delta of the
pushed commit since the last tag. The binding is installed with `pip install
--target` from the pin in the tool's script block, and found through
`PYTHONPATH`. That job's checkout is the whole history: the tests read two
tags and the report reads the last one. A skipped test fails the step, and one
test does skip, saying why: under a libclang installed as a system library,
which finds clang's headers next to itself, the control that passes a resource
directory which is not there cannot reach the parse.

What is compared, and what is not: a function's type as it is written, with
`noexcept`; an alias by the canonical type it names; an enum by its integer
type; a record by its keyword; and the default arguments, each parameter's
read from the text of the parameter itself and each template parameter's for a
template, printed at the end of a line in brackets. A default added, removed or
changed is a changed declaration, with the two texts on the two lines: that of
v0.19.2 against v0.20.0 says by itself what the 0.20.0 tag's notes said by
hand, that `ServerNonces::issue()` gained a parameter with a default, so a
call written against three still compiles. Not compared: constexpr, static,
explicit, virtual and attributes, the rest of a template parameter list, a
requires-clause, what each header includes, any function body, or the ABI
(layout and size). A class template's specialisation is told from the
template by its arguments in the name; a namespace alias and a concept are
compared by name alone, not by what the alias points at or by the concept's
expression. Two defaults are not read whole, and no header has one written so:
a default whose whole text is a function-like macro's expansion, and one whose
`=` itself comes from a macro. An access label says where a consumer
reaches a declaration: `none` at namespace scope, `anonymous` in an anonymous
namespace, `public`, `private` or `protected` for a member, and `in a private
struct` or `in a protected struct` for anything declared under a member class
that is not a consumer's to name, whatever its own keyword.

# The fixture check

The header check compiles each public header on its own and the build compiles
the library's own translation units: neither is a consumer. A default argument
removed, a template's default argument gone, a concept tightened or an include
a documented snippet leaned on leave both green, and the first consumer to
write the call the documentation shows is the one told.
`tools/check_api_use.py` compiles what a consumer writes, each file under
`tools/api_fixtures/` a small translation unit, to an object file with the
project's warning flags: a template is instantiated, and a warning is an
error.

| Fixture | What it holds |
|---|---|
| `01_default_arguments.cpp` | Every default argument on a declaration a consumer reaches, left out by a call: twenty, one function per site, its comment naming the header, the line and the text as `api_delta.py` reads them. The formatter breaks a comment longer than the column in two; `coverage` reads it as one. |
| `02_default_template_arguments.cpp` | The seven class templates written as `X<>`, and the converting constructor of `result`, whose unnamed template parameter is left out. |
| `03_config_aggregates.cpp` | The nine configuration types, value-initialized, with each of their 69 fields set on one and each set in an initializer -- alone, or, in a command, beside the field that says what the command is. That field has no default on purpose, and `rejected/` holds that a command without it does not compile. |
| `04_consumer_models.cpp` | A type of the consumer's own for each of the nine concepts and for the one requires-clause (a provider that is not const, and a type that is both a generator and a provider); a provider of the consumer's own given to every class template that takes one; and two credential policies, one written on each hook, given to both servers. |
| `05_documented_usage.cpp` | Every C++ code block of the tree's Markdown, twelve, copied line for line between a `doc:` line and `end doc`, and the adapter loops the README describes. |
| `rejected/` | Fourteen writings the headers refuse, each saying in its first line what the compiler will print. |

| Command | Role |
|---|---|
| `check [--fixtures DIR] [--include-dir DIR] [--cxx CXX] [--flag FLAG …] [--min N] [--min-rejected N] [-j N] [-v]` | The check. Every fixture compiled; every rejected fixture failed with the compiler saying what its first line says it will, so that a refusal for another reason is not one; every Markdown block held as written -- a snippet that changes is compiled again or the check fails, and a block the Markdown gains fails it until a fixture holds it. Exit 0: all as they must be. Exit 1: one is not, each named. Exit 2: the run proved nothing -- no fixture found, fewer than `--min` or `--min-rejected`, a compile the compiler never ran. |
| `coverage` | What the headers have, the fixtures name, the headers read as `api_delta.py` reads them: every default argument on a declaration a consumer reaches is named by a `default:` line, and every concept by a `static_assert` of a consumer's type. Exit 1 for each that is not, and for a line that names a place or a text the headers no longer have -- a line this command itself moved in five fixtures, in the commit that added it. |
| `since REV [--require-all]` | The fixtures as they were at REV, compiled against the working tree's headers: how many still compile, and the compiler's first error for each that does not. A rejected fixture that compiles now is named: a writing the headers no longer refuse. A report, exit 0; `--require-all` makes it a gate, for a patch release. |
| `control` | A copy of `include/` broken four ways, and for each the fixture named for it must fail while the declaration delta says what it can: nothing of a concept tightened or an include dropped, a change where a default argument is removed. The two instruments do not see the same things, and the control holds both to that. |
| `selftest` | The tool on trees it writes itself: 46 scenarios with the verdict each must get, from a tree that passes to a rejected fixture refused for another reason, a copy that differs from its block, a revision with no fixture, a default no fixture names, a `default:` line the formatter broke, and a break noticed that should not have been. |
| `mutation_test_check_api_use.py` | Breaks the check one rule at a time and requires `selftest` to notice each break, naming the scenario that did: a failing compile counted as success, a rejected fixture that compiles taken for refused, a Markdown copy never compared with its block, a default no fixture names not reported, a break noticed whatever became of it, an exit of 0 whatever happened. A control that changes only a docstring must survive. `--selftest` runs the harness against outcomes that are known; CI runs it first. |

```sh
python3 tools/check_api_use.py check
python3 tools/check_api_use.py check --cxx clang++
python3 tools/check_api_use.py coverage
python3 tools/check_api_use.py since v0.27.0
python3 tools/check_api_use.py control
python3 tools/check_api_use.py selftest
python3 tools/mutation_test_check_api_use.py --selftest
python3 tools/mutation_test_check_api_use.py
```

CI runs all of it in the `tools` job on every push, in the header check's
order: the selftest, the mutation test of it, the check on the real tree,
coverage, the control, and `since` the last tag as a report. The selftest,
the check and the control run with g++ and with clang++. `check` and `since`
need a compiler and nothing else; `coverage`, `control`, the selftest and the
mutation test read the headers through libclang's binding too, so they are
run with `uv run tools/check_api_use.py ...` by hand and with the binding on
`PYTHONPATH` in CI, as the declaration delta is. No tag before 0.21.0 holds a
fixture, so until then the `since` step says so and compiles nothing. At a
release: for a patch release, `since <previous tag> --require-all`; for a
minor release, every fixture of the previous tag that no longer compiles is
named in the tag notes.

What a Markdown block may differ in is little: its lines are the block's,
indented as the fixture needs; a blank line may be left out; an `#include` the
block shows is read at the top of the file; and where the block has a
placeholder, a `/* ... */` after some of a statement, the fixture's line is
the block's up to it. The fixture names no header of its own for a block: the
one the block shows, and where it shows none, that of the first type it names.
That is the whole promise about what a header brings along, and the README's
Usage section says so.

A rejected fixture's first line gives text the compiler prints, and the two
compilers do not print the same text for a refused call: GCC answers a call
with an argument of the wrong type by the invalid initialization, and Clang by
the absence of a matching function. Twelve are static assertions, which
both print alike. The two others name the end of the flag for a braced
initializer that leaves out a field with no default, `field-initializers`,
because its front differs: GCC and Clang 18 print
`missing-field-initializers`, and Clang 19 and later -- 21 is what CI's
runner has -- `missing-designated-field-initializers`.

The reason is looked for as a plain part of what the compiler printed, so it
has to be something every compiler of the job prints. Those two said one
name, and the job failed on the runner at its first run (2026-12-13) while it
passed on the host's g++ 13 and Clang 18. So a new reason is read on the
runner's compilers before the push, in a throwaway container of the runner's
system, where the packages stay:

```sh
docker run --rm -v "$PWD:/src:ro" -w /src \
    -e DEBIAN_FRONTEND=noninteractive \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
    ubuntu:26.04 bash -c 'apt-get update -qq &&
                           apt-get install -y -qq libssl-dev clang python3 git >/dev/null &&
                           python3 tools/check_api_use.py check --min 5 --min-rejected 14 &&
                           python3 tools/check_api_use.py check --cxx clang++ --min 5 --min-rejected 14'
```

What the first fixtures found, in the tree they were written against:

- Seventeen fields of five configuration types had no default member
  initializer where leaving it out means something: `IceAgentConfig::local`
  and `remote`, `GatherConfig`'s two lists of servers, `username`, `password`,
  `realm` and `nonce` of `StunClientCmd`, five of `TurnClientCmd`, and
  `TurnClient::Credentials`' four. A value-initialized configuration held the
  same values all the same, but `Config{.one_field = x}` did not compile
  under `-Wextra -Werror`: a field an initializer leaves out is warned of when
  it has no default of its own, and the README's own TURN snippet writes
  `TurnClientCmd` that way. They have one now. Two fields of those types are
  left without one on purpose: `StunClientCmd::server`, since a command is
  sent somewhere, and `TurnClientCmd::kind`, since it says what the command
  is -- with a default there, `StunClientCmd{.username = "alice"}` compiled
  and named no server. `03_config_aggregates.cpp` sets its other fields
  beside them, and two fixtures under `rejected/` hold that a command without
  them does not compile. No other public aggregate was changed: on 2026-12-13
  a walk of the headers with libclang found 124 fields of 64 public
  aggregates a consumer reaches with none, among them `IceAgentCmd::kind` and
  the datagrams a consumer hands to `handle_read`. They stay so: a default is
  given where leaving it out means something, and a field every use of the
  type needs has none.
- The README's first snippet declared a reference it never used.
- A comment in `ice/mdns.hpp` said a type that models both a generator and a
  provider is rejected. It is taken by the provider's overload. The fixture
  that had been written for that clause could not fail: it compiled against a
  copy of the header with either half of the clause gone, and with none. It
  gives the generator's overload a provider that is not const and a type that
  is both now, and does not compile against a copy with the half that asks
  that a generator be no provider gone, nor against one with no clause.
- Three includes are needed only by a template's body once a consumer
  instantiates it: `ice/gather.hpp` includes `ice/mdns.hpp` for
  `generate_mdns_name()`, `stun/client.hpp` includes `stun/txn_id.hpp` for
  `random_txn_id()`, and `stun/auth.hpp` includes `stun/integrity.hpp` for its
  two verifiers. With any of them gone the header still compiles on its own.
  Of the 546 include lines of the 58 public headers, 423 can be dropped that
  way; these three are what the fixtures saw of them.
