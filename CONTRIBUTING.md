# Contributing to byoio-ice-cpp

Thanks for contributing. This is a sans-IO protocol library — the rules
below keep the "no sockets in the protocol layers" invariant intact.

## Building and testing

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

That builds the 26 doctest suites (all deterministic: virtual clocks, no
real sockets, no wall-clock waits). Useful additional configurations:

| What | Configure with |
| --- | --- |
| ASan + UBSan | `-DBYOIO_SANITIZERS=ON` |
| Blocking-UDP examples + loopback test | `-DBYOIO_BUILD_EXAMPLES=ON` |
| libFuzzer targets (Clang only) | `-DBYOIO_BUILD_FUZZ=ON` |
| Coverage (`byoio-coverage` target) | `-DCMAKE_CXX_COMPILER=clang++ -DBYOIO_COVERAGE=ON` |
| Real TCP/TLS + coturn interop | `-DBYOIO_BUILD_ASIO_TESTS=ON` (needs Boost; self-provisions coturn) |
| The TURN client's interleaving test (one slow case; CI leaves it off) | `-DBYOIO_BUILD_INTERLEAVE_TESTS=ON` (three events deep in Debug, four where `NDEBUG` is defined; `tools/README.md`) |

Full option table: README's "Options" section. `BYOIO_WARNINGS_AS_ERRORS`
is on by default — new warnings break the build.

## Before opening a PR

1. **Format**: `clang-format --dry-run --Werror` over your changes (the
   tree is format-clean; CI enforces it).
2. **Headers**: every public header under `include/byoio/` must compile in
   a translation unit of its own (`python3 tools/check_headers.py`; CI runs
   it with g++ and clang++), so a new header includes what it uses instead
   of counting on another one having been included first.
3. **Tests**: the full suite plus a sanitizer build must pass. Anything
   touching a codec or state machine should also survive a few minutes of
   the relevant fuzz target (`fuzz/`).
4. **Tests and gates prove what they claim**: never edit an existing
   test to make a fix pass without replacing its coverage; test the
   default configuration of any knob you touch; negative-test every new
   verification gate (it must fail under the condition it guards); for
   "fixed everywhere" claims, include the grep output in the commit; and
   keep the README's push/poll loop honest with a conformance test that
   implements it verbatim (see AGENTS.md's fix verification discipline).
   A regression test must assert the observable its comment names -- REQUIRE
   the event, the endpoint, the resource id -- never a proxy such as a
   discarded poll or a bare "Completed"; and before you trust a new test,
   break what it guards and watch it fail. Properties of the optimized
   machine code (constant-time comparison, no data-dependent branches)
   cannot be unit-tested: gate them mechanically instead
   (`tools/check_constant_time.py`), prove the gate fails on each shape of
   the thing it replaces, and do not present a behavioral test as coverage
   for them.
5. **RFC citations**: when a change is grounded in an RFC requirement,
   quote the exact clause in the code comment or PR description — use
   `tools/rfc_tool.py section <NNNN> <id>` to get verbatim text, and add
   any newly-needed RFC to `tools/rfcs/manifest.json`. Double quotes are
   for the document's own words, checked over the whole tree
   (`python3 tools/check_rfc_quotes.py`; CI runs it); mark a mention -- a
   test's name, what an old comment said -- with single quotes or backticks.
6. **Sibling implementations**: if you fix a bug in one of several parallel
   implementations (e.g. the same validation in the STUN client, TURN
   client and ICE checks), grep for the siblings and fix them all — see
   AGENTS.md's "fix verification discipline" for the full checklist
   (including why a fix that bounds a failure mode needs its own edge-case
   review).
7. **Conformance docs**: update `docs/conformance.md` for any
   covered/partial/gap change.

## Design constraints

- **Sans-IO**: nothing under `include/byoio/{core,crypto,stun,turn,ice}`
  may include OS socket headers, spawn threads, or call wall-clock time.
  I/O belongs to adapters (`byoio::transport`, examples, your application).
- **Header-only** above `core`, except `src/openssl_crypto.cpp`.
- **`result<T, Error>`, not exceptions**, in protocol code (the OpenSSL
  backend throws internally but is the single exception point).
- The exception that is meant to propagate is a crypto provider's:
  `random_bytes` throws when it cannot get randomness, so **no function on a
  path to it may be `noexcept`**, directly or through a call.
- Dependencies flow `core ← crypto ← stun ← turn ← ice`; `netsim` links only
  `core`.

## Commit and release conventions

- Commits: Conventional-Commits-style subjects (`fix:`, `feat:`, `docs:`,
  `refactor:`, `ci:`, `chore:`), with the "why" in the body.
- Releases: annotated tags (`vX.Y.Z`) cut from a CI-green commit, with the
  changelog updated in the same series. While 0.x, **minor versions are the
  compatibility boundary** — breaking changes bump the minor, and
  `CMakeLists.txt`'s `project(... VERSION ...)` must match the tag.
- A bump is not done until the `release-check` job is green on it: that job
  installs the commit and builds a consumer against it three ways, and
  requires the version to agree in `CMakeLists.txt`, the README, the
  changelog and the installed package. The tag's own name is compared only
  by running `tools/release_check/release-check.sh check <tag>` by hand,
  since CI does not run on tags.
- Consumers pin tags; don't float on `master`.
