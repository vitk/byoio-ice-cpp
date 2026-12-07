#!/usr/bin/env python3
"""check_headers.py -- every header compiles when it is included on its own.

A header that relies on another one being included before it compiles in
this tree for as long as each of the tree's translation units has that
other one first, and fails for a consumer who includes it alone. A build
does not see that in general: it is green whenever its own translation
units happen to include the headers in the order that works, and it is
blind to a header that is only ever included after the one it leans on.
This compiles each header by itself -- a translation unit with nothing in
it but the #include -- with the project's warning flags, and fails if any
does not compile.

    python3 tools/check_headers.py            # the headers under include/<subdir>
    python3 tools/check_headers.py selftest   # the tool, on trees it writes itself
    python3 tools/check_headers.py control    # a copy of this repository's include/
                                              # directory, two broken headers added

`check` options: --include-dir DIR (default: this repository's include/),
--subdir NAME (default: byoio), --cxx CXX (default: $CXX, else c++; GCC or
Clang), --flag FLAG (repeatable; the default is the project's -std=c++20
-Wall -Wextra -Wpedantic -Werror), --min N (fewer headers than N is a
problem of the run, not a pass), -j N.

Exit 0: every header compiled. Exit 1: at least one did not; each is named
with the compiler's first error. Exit 2: the run proved nothing -- no
header found where the run looked, fewer than --min, or a compile the
compiler never ran (not a failed header, and not a pass). A summary line
ends a complete run: "N headers checked under D, M compile on their own, K
do not".

It compiles, it does not link: a template that fails only on instantiation,
and a symbol with no definition, are not this check's to find. GCC and Clang
only (the flags are theirs).

The selftest writes small trees and requires the verdict each must get; the
control does the same on a copy of the real include directory with three
headers added. So a pass of `check` on the real tree has a meaning that was
established the same day, by the same program.
"""
import argparse
import io
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_FLAGS = ["-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror"]
# With CXX unset the runner's and the developer's default compiler is used.
DEFAULT_CXX = os.environ.get("CXX", "c++")
DID_NOT_RUN = 126  # the exit status of a compile the compiler never saw


def find_headers(include_dir, subdir):
    root = include_dir / subdir
    return sorted(p for p in root.rglob("*.hpp")) if root.is_dir() else []


def compile_one(header, include_dir, cxx, flags):
    """(exit status, output) of one translation unit that holds only the include."""
    # Nothing before the include: no comment, no other header, no preamble.
    source = f'#include "{header.relative_to(include_dir).as_posix()}"\n'
    cmd = shlex.split(cxx) + flags + ["-fsyntax-only", f"-I{include_dir}", "-x", "c++", "-"]
    try:
        r = subprocess.run(cmd, input=source, text=True, capture_output=True)
    except OSError as e:
        return DID_NOT_RUN, f"the compiler did not run: {e}"
    return r.returncode, (r.stdout + r.stderr).strip()


def first_errors(output, limit=3):
    """The compiler's error lines, up to `limit`, as the reader needs them."""
    lines = [l.strip() for l in output.split("\n") if "error" in l]
    return lines[:limit] if lines else [output.split("\n")[0][:200]]


def check(include_dir, subdir, cxx, flags, jobs=8, minimum=1, verbose=False, out=sys.stdout,
          compile_header=compile_one):
    """Compile every header under include_dir/subdir on its own. Exit status as in the module docstring."""
    headers = find_headers(include_dir, subdir)
    where = f"{include_dir}/{subdir}"
    if not headers:
        print(f"check_headers.py: no header found under {where}; nothing was checked", file=out)
        return 2, []
    if len(headers) < minimum:
        print(f"check_headers.py: {len(headers)} headers under {where}, fewer than the {minimum} "
              "this run must see; nothing was checked", file=out)
        return 2, []
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        results = list(pool.map(lambda h: (h, *compile_header(h, include_dir, cxx, flags)), headers))
    failed = []
    not_run = []
    for header, status, output in results:
        rel = header.relative_to(include_dir).as_posix()
        if status == DID_NOT_RUN:
            not_run.append((header, output))
            continue
        if status == 0:
            if verbose:
                print(f"ok    {rel}", file=out)
            continue
        failed.append(header)
        print(f"FAIL  {rel}", file=out)
        for line in first_errors(output):
            print(f"      {line}", file=out)
    if not_run:
        # Not a failed header, whatever else this run found: the compiler
        # never saw it, so the run is no pass.
        print(f"check_headers.py: the compiler did not run for {len(not_run)} of {len(headers)} "
              "headers; the run says nothing about those", file=out)
        print(f"      {not_run[0][1]}", file=out)
        return 2, failed
    print(f"{len(headers)} headers checked under {where}, {len(headers) - len(failed)} "
          f"compile on their own, {len(failed)} do not", file=out)
    return (1 if failed else 0), failed


# ---- selftest: trees written here, with the verdict each must get ----

def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def _good_tree(inc):
    _write(inc / "api/a.hpp", "#pragma once\n#include <cstdint>\ninline std::uint32_t a() { return 1; }\n")
    _write(inc / "api/nested/b.hpp",
           '#pragma once\n#include "api/a.hpp"\ninline std::uint64_t b() { return a(); }\n')


def _needy_tree(inc):
    # needy.hpp uses std::uint64_t without including <cstdint>: it compiles
    # in with_dep.hpp, which includes dep.hpp (and with it <cstdint>) first.
    _good_tree(inc)
    _write(inc / "api/dep.hpp", "#pragma once\n#include <cstdint>\ninline std::uint32_t dep() { return 2; }\n")
    _write(inc / "api/needy.hpp", "#pragma once\ninline std::uint64_t needy() { return 3; }\n")
    _write(inc / "api/with_dep.hpp",
           '#pragma once\n#include "api/dep.hpp"\n#include "api/needy.hpp"\n'
           "inline std::uint64_t with_dep() { return needy(); }\n")


def selftest(cxx=DEFAULT_CXX, out=sys.stdout):
    """Every situation the tool distinguishes, with the verdict it must get. Exit 0 if all agree."""
    cases = []

    def run(name, cxx_, flags, want_status, must=(), must_not=(), **kw):
        with tempfile.TemporaryDirectory() as d:
            inc = Path(d) / "include"
            (inc / "api").mkdir(parents=True)
            kw.get("tree", _good_tree)(inc)
            buf = io.StringIO()
            status, failed = check(inc, "api", cxx_, flags, out=buf, **{k: v for k, v in kw.items() if k != "tree"})
            text = buf.getvalue()
        missing = [s for s in must if s not in text]
        present = [s for s in must_not if s in text]
        ok = status == want_status and not missing and not present
        cases.append(ok)
        print(f"selftest {'ok  ' if ok else 'FAIL'}  {name}: exit {status} (wanted {want_status})"
              + (f", output lacks {missing}" if missing else "") + (f", output has {present}" if present else ""),
              file=out)
        if not ok:
            print(text, file=out)

    flags = list(DEFAULT_FLAGS)
    run("a self-contained tree passes", cxx, flags, 0,
        must=["2 headers checked under", "2 compile on their own, 0 do not"], must_not=["FAIL"])
    run("a header that relies on a prior include is the only one named",
        cxx, flags, 1, tree=_needy_tree,
        must=["FAIL  api/needy.hpp", "5 headers checked under", "4 compile on their own, 1 do not"],
        must_not=["FAIL  api/dep.hpp", "FAIL  api/with_dep.hpp", "FAIL  api/a.hpp", "FAIL  api/nested/b.hpp"])
    run("nothing to check is not a pass", cxx, flags, 2, tree=lambda inc: None,
        must=["no header found", "nothing was checked"], must_not=["compile on their own"])
    run("a directory that is not there is not a pass either", cxx, flags, 2,
        tree=lambda inc: shutil.rmtree(inc / "api"), must=["no header found", "nothing was checked"])
    run("the warning flags reach the compiler", cxx, flags, 1,
        tree=lambda inc: _write(inc / "api/warn.hpp",
                                "#pragma once\ninline int unused(int x) { return 1; }\n"),
        must=["FAIL  api/warn.hpp", "unused parameter"], must_not=["FAIL  api/a.hpp"])
    run("--min: fewer headers than the run must see is not a pass", cxx, flags, 2, minimum=3,
        must=["fewer than the 3", "nothing was checked"], must_not=["compile on their own"])
    run("--min is met: the same tree with --min 2 passes", cxx, flags, 0, minimum=2,
        must=["2 headers checked under"])
    run("--subdir: a broken header outside it is not the run's", cxx, flags, 0,
        tree=lambda inc: (_good_tree(inc), _write(inc / "other/broken.hpp", "this is not C++")),
        must=["2 headers checked under", "2 compile on their own, 0 do not"], must_not=["broken.hpp", "FAIL"])
    run("a compiler that is not there proves nothing", "/nonexistent/c++", flags, 2,
        must=["the compiler did not run for 2 of 2 headers", "the run says nothing about those"],
        must_not=["FAIL", "compile on their own"])

    def one_never_runs(header, include_dir, cxx_, flags_):
        # What a fork failing under memory pressure looks like: one compile
        # of the many in parallel, not all of them.
        if header.name == "dep.hpp":
            return DID_NOT_RUN, "the compiler did not run: [Errno 12] Cannot allocate memory"
        return compile_one(header, include_dir, cxx_, flags_)

    run("a compile the compiler never ran is not a pass, whatever else the run found", cxx, flags, 2,
        tree=_needy_tree, compile_header=one_never_runs,
        must=["FAIL  api/needy.hpp", "the compiler did not run for 1 of 5 headers"],
        must_not=["compile on their own"])
    print(f"selftest: {sum(cases)} of {len(cases)} cases as they must be", file=out)
    return 0 if all(cases) else 1


def control(include_dir, cxx=DEFAULT_CXX, flags=None, out=sys.stdout):
    """A copy of the include directory with four headers added, two of them broken in the two ways
    the check must see. It must fail on exactly those two."""
    flags = DEFAULT_FLAGS if flags is None else flags
    real = find_headers(include_dir, "byoio")
    if not real:
        print(f"control: no header found under {include_dir}/byoio; nothing to copy", file=out)
        return 2
    with tempfile.TemporaryDirectory() as d:
        inc = Path(d) / "include"
        shutil.copytree(include_dir, inc)
        _write(inc / "byoio/zz_control_base.hpp", "#pragma once\n#include <cstdint>\nusing control_u64 = std::uint64_t;\n")
        _write(inc / "byoio/zz_control.hpp", "#pragma once\ncontrol_u64 control_value();\n")
        _write(inc / "byoio/zz_control_pair.hpp",
               '#pragma once\n#include "byoio/zz_control_base.hpp"\n#include "byoio/zz_control.hpp"\n'
               "inline control_u64 control_pair() { return control_value(); }\n")
        # The other way a header can fail the check: a warning, under -Werror.
        _write(inc / "byoio/zz_control_warn.hpp", "#pragma once\ninline int control_unused(int x) { return 1; }\n")
        buf = io.StringIO()
        status, failed = check(inc, "byoio", cxx, flags, out=buf)
        text = buf.getvalue()
    named = sorted(h.relative_to(inc).as_posix() for h in failed)
    want = ["byoio/zz_control.hpp", "byoio/zz_control_warn.hpp"]
    n = len(real) + 4
    ok = status == 1 and named == want and f"{n} headers checked under" in text and f"{n - 2} compile on their own, 2 do not" in text
    print(f"control {'noticed' if ok else 'NOT noticed'}: exit {status}, failed {named}"
          + ("" if ok else f" (wanted exit 1 and {want} alone, of {n} headers)"), file=out)
    if not ok:
        print(text, file=out)
    return 0 if ok else 1


def main(argv):
    ap = argparse.ArgumentParser(prog="check_headers.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", nargs="?", default="check", choices=["check", "selftest", "control"])
    ap.add_argument("--include-dir", type=Path, default=REPO / "include")
    ap.add_argument("--subdir", default="byoio")
    ap.add_argument("--cxx", default=DEFAULT_CXX)
    ap.add_argument("--flag", action="append", help="a compiler flag, in place of the default set")
    ap.add_argument("--min", type=int, default=1, help="fail with exit 2 if fewer headers than this are found")
    ap.add_argument("-j", "--jobs", type=int, default=min(8, os.cpu_count() or 1))
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    flags = a.flag if a.flag else list(DEFAULT_FLAGS)
    if a.command == "selftest":
        return selftest(a.cxx)
    if a.command == "control":
        return control(a.include_dir, a.cxx, flags)
    status, _ = check(a.include_dir, a.subdir, a.cxx, flags, jobs=a.jobs, minimum=a.min, verbose=a.verbose)
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
