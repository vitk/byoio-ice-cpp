#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["libclang==18.1.1"]
# ///
"""check_api_use.py -- what a consumer writes compiles.

The header check compiles each public header on its own and the build compiles
the library's own translation units: neither is a consumer. A default argument
removed, a template's default argument gone, a concept tightened or an include
a documented snippet leaned on leave both green, and the first consumer to
write the call the documentation shows is the one told. tools/api_fixtures/
holds what a consumer writes, each file a small translation unit: default
arguments left out, class templates written as `X<>`, configuration types
with one field set, a type of the consumer's own for every concept, and every
C++ code block of the tree's Markdown, copied line for line. Under rejected/
are the writings the headers refuse.

    python3 tools/check_api_use.py check               # the fixtures against include/
    python3 tools/check_api_use.py coverage            # what the headers have, the fixtures name
    python3 tools/check_api_use.py since v0.20.0       # that revision's fixtures, these headers
    python3 tools/check_api_use.py control             # include/ broken four ways, on a copy
    python3 tools/check_api_use.py selftest            # the tool, on trees it writes itself

`check` compiles each fixture to an object file with the project's warning
flags, so a template is instantiated and a warning is an error; requires each
fixture under rejected/ to fail, with the compiler saying what its first line
says it will; and holds each `doc:` block to the Markdown block it names. A
snippet the Markdown changes is compiled again or the check fails, and a block
the Markdown gains fails it until a fixture holds it. Options: --fixtures DIR,
--include-dir DIR, --cxx CXX, --flag FLAG (repeatable), --min N and
--min-rejected N (fewer than N is a problem of the run, not a pass), -j N, -v.

`coverage` reads the public headers as tools/api_delta.py does and requires
the fixtures to name what a consumer can omit or must satisfy: every default
argument on a declaration a consumer reaches, by a `default:` line in a
fixture, and every concept, by a static_assert of a consumer's type. A
`default:` line longer than the column, which the formatter breaks in two, is
read as one.

`since REV` takes the fixtures as they were at REV and compiles them against
the working tree's headers: how many still compile, and the compiler's first
error for each that does not. A rejected fixture that compiles now is named: a
guarantee the headers no longer give. A report (exit 0); --require-all makes
it a gate, for a patch release.

`control` copies include/ and breaks it four ways. Each break must fail the
fixture named for it, and the declaration delta must say of it what it can:
nothing of a concept tightened or an include dropped, a change where a default
argument is removed. The two instruments do not see the same things, and
between them see these four; the control holds both to that.

Exit 0: everything as it must be. Exit 1: something is not -- a fixture that
does not compile, a rejected one that compiles or is refused for another
reason, a copy that differs from its block, a break the control did not
notice. Exit 2: the run proved nothing -- no fixture found, fewer than a
minimum, a compile the compiler never ran, a revision git does not know, or
(coverage, control, and the selftest's own cases of them) no libclang binding.
GCC and Clang only.
"""
from __future__ import annotations

import argparse
import collections
import io
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
import api_delta  # noqa: E402

DEFAULT_FLAGS = ["-std=c++20", "-Wall", "-Wextra", "-Wpedantic", "-Werror"]
# With CXX unset the runner's and the developer's default compiler is used.
DEFAULT_CXX = os.environ.get("CXX", "c++")
DID_NOT_RUN = 126  # the exit status of a compile the compiler never saw
REJECTED_BECAUSE = re.compile(r"^// rejected because: `(.+)`$")
DOC = re.compile(r"^// doc: (\S+) block (\d+)$")
END_DOC = "// end doc"
# One `default:` line of a fixture, as default_lines() hands it over.
NAMED_DEFAULT = re.compile(r"^default: (\S+) (\S+) \[(.*)\]$")
# The accesses a consumer reaches: at namespace scope, and a public member.
CONSUMER = ("none", "public")
# How include/ is broken for the control: what the break is, the header, the text
# replaced, what replaces it, the fixture that must then fail, and whether the
# declaration delta must report a change. The last break is one of the three
# includes that only an instantiated template body needs: with it gone the
# header still compiles on its own, as dropping each of the 546 include lines
# once showed, and the README's STUN client snippet is what instantiates that
# body.
BREAKS = [
    ("a default argument removed", "byoio/stun/nonce.hpp", "offered = {}", "offered",
     "01_default_arguments.cpp", True),
    ("a default template argument removed", "byoio/ice/agent.hpp",
     "template <class CP = byoio::crypto::OpenSSLCrypto>\nclass IceAgent {", "template <class CP>\nclass IceAgent {",
     "02_default_template_arguments.cpp", True),
    ("a concept tightened", "byoio/ice/mdns.hpp",
     "    { r.resolve(name) } -> std::same_as<result<TransportAddress, Error>>;\n",
     "    { r.resolve(name) } -> std::same_as<result<TransportAddress, Error>>; typename R::is_a_resolver;\n",
     "04_consumer_models.cpp", False),
    ("an include dropped that a documented snippet leaned on", "byoio/stun/client.hpp",
     '#include "byoio/stun/txn_id.hpp"\n', "", "05_documented_usage.cpp", False),
]


# ---- compiling ----------------------------------------------------------------

def compile_fixture(source, include_dir, cxx, flags):
    """(exit status, output) of one fixture compiled to an object file."""
    cmd = shlex.split(cxx) + flags + [f"-I{include_dir}", "-c", str(source), "-o", os.devnull]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as e:
        return DID_NOT_RUN, f"the compiler did not run: {e}"
    return r.returncode, (r.stdout + r.stderr).strip()


def first_errors(output, limit=3):
    """The compiler's error lines, up to `limit`, as the reader needs them."""
    lines = [l.strip() for l in output.split("\n") if "error" in l]
    return lines[:limit] if lines else [output.split("\n")[0][:200]]


def stated_reason(path):
    """Why a rejected fixture says the compiler refuses it, or None when its first line does not say."""
    with open(path, encoding="utf-8") as f:
        m = REJECTED_BECAUSE.match(f.readline().rstrip("\n"))
    return m.group(1) if m else None


def quotes_stripped(text):
    """Text without the quote characters each compiler spells differently."""
    return text.replace("'", "").replace("\u2018", "").replace("\u2019", "")


def refused_as_stated(path, output):
    """Did the compiler refuse this fixture for the reason its first line gives?

    A refusal for another reason -- a typo, a header that moved -- would pass for free.
    """
    reason = stated_reason(path)
    return reason is not None and quotes_stripped(reason) in quotes_stripped(output)


def compile_all(accepted, rejected, include_dir, cxx, flags, jobs=8, compile_fixture=compile_fixture):
    """What became of each fixture: {what, [(path, what the compiler said)]}."""
    out = collections.defaultdict(list)
    with ThreadPoolExecutor(max_workers=max(1, jobs)) as pool:
        runs = list(pool.map(lambda f: (f, *compile_fixture(f, include_dir, cxx, flags)), [*accepted, *rejected]))
    for path, status, output in runs:
        if status == DID_NOT_RUN:
            out["not_run"].append((path, output))
        elif path in accepted:
            out["ok" if status == 0 else "failed"].append((path, output))
        elif status == 0:
            out["compiles"].append((path, output))
        else:
            out["refused" if refused_as_stated(path, output) else "unexplained"].append((path, output))
    return out


def refused_name(path):
    return f"rejected/{path.name}"


def print_refused(results, out, report=False):
    """A line for each rejected fixture that is not as it must be. In a report (`since`) the
    label says what became of it, not that the run failed."""
    for path, output in results["compiles"]:
        if report:
            print(f"COMPILES NOW     {refused_name(path)} -- a writing the headers no longer refuse", file=out)
        else:
            print(f"FAIL  {refused_name(path)}: compiles -- a writing the headers must refuse", file=out)
    for path, output in results["unexplained"]:
        reason = stated_reason(path)
        if report:
            print(f"REFUSED, NOT AS IT SAYS   {refused_name(path)}", file=out)
        elif reason:
            print(f"FAIL  {refused_name(path)}: refused, but not as it says", file=out)
        else:
            print(f"FAIL  {refused_name(path)}: its first line does not say why it is rejected", file=out)
        for line in first_errors(output):
            print(f"                {line}", file=out)


def print_not_run(results, total, out):
    """Say which fixtures the compiler never saw. True when there are any: the run is no pass."""
    if results["not_run"]:
        # Not a failed fixture, whatever else this run found: the compiler never saw it.
        print(f"check_api_use.py: the compiler did not run for {len(results['not_run'])} of {total} fixtures; "
              "the run says nothing about those", file=out)
        print(f"      {results['not_run'][0][1]}", file=out)
    return bool(results["not_run"])


# ---- the Markdown blocks a fixture holds --------------------------------------

def markdown_blocks(text):
    """The C++ code blocks of one Markdown file, each a list of lines."""
    out, current = [], None
    for line in text.split("\n"):
        if current is None:
            if line.startswith("```cpp"):
                current = []
        elif line.startswith("```"):
            out.append(current)
            current = None
        else:
            current.append(line)
    return out


def tracked_markdown(root):
    """{path from the repository's root: text} of the Markdown git tracks."""
    listing = subprocess.run(["git", "-C", str(root), "ls-files", "*.md"], capture_output=True, text=True)
    if listing.returncode != 0:
        raise RuntimeError(f"git ls-files under {root}: {listing.stderr.strip()[:200]}")
    return {name: (root / name).read_text(encoding="utf-8") for name in listing.stdout.split("\n") if name}


def copies(text):
    """The Markdown blocks a fixture holds: [(file, index, [lines], line of its `doc:`)], and one never ended."""
    found, current = [], None
    for number, line in enumerate(text.split("\n"), start=1):
        m = DOC.match(line.strip())
        if m:
            current = [m.group(1), int(m.group(2)), [], number]
        elif line.strip() == END_DOC:
            if current is not None:
                found.append(tuple(current))
            current = None
        elif current is not None:
            current[2].append(line)
    return found, current


def outside_copies(text):
    """The lines of a fixture that are outside every `doc:` block."""
    out, inside = [], False
    for line in text.split("\n"):
        if DOC.match(line.strip()):
            inside = True
        elif line.strip() == END_DOC:
            inside = False
        elif not inside:
            out.append(line.strip())
    return out


def difference(block, lines):
    """Why a fixture's copy is not the Markdown block as written, or None that it is.

    Indented as the fixture needs, its lines are the block's. A blank line may be
    left out and an #include is read at the top of the file. Where the block has
    a placeholder -- a `/* ... */` after some of a statement -- the fixture's
    line is the block's up to it; a comment that is a whole line is copied.
    """
    lines = list(lines)
    indent = " " * (len(lines[0]) - len(lines[0].lstrip(" "))) if lines else ""
    for line in block:
        stripped = line.strip()
        if not stripped or stripped.startswith("#include"):
            continue
        if not lines:
            return f"its line {stripped!r} is missing"
        copy = lines.pop(0)
        before = line.split("/*", 1)[0].strip()
        if "/*" in line and before:
            if not copy.strip().startswith(before):
                return f"its line {copy.strip()!r} is not the block's {stripped!r} up to the placeholder"
        elif copy != indent + line:
            return f"its line {copy.strip()!r} is not the block's {stripped!r}"
    return f"its line {lines[0].strip()!r} is in no block" if lines else None


def check_copies(accepted, documents, out):
    """Holds every Markdown block to the one fixture that holds it. (how many are held as written, the problems)."""
    blocks = {(name, index): lines for name, text in documents.items()
              for index, lines in enumerate(markdown_blocks(text), start=1)}
    held, problems, good = {}, [], 0
    for fixture in accepted:
        text = fixture.read_text(encoding="utf-8")
        found, unfinished = copies(text)
        if unfinished is not None:
            problems.append(f"{fixture.name}: `doc: {unfinished[0]} block {unfinished[1]}` (line {unfinished[3]}) is never ended")
        for name, index, lines, number in found:
            where = f"{fixture.name} (line {number}): {name} block {index}"
            if (name, index) not in blocks:
                problems.append(f"{where}: the Markdown has no such C++ block")
                continue
            if (name, index) in held:
                problems.append(f"{where} is also held by {held[(name, index)]}")
                continue
            held[(name, index)] = fixture.name
            why = difference(blocks[(name, index)], lines)
            if why:
                problems.append(f"{where}: {why}")
                continue
            good += 1
            for line in blocks[(name, index)]:
                if line.strip().startswith("#include") and line.strip() not in outside_copies(text):
                    problems.append(f"{where}: the block shows {line.strip()}, which is not at the top of the fixture")
    for name, index in blocks:
        if (name, index) not in held:
            problems.append(f"{name} block {index} is held by no fixture")
    for problem in problems:
        print(f"FAIL  {problem}", file=out)
    return good, problems


# ---- the commands --------------------------------------------------------------

def check(fixtures_dir, include_dir, cxx, flags, documents=None, jobs=8, minimum=1, minimum_rejected=0, verbose=False,
          out=sys.stdout, compile_fixture=compile_fixture):
    """Compile the fixtures under fixtures_dir against include_dir. Exit status as in the module docstring."""
    accepted = sorted(fixtures_dir.glob("*.cpp")) if fixtures_dir.is_dir() else []
    if not accepted:
        print(f"check_api_use.py: no fixture found under {fixtures_dir}; nothing was compiled", file=out)
        return 2
    if len(accepted) < minimum:
        print(f"check_api_use.py: {len(accepted)} fixtures under {fixtures_dir}, fewer than the {minimum} this run "
              "must see; nothing was compiled", file=out)
        return 2
    rejected_dir = fixtures_dir / "rejected"
    rejected = sorted(rejected_dir.glob("*.cpp")) if rejected_dir.is_dir() else []
    if len(rejected) < minimum_rejected:
        print(f"check_api_use.py: {len(rejected)} fixtures under {rejected_dir}, fewer than the {minimum_rejected} this "
              "run must see; nothing was compiled", file=out)
        return 2
    results = compile_all(accepted, rejected, include_dir, cxx, flags, jobs, compile_fixture)
    if verbose:
        for path, _ in results["ok"] + results["refused"]:
            print(f"ok    {path.name}", file=out)
    for path, output in results["failed"]:
        print(f"FAIL  {path.name}", file=out)
        for line in first_errors(output):
            print(f"      {line}", file=out)
    for path, output in results["not_run"]:
        print(f"FAIL  {refused_name(path) if path in rejected else path.name}: {output}", file=out)
    print_refused(results, out)
    if print_not_run(results, len(accepted) + len(rejected), out):
        return 2
    if documents is None:
        held, problems = "not checked", []
    else:
        held, problems = check_copies(accepted, documents, out)
    print(f"{len(accepted)} fixtures under {fixtures_dir}, {len(results['ok'])} compile, {len(results['failed'])} do not, "
          f"{len(results['not_run'])} not run by the compiler; "
          f"{len(rejected)} under rejected/, {len(results['refused'])} refused as they say, "
          f"{len(rejected) - len(results['refused'])} not; "
          f"Markdown blocks held as written: {held}, problems: {len(problems)}", file=out)
    return 1 if results["failed"] or results["compiles"] or results["unexplained"] or problems else 0


def default_lines(text):
    """The `default:` lines of a fixture, one string each and without the `//`.

    A line longer than the column is broken by the formatter where a space was,
    and its continuation is a comment line of its own -- `... [digest_len =`
    then `// 32]`, or `...::TlsStream` then `// [hostname = {}]`. A `default:`
    line takes every comment line after it until one ends with `]`.
    """
    lines = []
    for line in text.splitlines():
        body = line.lstrip()
        if body.startswith("// default: "):
            lines.append(body[3:])
        elif lines and not lines[-1].endswith("]") and body.startswith("// "):
            lines[-1] += " " + body[3:]
    return lines


def consumer_surface(include_dir, cindex, resource):
    """([(where, name, defaults)], [concept names]): the defaults a consumer can omit, and the concepts."""
    declarations, _ = api_delta.read_tree(include_dir, cindex, resource)
    defaults = sorted((declarations[d], d.name, d.defaults) for d in declarations
                      if d.access in CONSUMER and d.defaults)
    concepts = sorted(d.name for d in declarations if d.access in CONSUMER and d.kind == "ConceptDecl")
    return defaults, concepts


def coverage(include_dir, fixtures_dir, cindex, resource, out=sys.stdout):
    """Every default a consumer can omit and every concept is named by a fixture. Exit 0 if so, 1 for each unnamed."""
    accepted = sorted(fixtures_dir.glob("*.cpp")) if fixtures_dir.is_dir() else []
    if not accepted:
        print(f"check_api_use.py: no fixture found under {fixtures_dir}; nothing was named", file=out)
        return 2
    defaults, concepts = consumer_surface(include_dir, cindex, resource)
    named, asserted = set(), set()
    for fixture in accepted:
        text = fixture.read_text(encoding="utf-8")
        for line in default_lines(text):
            if (m := NAMED_DEFAULT.match(line)) is not None:
                named.add(m.groups())
        for concept in concepts:
            if re.search(r"static_assert\(\s*" + re.escape(concept) + r"\s*<", text):
                asserted.add(concept)
    missing = [line for line in defaults if line not in named]
    unnamed = [name for name in concepts if name not in asserted]
    stale = sorted(named - set(defaults))
    for where, name, defaults_text in missing:
        print(f"FAIL  no fixture omits the default of {name}, {where} [{defaults_text}]", file=out)
    for name in unnamed:
        print(f"FAIL  no fixture asserts a consumer's type against {name}", file=out)
    for where, name, defaults_text in stale:
        print(f"FAIL  a fixture names {name} at {where} [{defaults_text}], which the headers do not have", file=out)
    print(f"{len(defaults)} defaults on declarations a consumer reaches, {len(defaults) - len(missing)} named by a fixture; "
          f"{len(concepts)} concepts, {len(concepts) - len(unnamed)} asserted by a fixture", file=out)
    return 1 if missing or unnamed or stale else 0


def report_since(label, accepted, rejected, include_dir, cxx, flags, jobs=8, require_all=False, out=sys.stdout,
                 compile_fixture=compile_fixture):
    """The fixtures of a revision, compiled against include_dir. A report; --require-all makes it a gate."""
    if not accepted and not rejected:
        print(f"check_api_use.py: {label} has no fixture; nothing was compiled", file=out)
        return 2
    results = compile_all(accepted, rejected, include_dir, cxx, flags, jobs, compile_fixture)
    for path, _ in results["ok"]:
        print(f"compiles        {path.name}", file=out)
    for path, output in results["failed"]:
        print(f"FAILS           {path.name}", file=out)
        for line in first_errors(output):
            print(f"                {line}", file=out)
    for path, _ in results["refused"]:
        print(f"still refused   {refused_name(path)}", file=out)
    print_refused(results, out, report=True)
    print(f"{label}: {len(results['ok'])} of {len(accepted)} fixtures still compile, "
          f"{len(results['refused'])} of {len(rejected)} rejected as before", file=out)
    if print_not_run(results, len(accepted) + len(rejected), out):
        return 2
    if not require_all:
        return 0
    return 1 if results["failed"] or results["compiles"] or results["unexplained"] else 0


def fixtures_at(rev, root):
    """The fixtures a revision has under tools/api_fixtures, written under `root` as they were."""
    def git(*args):
        run = subprocess.run(["git", "-C", str(REPO), *args], capture_output=True)
        if run.returncode != 0:
            raise api_delta.CannotRead(f"git {args[0]} {rev}: {run.stderr.decode(errors='replace').strip()[:200]}")
        return run.stdout
    names = [n for n in git("ls-tree", "-r", "--name-only", rev, "--", "tools/api_fixtures").decode().split("\n")
             if n.endswith(".cpp")]
    for name in names:
        path = root / name.removeprefix("tools/api_fixtures/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(git("show", f"{rev}:{name}"))


def since(rev, include_dir, cxx, flags, jobs=8, require_all=False, out=sys.stdout, compile_fixture=compile_fixture):
    """`report_since` on the fixtures of `rev`, read with git. Exit 2 when there are none or git does not know it."""
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        try:
            fixtures_at(rev, root)
        except api_delta.CannotRead as e:
            print(f"check_api_use.py: {e}", file=out)
            return 2
        accepted = sorted(root.glob("*.cpp"))
        rejected = sorted((root / "rejected").glob("*.cpp"))
        return report_since(rev, accepted, rejected, include_dir, cxx, flags, jobs, require_all, out, compile_fixture)


def control(include_dir, fixtures_dir, cxx, flags, cindex, resource, breaks=None, jobs=8, out=sys.stdout,
            compile_fixture=compile_fixture):
    """A copy of include/, broken as `breaks` says, once per break. Each must fail the fixture named for it."""
    breaks = BREAKS if breaks is None else breaks
    accepted = sorted(fixtures_dir.glob("*.cpp"))
    if not accepted:
        print(f"control: no fixture found under {fixtures_dir}; nothing to compile", file=out)
        return 2
    real, _ = api_delta.read_tree(include_dir, cindex, resource)
    noticed = 0
    for what, header, old, new, fixture, delta_sees in breaks:
        with tempfile.TemporaryDirectory() as d:
            inc = Path(d) / "include"
            shutil.copytree(include_dir, inc)
            target = inc / header
            text = target.read_text(encoding="utf-8")
            if text.count(old) != 1:
                print(f"control NOT noticed: {what}: {header} has {old!r} {text.count(old)} times, not once: the break "
                      "cannot be applied as written, and it must follow the header", file=out)
                continue
            target.write_text(text.replace(old, new), encoding="utf-8")
            results = compile_all(accepted, [], inc, cxx, flags, jobs, compile_fixture)
            try:
                broken, _ = api_delta.read_tree(inc, cindex, resource)
            except api_delta.CannotRead as e:
                print(f"control NOT noticed: {what}: the declaration delta cannot read the broken copy: {e}", file=out)
                continue
        failed = sorted(path.name for path, _ in results["failed"])
        removed, added = api_delta.delta(real, broken)
        changed = sorted({d.name for _, d, _ in removed} | {d.name for _, d, _ in added})
        ok = fixture in failed and bool(changed) == delta_sees and not results["not_run"]
        noticed += ok
        print(f"control {'noticed' if ok else 'NOT noticed'}: {what} -- {fixture} {'fails' if fixture in failed else 'compiles'}"
              + (f", and so do {', '.join(n for n in failed if n != fixture)}" if len(failed) > 1 else "")
              + f"; the declaration delta reports {', '.join(changed) if changed else 'nothing'}", file=out)
    return 0 if noticed == len(breaks) else 1


# ---- selftest: trees written here, with the verdict each must get ----

def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


THING = '''#pragma once
#include <concepts>
#include <string>
namespace api {
template <class C>
concept Wide = sizeof(C) > 100;
struct Config { int count = 1; std::string name{}; };
inline int make(const Config& c = {}) { return c.count; }
inline int take(int of = 1) { return of; }
template <class T = int> struct Box { T value{}; };
inline int unbox(const Box<>& b = {}) { return b.value; }
}
'''


def _declared(signature):
    """`api/thing.hpp:<line>`: where THING has the line that begins with `signature`."""
    return f"api/thing.hpp:{THING[:THING.index(signature)].count(chr(10)) + 1}"


# The four defaults of THING as a fixture names them, read from THING's own lines.
THE_DEFAULTS = [
    (_declared("inline int make("), "api::make", "c = {}"),
    (_declared("inline int take("), "api::take", "of = 1"),
    (_declared("template <class T = int> struct Box"), "api::Box", "T = int"),
    (_declared("inline int unbox("), "api::unbox", "b = {}"),
]
NAMES_ALL = "".join(f"// default: {where} {name} [{text}]\n" for where, name, text in THE_DEFAULTS)
ASSERTING = "struct Big { char data[200]; };\nstatic_assert(api::Wide<Big>);\n"
USES = '#include "api/thing.hpp"\nint plain() { return api::make(); }\nint boxed() { return api::unbox(); }\n'
CONFIG = '#include "api/thing.hpp"\nint named() { return api::Config{.name = "x"}.count; }\n'
# A static assertion both compilers report with the same words. A refused call is not
# one: each words it its own way, so a rejected fixture's first line is read from the
# compiler that will refuse it (the tree's own fixtures say what both print).
REFUSED = "// rejected because: `static assertion failed`\n#include \"api/thing.hpp\"\nstatic_assert(api::Wide<char>);\n"
# Refused while Config has no member `missing`, and compiling once it has one.
NOW_FINE = "// rejected because: `has no member`\n#include \"api/thing.hpp\"\nint bad() { return api::Config{}.missing; }\n"
GAINED = THING.replace("std::string name{};", "std::string name{}; int missing = 0;")
SNIPPET = '# Top\n\nBefore.\n\n```cpp\n#include "api/thing.hpp"\n\nauto made = api::make();\nauto again = /* a value */ 2;\n```\n\nAfter.\n'
HELD = ('#include "api/thing.hpp"\nint readme() {\n    // doc: README.md block 1\n    auto made = api::make();\n'
        '    auto again = api::take();\n    // end doc\n    return made + again;\n}\n')


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _good_tree(root):
    _write(root / "include/api/thing.hpp", THING)
    _write(root / "fixtures/uses.cpp", USES)
    _write(root / "fixtures/config.cpp", CONFIG)
    _write(root / "fixtures/rejected/narrow.cpp", REFUSED)


def selftest(cxx=DEFAULT_CXX, out=sys.stdout):
    """Every situation the tool distinguishes, with the verdict it must get. Exit 0 if all agree."""
    cases = []
    flags = list(DEFAULT_FLAGS)

    def judge(name, status, want_status, text, must=(), must_not=()):
        missing = [s for s in must if s not in text]
        present = [s for s in must_not if s in text]
        ok = status == want_status and not missing and not present
        cases.append(ok)
        print(f"selftest {'ok  ' if ok else 'FAIL'}  {name}: exit {status} (wanted {want_status})"
              + (f", output lacks {missing}" if missing else "") + (f", output has {present}" if present else ""),
              file=out)
        if not ok:
            print(text, file=out)

    def run(name, want_status, tree=_good_tree, cxx_=None, must=(), must_not=(), **kw):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            tree(root)
            buf = io.StringIO()
            status = check(root / "fixtures", root / "include", cxx_ or cxx, flags, out=buf, **kw)
            text = buf.getvalue()
        judge(name, status, want_status, text, must, must_not)

    def altered(old, new):
        def tree(root):
            _good_tree(root)
            (root / "include/api/thing.hpp").write_text(THING.replace(old, new))
        return tree

    def with_file(name, text):
        def tree(root):
            _good_tree(root)
            _write(root / "fixtures" / name, text)
        return tree

    no_documents = {"documents": {}}
    documents = {"documents": {"README.md": SNIPPET}}

    # ---- check
    run("a tree whose fixtures compile and whose rejected one is refused as it says passes", 0,
        must=["2 fixtures under", "2 compile, 0 do not, 0 not run by the compiler", "1 under rejected/, 1 refused as they say, 0 not",
              "Markdown blocks held as written: 0, problems: 0"], must_not=["FAIL"], **no_documents)
    run("the Markdown is not read when none is given", 0, must=["Markdown blocks held as written: not checked"], documents=None)
    run("a fixture that no longer compiles is named, with the compiler's first error", 1,
        tree=altered("const Config& c = {}", "const Config& c"),
        must=["FAIL  uses.cpp", "1 compile, 1 do not", "error:"], must_not=["FAIL  config.cpp"], **no_documents)
    run("a rejected fixture that compiles is not a refusal", 1,
        tree=with_file("rejected/narrow.cpp", '#include "api/thing.hpp"\n'),
        must=["rejected/narrow.cpp: compiles", "0 refused as they say, 1 not"], **no_documents)
    run("a rejected fixture refused for another reason than it says is not a refusal as stated", 1,
        tree=with_file("rejected/narrow.cpp",
                       REFUSED.replace("`static assertion failed`", "`no matching function for call to 'make'`")),
        must=["refused, but not as it says", "static assertion failed"], **no_documents)
    run("a rejected fixture whose first line says nothing is named", 1,
        tree=with_file("rejected/narrow.cpp", REFUSED.replace(
            "// rejected because: `static assertion failed`\n", "")),
        must=["does not say why it is rejected"], **no_documents)
    run("nothing to compile is not a pass", 2, tree=lambda root: None,
        must=["no fixture found", "nothing was compiled"], must_not=["compile,"], **no_documents)
    run("--min: fewer fixtures than the run must see is not a pass", 2, minimum=3,
        must=["fewer than the 3", "nothing was compiled"], must_not=["compile,"], **no_documents)
    run("--min-rejected: fewer refused than the run must see is not a pass", 2, minimum_rejected=2,
        must=["1 fixtures under", "fewer than the 2 this run must see"], must_not=["compile,"], **no_documents)
    run("the warning flags reach the compiler", 1,
        tree=with_file("config.cpp", '#include "api/thing.hpp"\nint named(int unused) { return api::take(); }\n'),
        must=["FAIL  config.cpp", "unused parameter"], must_not=["FAIL  uses.cpp"], **no_documents)
    run("a compiler that is not there proves nothing", 2, cxx_="/nonexistent/c++",
        must=["the compiler did not run for 3 of 3 fixtures", "the run says nothing about those"],
        must_not=["compile,"], **no_documents)

    def one_never_runs(source, include_dir, cxx_, flags_):
        # What a fork failing under memory pressure looks like: one compile of the
        # many in parallel, not all of them.
        if source.name == "config.cpp":
            return DID_NOT_RUN, "the compiler did not run: [Errno 12] Cannot allocate memory"
        return compile_fixture(source, include_dir, cxx_, flags_)

    run("a compile the compiler never ran is not a pass, whatever else this run found", 2,
        compile_fixture=one_never_runs, must=["FAIL  config.cpp: the compiler did not run", "for 1 of 3 fixtures",
                                              "the run says nothing about those"],
        must_not=["do not;", "fixtures under"], **no_documents)

    # ---- the Markdown blocks a fixture holds
    run("a Markdown block held as written passes, and is counted", 0, tree=with_file("held.cpp", HELD),
        must=["3 fixtures under", "3 compile", "Markdown blocks held as written: 1, problems: 0"], must_not=["FAIL"], **documents)
    run("a copy that differs from its block is named, with both lines", 1,
        tree=with_file("held.cpp", HELD.replace("auto made = api::make();", "auto made = api::take();")),
        must=["held.cpp (line 3): README.md block 1", "is not the block's"], **documents)
    run("a placeholder line is the block's up to its placeholder", 0, tree=with_file("held.cpp", HELD),
        must=["Markdown blocks held as written: 1, problems: 0"], must_not=["FAIL"], **documents)
    run("a line that is not the block's up to its placeholder is named", 1,
        tree=with_file("held.cpp", HELD.replace("auto again = api::take();", "int again = api::take();")),
        must=["up to the placeholder"], **documents)
    run("a line of a block that the fixture left out is named", 1,
        tree=with_file("held.cpp", HELD.replace("    auto made = api::make();\n    auto again = api::take();\n", "")
                       .replace("return made + again;", "return api::take();")),
        must=["its line 'auto made = api::make();' is missing"], must_not=["FAIL  held.cpp\n"], **documents)
    run("a line the fixture added inside the block is named", 1,
        tree=with_file("held.cpp", HELD.replace("    auto again = api::take();\n", "    auto again = api::take();\n    int extra = 1;\n")),
        must=["its line 'int extra = 1;' is in no block"], **documents)
    run("a Markdown block no fixture holds is named", 1,
        documents={"README.md": SNIPPET + "```cpp\nauto more = api::take();\n```\n"})
    run("a copy of a block the Markdown has not is named", 1, tree=with_file("held.cpp", HELD),
        must=["README.md block 1: the Markdown has no such C++ block"], documents={"README.md": "# Top\n"})
    run("a block held by two fixtures is named", 1,
        tree=lambda root: (_good_tree(root), _write(root / "fixtures/held.cpp", HELD), _write(root / "fixtures/config.cpp", HELD)),
        must=["is also held by config.cpp", "is also held by held.cpp"].count("is also held by") * ["is also held by"], **documents)
    run("a `doc:` block that is never ended is named", 1, tree=with_file("held.cpp", HELD.replace("    // end doc\n", "")),
        must=["is never ended"], **documents)
    run("an include a block shows is read at the top of the fixture, and nowhere else", 1,
        tree=with_file("held.cpp", HELD.replace('#include "api/thing.hpp"\n', "#include <string>\n")),
        must=['the block shows #include "api/thing.hpp", which is not at the top of the fixture'], **documents)

    # ---- since
    def since_run(name, want_status, old=USES, rejected=None, new_header=THING, must=(), must_not=(), **kw):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            _good_tree(root)
            (root / "include/api/thing.hpp").write_text(new_header)
            (root / "before").mkdir()
            if old is not None:
                _write(root / "before/uses.cpp", old)
            for name_, text in (rejected or {}).items():
                _write(root / "before/rejected" / name_, text)
            buf = io.StringIO()
            status = report_since("x", [root / "before/uses.cpp"] if old is not None else [],
                                  sorted((root / "before/rejected").glob("*.cpp")), root / "include", cxx, flags, out=buf, **kw)
            text = buf.getvalue()
        judge(name, status, want_status, text, must, must_not)

    since_run("the fixtures of a revision that still compile: a report, exit 0", 0,
              must=["x: 1 of 1 fixtures still compile", "compiles        uses.cpp"])
    since_run("one that no longer compiles is named with its error, and still exit 0", 0,
              must=["FAILS           uses.cpp", "0 of 1 fixtures still compile", "error:"],
              old=USES.replace("api::make()", "api::make(1, 2)"), must_not=["FAILS           uses.cpp\n\n"])
    since_run("--require-all makes it a gate", 1, require_all=True, old=USES.replace("api::make()", "api::make(1, 2)"))
    since_run("a rejected fixture that compiles now is named", 0, rejected={"now_fine.cpp": NOW_FINE},
              new_header=GAINED,
              must=["COMPILES NOW     rejected/now_fine.cpp", "0 of 1 rejected as before"])
    since_run("a rejected fixture still refused is said to be", 0, rejected={"still.cpp": REFUSED},
              must=["still refused   rejected/still.cpp", "1 of 1 rejected as before"])
    since_run("a rejected fixture refused for another reason now is said to be", 0,
              rejected={"other.cpp": NOW_FINE.replace("`has no member`", "`static assertion failed`")},
              must=["REFUSED, NOT AS IT SAYS   rejected/other.cpp", "0 of 1 rejected as before"])
    since_run("--require-all on a rejected fixture that compiles now is exit 1", 1, rejected={"now_fine.cpp": NOW_FINE},
              new_header=GAINED, require_all=True)
    since_run("a revision with no fixture is not a report", 2, old=None, must=["has no fixture", "nothing was compiled"])
    buf = io.StringIO()
    status = since("no-such-revision-000", REPO / "include", cxx, flags, 1, False, buf)
    judge("a revision git does not know is exit 2", status, 2, buf.getvalue(),
          must=["check_api_use.py: git ls-tree no-such-revision-000"])

    # ---- coverage and control, with the binding
    try:
        cindex = api_delta.binding()
        resource = api_delta.resource_dir()
    except api_delta.CannotRead as e:
        print(f"selftest FAIL  coverage and control: not run, so not proven: {e}", file=out)
        cases.append(False)
        cindex = None
    if cindex is not None:
        def covers(name, want_status, lines, must=(), must_not=()):
            with tempfile.TemporaryDirectory() as d:
                root = Path(d)
                _good_tree(root)
                (root / "fixtures/uses.cpp").write_text('#include "api/thing.hpp"\n' + lines)
                buf = io.StringIO()
                status = coverage(root / "include", root / "fixtures", cindex, resource, out=buf)
                text = buf.getvalue()
            judge(name, status, want_status, text, must, must_not)

        covers("every default a consumer can omit and every concept, named by a fixture", 0, NAMES_ALL + ASSERTING,
               must=["4 defaults on declarations a consumer reaches, 4 named by a fixture", "1 concepts, 1 asserted by a fixture"],
               must_not=["FAIL"])
        # As the formatter writes a line longer than the column: broken where a space
        # was, inside the brackets and before them.
        where, name, text = THE_DEFAULTS[0]
        rest = "".join(f"// default: {w} {n} [{t}]\n" for w, n, t in THE_DEFAULTS[1:])
        head, tail = text.rsplit(" ", 1)
        covers("a default line the formatter broke inside its brackets is read as one", 0,
               f"// default: {where} {name} [{head}\n    // {tail}]\n" + rest + ASSERTING,
               must=["4 defaults on declarations a consumer reaches, 4 named by a fixture"], must_not=["FAIL"])
        covers("a default line the formatter broke before its brackets is read as one", 0,
               f"// default: {where} {name}\n    // [{text}]\n" + rest + ASSERTING,
               must=["4 defaults on declarations a consumer reaches, 4 named by a fixture"], must_not=["FAIL"])
        covers("a default no fixture omits is named", 1, ASSERTING,
               must=[f"no fixture omits the default of api::make, {THE_DEFAULTS[0][0]} [c = {{}}]"])
        covers("a default named with another text than the header has is named, twice over", 1,
               NAMES_ALL.replace("[c = {}]", "[c = Config{}]") + ASSERTING,
               must=["no fixture omits the default of api::make", f"a fixture names api::make at {THE_DEFAULTS[0][0]}"])
        covers("a concept no fixture asserts a consumer's type against is named", 1, NAMES_ALL,
               must=["no fixture asserts a consumer's type against api::Wide"])
        with tempfile.TemporaryDirectory() as d:
            buf = io.StringIO()
            status = coverage(Path(d) / "include", Path(d) / "fixtures", cindex, resource, out=buf)
            judge("coverage with no fixture to name anything is not a pass", status, 2, buf.getvalue(),
                  must=["no fixture found", "nothing was named"])

        def controls(name, want_status, breaks, must=(), must_not=(), **kw):
            with tempfile.TemporaryDirectory() as d:
                root = Path(d)
                _good_tree(root)
                buf = io.StringIO()
                status = control(root / "include", root / "fixtures", cxx, flags, cindex, resource, breaks, out=buf, **kw)
                text = buf.getvalue()
            judge(name, status, want_status, text, must, must_not)

        removed = ("a default argument removed", "api/thing.hpp", "const Config& c = {}", "const Config& c", "uses.cpp", True)
        controls("a break the fixture named for it fails, and the delta sees, is noticed", 0, [removed],
                 must=["control noticed: a default argument removed -- uses.cpp fails; the declaration delta reports api::make"],
                 must_not=["NOT noticed"])
        controls("a break the fixture named for it does not see is not noticed", 1, [(*removed[:4], "config.cpp", True)],
                 must=["control NOT noticed: a default argument removed -- config.cpp compiles; the declaration delta reports api::make"])
        controls("a break the delta sees where it must see nothing is not noticed", 1, [(*removed[:5], False)],
                 must=["control NOT noticed: a default argument removed -- uses.cpp fails; the declaration delta reports api::make"])
        controls("a break the delta must see and does not is not noticed", 1, [(*removed[:4], "uses.cpp", False)],
                 must=["control NOT noticed: a default argument removed -- uses.cpp fails; the declaration delta reports api::make"])
        controls("a break that cannot be applied is not noticed", 1,
                 [("no such text", "api/thing.hpp", "never written here", "", "uses.cpp", False)],
                 must=["has 'never written here' 0 times, not once"])
        controls("a break whose compile the compiler never ran is no failure seen", 1, [removed],
                 compile_fixture=lambda *a: (DID_NOT_RUN, "the compiler did not run: [Errno 12] Cannot allocate memory"),
                 must=["control NOT noticed: a default argument removed -- uses.cpp compiles; the declaration delta reports api::make"])
        controls("a break whose copy the delta cannot read is not noticed", 1,
                 [("a type renamed", "api/thing.hpp", "struct Config {", "struct Config2 {", "uses.cpp", True)],
                 must=["control NOT noticed: a type renamed: the declaration delta cannot read the broken copy"])

    print(f"selftest: {sum(cases)} of {len(cases)} cases as they must be", file=out)
    return 0 if all(cases) else 1


def main(argv):
    ap = argparse.ArgumentParser(prog="check_api_use.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", nargs="?", default="check", choices=["check", "coverage", "since", "control", "selftest"])
    ap.add_argument("revision", nargs="?", help="since: the revision whose fixtures are compiled")
    ap.add_argument("--fixtures", type=Path, default=REPO / "tools/api_fixtures")
    ap.add_argument("--include-dir", type=Path, default=REPO / "include")
    ap.add_argument("--cxx", default=DEFAULT_CXX)
    ap.add_argument("--flag", action="append", help="a compiler flag, in place of the default set")
    ap.add_argument("--min", type=int, default=1, help="fail with exit 2 if fewer fixtures than this are found")
    ap.add_argument("--min-rejected", type=int, default=0, help="fail with exit 2 if fewer rejected fixtures than this are found")
    ap.add_argument("--require-all", action="store_true", help="since: exit 1 when a fixture of the revision no longer compiles")
    ap.add_argument("-j", "--jobs", type=int, default=min(8, os.cpu_count() or 1))
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    flags = a.flag if a.flag else list(DEFAULT_FLAGS)
    if a.command == "selftest":
        return selftest(a.cxx)
    if a.command == "since":
        if not a.revision:
            print("check_api_use.py: since wants a revision", file=sys.stderr)
            return 2
        return since(a.revision, a.include_dir, a.cxx, flags, a.jobs, a.require_all)
    if a.command == "check":
        try:
            documents = tracked_markdown(REPO)
        except RuntimeError as e:
            print(f"check_api_use.py: {e}", file=sys.stderr)
            return 2
        return check(a.fixtures, a.include_dir, a.cxx, flags, documents, a.jobs, a.min, a.min_rejected, a.verbose)
    try:
        cindex = api_delta.binding()
        resource = api_delta.resource_dir()
    except api_delta.CannotRead as e:
        print(f"check_api_use.py: {e}", file=sys.stderr)
        return 2
    if a.command == "coverage":
        return coverage(a.include_dir, a.fixtures, cindex, resource)
    return control(a.include_dir, a.fixtures, a.cxx, flags, cindex, resource, jobs=a.jobs)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
