#!/usr/bin/env python3
"""Mutation-test the header check's own selftest.

"A test that cannot be made to fail by the regression it names is not a
test." (AGENTS.md.) `check_headers.py selftest` is the only thing that says
the header check can fail, and it is code too. This breaks the check, one
comparison at a time, and requires the selftest to notice every break.

Each mutant below is a copy of the tool with ONE thing loosened: a failing
compile counted as success, a header that is not compiled on its own, a
summary that counts something else. A mutant whose selftest still passes is
a situation no scenario is looking at. A mutant that no longer applies means
the code moved, and the mutant must follow it. One control mutant changes
only a comment and must survive: a harness that fails every mutant for free
is caught too.

`--selftest` runs this harness's own judgement on outcomes that are known,
and requires each to be rejected for its own reason. CI runs it first.

Usage: python3 tools/mutation_test_check_headers.py [--selftest] [--tool PATH]
"""
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
TOOL = HERE / "check_headers.py"

# (name, old text, new text, must the selftest fail?)
MUTANTS = [
    ("exit 0 whatever happened",
     "    return (1 if failed else 0), failed\n",
     "    return 0, failed\n", True),
    ("a failing compile counts as success",
     "        if status == 0:\n            if verbose:\n",
     "        if True:\n            if verbose:\n", True),
    ("nothing found is a pass",
     '        print(f"check_headers.py: no header found under {where}; nothing was checked", file=out)\n        return 2, []\n',
     '        print(f"check_headers.py: no header found under {where}; nothing was checked", file=out)\n        return 0, []\n', True),
    ("the warning flags never reach the compiler",
     "    cmd = shlex.split(cxx) + flags + [",
     "    cmd = shlex.split(cxx) + [", True),
    ("something comes before the include",
     "    source = f'#include \"{header.relative_to(include_dir).as_posix()}\"\\n'\n",
     "    source = f'#include <cstdint>\\n#include \"{header.relative_to(include_dir).as_posix()}\"\\n'\n", True),
    ("--min is not enforced",
     "    if len(headers) < minimum:\n",
     "    if False:\n", True),
    ("the summary counts the failures, not the headers",
     "    print(f\"{len(headers)} headers checked under {where}, {len(headers) - len(failed)} \"\n",
     "    print(f\"{len(failed)} headers checked under {where}, {len(headers) - len(failed)} \"\n", True),
    ("a failing header is not named",
     "        print(f\"FAIL  {rel}\", file=out)\n",
     "        print(\"FAIL\", file=out)\n", True),
    ("a compile the compiler never ran is blamed on the headers",
     "    if not_run:\n",
     "    if False:\n", True),
    ("only a run the compiler sat out entirely is reported",
     "    if not_run:\n",
     "    if len(not_run) == len(headers):\n", True),
    ("the compiler's error is not shown",
     "    lines = [l.strip() for l in output.split(\"\\n\") if \"error\" in l]\n"
     "    return lines[:limit] if lines else [output.split(\"\\n\")[0][:200]]\n",
     "    return []\n", True),
    # the control: a comment, and nothing else
    ("CONTROL a comment only",
     "# Nothing before the include: no comment, no other header, no preamble.\n",
     "# Nothing before the include.\n", False),
]


def judge(name, must_fail, applied, status, output):
    """(accepted, reason): did the selftest give the verdict this mutant must get?"""
    if not applied:
        return False, "the text no longer occurs in the tool: the code moved, and the mutant must follow it"
    if must_fail:
        if status == 0:
            return False, "UNNOTICED: the selftest still passes with this break"
        if "selftest FAIL" not in output:
            return False, "not a notice: the selftest exited non-zero without naming a scenario"
        return True, "noticed"
    if status != 0:
        return False, "the control was failed: a harness that fails every mutant for free"
    return True, "survived, as it must"


def run(tool, args=()):
    r = subprocess.run([sys.executable, str(tool), "selftest", *args], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def main(argv):
    if "--selftest" in argv:
        cases = [
            ("a break the selftest sees", True, True, 1, "selftest FAIL  a self-contained tree passes: exit 1 (wanted 0)", True),
            ("a break nobody sees", True, True, 0, "selftest: 10 of 10 cases as they must be", False),
            ("a crash is not a notice", True, True, 1, "Traceback (most recent call last):", False),
            ("the text moved", True, False, 1, "", False),
            ("the control survives", False, True, 0, "selftest: 10 of 10 cases as they must be", True),
            ("the control is failed", False, True, 1, "selftest FAIL  ...", False),
        ]
        bad = 0
        for name, must_fail, applied, status, output, want in cases:
            ok, reason = judge(name, must_fail, applied, status, output)
            good = ok == want
            bad += not good
            print(f"{'ok  ' if good else 'FAIL'}  {name}: judged {'accepted' if ok else 'rejected'} -- {reason}")
        print(f"selftest: {len(cases) - bad} of {len(cases)} outcomes judged as they must be")
        return 1 if bad else 0
    tool = pathlib.Path(argv[argv.index("--tool") + 1]) if "--tool" in argv else TOOL
    source = tool.read_text()
    bad = 0
    with tempfile.TemporaryDirectory() as d:
        for name, old, new, must_fail in MUTANTS:
            copy = pathlib.Path(d) / "check_headers.py"
            applied = source.count(old) == 1
            copy.write_text(source.replace(old, new) if applied else source)
            status, output = run(copy)
            ok, reason = judge(name, must_fail, applied, status, output)
            bad += not ok
            # Which scenario(s) gave the notice: a kill is read by its line.
            seen = sorted(set(re.findall(r"selftest FAIL  (.*?): exit", output)))
            print(f"{'ok  ' if ok else 'FAIL'}  {name}: {reason}" + (f" -- {'; '.join(seen)}" if seen else ""))
    print("every break noticed, the control survived" if not bad else f"{bad} mutant(s) not as they must be")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
