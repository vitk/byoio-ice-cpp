#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["libclang==18.1.1"]
# ///
"""Mutation-test the fixture check's own selftest.

"A test that cannot be made to fail by the regression it names is not a
test." (AGENTS.md.) `check_api_use.py selftest` is the only thing that says
the fixture check can fail, and it is code too -- its first form ended without
returning a status, and passed with four of its cases failing. This breaks the
check, one rule at a time, and requires the selftest to notice every break.

Each mutant below is a copy of the tool with ONE thing loosened: a failing
compile counted as success, a rejected fixture that compiles taken for
refused, a Markdown copy never compared with its block, a default no fixture
names not reported, a break noticed whatever became of it. A mutant whose
selftest still passes is a situation no scenario is looking at. A mutant that
no longer applies means the code moved, and the mutant must follow it. One
control mutant changes only a docstring and must survive: a harness that fails
every mutant for free is caught too.

`--selftest` runs this harness's own judgement on outcomes that are known, and
requires each to be rejected for its own reason. CI runs it first. The selftest
needs libclang's binding, as the tool does: the script block pins it, so `uv
run tools/mutation_test_check_api_use.py` installs it, and with plain `python3`
it has to be there already, as `api_delta.py`'s has to. Without it every
scenario of coverage and control is not run, and a mutant is NOT PROVEN
rather than noticed: its first run here was like that, and four kills were
kills for free.

Usage: uv run tools/mutation_test_check_api_use.py [--selftest] [--tool PATH]
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
TOOL = HERE / "check_api_use.py"

# (name, old text, new text, must the selftest fail?)
MUTANTS = [
    ("exit 0 whatever happened",
     '    return 1 if results["failed"] or results["compiles"] or results["unexplained"] or problems else 0\n',
     "    return 0\n", True),
    ("a failing compile counts as success",
     '            out["ok" if status == 0 else "failed"].append((path, output))\n',
     '            out["ok"].append((path, output))\n', True),
    ("nothing found is a pass",
     '        print(f"check_api_use.py: no fixture found under {fixtures_dir}; nothing was compiled", file=out)\n        return 2\n',
     '        print(f"check_api_use.py: no fixture found under {fixtures_dir}; nothing was compiled", file=out)\n        return 0\n',
     True),
    ("--min is not enforced",
     "    if len(accepted) < minimum:\n",
     "    if False:\n", True),
    ("--min-rejected is not enforced",
     "    if len(rejected) < minimum_rejected:\n",
     "    if False:\n", True),
    ("the warning flags never reach the compiler",
     '    cmd = shlex.split(cxx) + flags + [f"-I{include_dir}", "-c", str(source), "-o", os.devnull]\n',
     '    cmd = shlex.split(cxx) + [f"-I{include_dir}", "-c", str(source), "-o", os.devnull]\n', True),
    ("a fixture that does not compile is not named",
     '        print(f"FAIL  {path.name}", file=out)\n',
     '        print("FAIL", file=out)\n', True),
    ("the compiler's error is not shown",
     '    return lines[:limit] if lines else [output.split("\\n")[0][:200]]\n',
     "    return []\n", True),
    ("a compile the compiler never ran counts as one that passed",
     '            out["not_run"].append((path, output))\n',
     '            out["ok"].append((path, output))\n', True),
    ("a rejected fixture that compiles is a refusal",
     '            out["compiles"].append((path, output))\n',
     '            out["refused"].append((path, output))\n', True),
    ("a rejected fixture is refused whatever the compiler says",
     "    return reason is not None and quotes_stripped(reason) in quotes_stripped(output)\n",
     "    return True\n", True),
    ("a Markdown copy is never compared with its block",
     "            why = difference(blocks[(name, index)], lines)\n",
     "            why = None\n", True),
    ("a Markdown block no fixture holds is not reported",
     '        if (name, index) not in held:\n            problems.append(f"{name} block {index} is held by no fixture")\n',
     '        if False:\n            problems.append(f"{name} block {index} is held by no fixture")\n', True),
    ("a fixture of a revision that no longer compiles fails no gate",
     '    return 1 if results["failed"] or results["compiles"] or results["unexplained"] else 0\n',
     "    return 0\n", True),
    ("a rejected fixture that compiles now is not named",
     '            print(f"COMPILES NOW     {refused_name(path)} -- a writing the headers no longer refuse", file=out)\n',
     '            print("", file=out)\n', True),
    ("a default no fixture names is not reported",
     "    missing = [line for line in defaults if line not in named]\n",
     "    missing = []\n", True),
    ("a concept no fixture asserts is not reported",
     "    unnamed = [name for name in concepts if name not in asserted]\n",
     "    unnamed = []\n", True),
    ("a default line the formatter broke is read as broken",
     '        elif lines and not lines[-1].endswith("]") and body.startswith("// "):\n            lines[-1] += " " + body[3:]\n',
     "        else:\n            pass\n", True),
    ("a break is noticed whatever became of the fixture",
     '        ok = fixture in failed and bool(changed) == delta_sees and not results["not_run"]\n',
     "        ok = True\n", True),
    ("what the declaration delta reports of a break is not looked at",
     '        ok = fixture in failed and bool(changed) == delta_sees and not results["not_run"]\n',
     '        ok = fixture in failed and not results["not_run"]\n', True),
    ("the control exits 0 whatever it noticed",
     "    return 0 if noticed == len(breaks) else 1\n",
     "    return 0\n", True),
    # the control: a docstring, and nothing else
    ("CONTROL a docstring only",
     "    a placeholder -- a `/* ... */` after some of a statement -- the fixture's\n",
     "    a placeholder -- a `/* ... */` after some of a statement -- a fixture's\n", False),
]


def judge(name, must_fail, applied, status, output):
    """(accepted, reason): did the selftest give the verdict this mutant must get?

    A notice names a scenario that ran. A scenario the selftest could not run --
    coverage and control, without the binding -- fails every mutant for free,
    so it proves nothing either way.
    """
    if not applied:
        return False, "the text no longer occurs in the tool: the code moved, and the mutant must follow it"
    if "not run, so not proven" in output:
        return False, "NOT PROVEN: a scenario of the selftest did not run (no libclang binding?)"
    seen = re.findall(r"selftest FAIL  (.*?): exit", output)
    if must_fail:
        if status == 0:
            return False, "UNNOTICED: the selftest still passes with this break"
        if not seen:
            return False, "not a notice: the selftest exited non-zero without naming a scenario"
        return True, "noticed"
    if status != 0:
        return False, "the control was failed: a harness that fails every mutant for free"
    return True, "survived, as it must"


def run(tool, args=()):
    # A copy of the tool outside tools/ cannot import api_delta beside it: the
    # directory is named for it. The interpreter is this one, with the binding.
    env = {**os.environ, "PYTHONPATH": str(HERE) + os.pathsep + os.environ.get("PYTHONPATH", "")}
    r = subprocess.run([sys.executable, str(tool), "selftest", *args], capture_output=True, text=True, env=env)
    return r.returncode, r.stdout + r.stderr


def main(argv):
    if "--selftest" in argv:
        cases = [
            ("a break the selftest sees", True, True, 1, "selftest FAIL  nothing to compile is not a pass: exit 0 (wanted 2)", True),
            ("a break nobody sees", True, True, 0, "selftest: 46 of 46 cases as they must be", False),
            ("a crash is not a notice", True, True, 1, "Traceback (most recent call last):", False),
            ("a scenario that did not run is no kill", True, True, 1,
             "selftest FAIL  coverage and control: not run, so not proven: libclang's Python binding is not installed", False),
            ("a kill beside a scenario that did not run is not proven either", True, True, 1,
             "selftest FAIL  coverage and control: not run, so not proven\nselftest FAIL  nothing to compile is not a pass: exit 0",
             False),
            ("the text moved", True, False, 1, "", False),
            ("the control survives", False, True, 0, "selftest: 46 of 46 cases as they must be", True),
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
            copy = pathlib.Path(d) / "check_api_use.py"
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
