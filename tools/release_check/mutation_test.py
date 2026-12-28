#!/usr/bin/env python3
"""Mutation-test the release check's own comparisons.

"A test that cannot be made to fail by the regression it names is not a
test." (AGENTS.md.) `release-check.sh selftest` is the only thing that says
the release check's comparisons can fail, and it is code too. This breaks the
check, one comparison at a time, and requires the selftest to notice every
break.

Each mutant below is a copy of the script with ONE comparison loosened: a
site no longer compared, a line no longer matched whole, a ctest summary
accepted with any number of suites. A mutant whose selftest still passes is
a comparison no test is looking at. A mutant that no longer applies means
the comparison moved, and the mutant must follow it. One control mutant
changes only a comment and must survive: a harness that fails every mutant
for free is caught too.

Each copy is laid out like the repository, because the script finds its root
two levels up from itself. Seconds; no build.

Usage: python3 tools/release_check/mutation_test.py
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
SCRIPT = HERE / "release-check.sh"
PLACE = "tools/release_check/release-check.sh"

# (name, old text, new text, how many times the old text must occur, must the selftest fail?)
MUTANTS = [
    ("a site agrees whatever it reads",
     '    if [ -n "$3" ] && [ "$2" = "$3" ]; then return 0; fi',
     '    if true; then return 0; fi', 1, True),
    ("a site that read nothing agrees with a version that reads nothing",
     '    if [ -n "$3" ] && [ "$2" = "$3" ]; then return 0; fi',
     '    if [ "$2" = "$3" ]; then return 0; fi', 1, True),
    ("README.md's backticks are no longer required",
     r'''s/^This is a `([0-9]+\.[0-9]+\.[0-9]+)`, pre-1\.0 library:$/\1/p' "$1/README.md"''',
     r'''s/^This is a.?([0-9]+\.[0-9]+\.[0-9]+).?, pre-1\.0 library:$/\1/p' "$1/README.md"''',
     1, True),
    ("README.md's line need not end at the colon",
     r'''pre-1\.0 library:$/\1/p' "$1/README.md"''',
     r'''pre-1\.0 library:/\1/p' "$1/README.md"''', 1, True),
    ("CMakeLists.txt's line need not end at the paren",
     r'''VERSION ([0-9]+\.[0-9]+\.[0-9]+)\)$/\1/p' "$1/CMakeLists.txt")''',
     r'''VERSION ([0-9]+\.[0-9]+\.[0-9]+)\)/\1/p' "$1/CMakeLists.txt")''', 1, True),
    ("an unreadable CMakeLists.txt version is not named as the problem",
     '    if [ -z "$v_cmake" ]; then', '    if false; then', 1, True),
    ("the CHANGELOG heading takes a hyphen for the dash",
     r'''\] — [0-9]{4}-[0-9]{2}-[0-9]{2}$/\1/p' "$1/CHANGELOG.md"''',
     r'''\] [-—] [0-9]{4}-[0-9]{2}-[0-9]{2}$/\1/p' "$1/CHANGELOG.md"''', 1, True),
    ("the newest CHANGELOG heading is not the one read",
     '"$1/CHANGELOG.md" | head -1)', '"$1/CHANGELOG.md")', 1, True),
    ("the tag name is not compared",
     '    if [ -n "$2" ] && [ "$v_cmake" != "$2" ]; then',
     '    if false; then', 1, True),
    ("the installed byoio.pc is not compared",
     '    for pair in "installed byoio.pc=$v_pc" "pkg-config --modversion byoio=$v_pkg" \\',
     '    for pair in "pkg-config --modversion byoio=$v_pkg" \\', 1, True),
    ("pkg-config is not asked",
     '    v_pkg=$(pkg-config --modversion byoio 2>/dev/null)', '    v_pkg=', 1, True),
    ("what pkg-config reports is not compared",
     '    for pair in "installed byoio.pc=$v_pc" "pkg-config --modversion byoio=$v_pkg" \\\n'
     '                "installed byoioConfigVersion.cmake=$v_cfg"; do',
     '    for pair in "installed byoio.pc=$v_pc" \\\n'
     '                "installed byoioConfigVersion.cmake=$v_cfg"; do', 1, True),
    ("the installed byoioConfigVersion.cmake is not compared",
     '                "installed byoioConfigVersion.cmake=$v_cfg"; do',
     '                ; do', 1, True),
    ("ctest: any number of suites passes",
     '    if [[ $line =~ $re ]]; then return 0; fi',
     '    if [[ $line == *"tests passed"* ]]; then return 0; fi', 1, True),
    ("ctest: the summary line is not matched whole",
     '    re="^100% tests passed(, 0 tests failed)? out of $EXPECT_SUITES$"',
     '    re="100% tests passed"', 1, True),
    ("ctest: the wording CTest 4.5 gives a clean run is refused",
     '    re="^100% tests passed(, 0 tests failed)? out of $EXPECT_SUITES$"',
     '    re="^100% tests passed, 0 tests failed out of $EXPECT_SUITES$"', 1, True),
    ("ctest: a failed test under a full percentage is not read",
     '    re="^100% tests passed(, 0 tests failed)? out of $EXPECT_SUITES$"',
     '    re="^100% tests passed.* out of $EXPECT_SUITES$"', 1, True),
    ("ctest: 25 suites are expected",
     'EXPECT_SUITES=26 ', 'EXPECT_SUITES=25 ', 1, True),
    ("a comparison rejects without saying why",
     '    return "$any"', '    return 1', 2, True),
    ("a rejection that says nothing is not reported",
     '        bad "$what: rejected with nothing said"', '        :', 1, True),
    # The control: nothing in selftest reads the header comment.
    ("CONTROL: a comment changes",
     "# A consumer's view of a release commit or tag, and the checks that keep this",
     "# A consumer's view of a release commit or tag", 1, False),
]


def findings(log):
    return [line for line in log.splitlines() if "!!!" in line]


def main():
    source = SCRIPT.read_bytes()
    text = source.decode("utf-8")
    work = pathlib.Path(tempfile.mkdtemp(prefix="byoio-release-check-mutants-"))
    wrong = 0
    clean = subprocess.run([str(SCRIPT), "selftest"], capture_output=True, text=True)
    if clean.returncode == 0:
        print("baseline: the selftest passes against the real script")
    else:
        print("baseline: the selftest FAILS against the real script; every mutant would fail for free")
        print(clean.stdout[-3000:])
        wrong += 1
    try:
        for n, (name, old, new, count, must_fail) in enumerate(MUTANTS, 1):
            if text.count(old) != count:
                print("  NOT APPLIED  %-70s (text found %d times, expected %d)" % (name, text.count(old), count))
                wrong += 1
                continue
            root = work / ("m%02d" % n)
            copy = root / PLACE
            copy.parent.mkdir(parents=True)
            copy.write_bytes(text.replace(old, new).encode("utf-8"))
            copy.chmod(0o755)
            run = subprocess.run([str(copy), "selftest"], capture_output=True, text=True)
            failed = run.returncode != 0
            if failed == must_fail:
                print("  %-12s %-70s by %d finding(s)" % ("killed" if must_fail else "survives", name, len(findings(run.stdout))))
            else:
                print("  %-12s %s" % ("SURVIVED" if must_fail else "KILLED", name))
                print(run.stdout[-3000:])
                wrong += 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print("%d mutants, %d as expected, %d wrong" % (len(MUTANTS), len(MUTANTS) - wrong, wrong))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
