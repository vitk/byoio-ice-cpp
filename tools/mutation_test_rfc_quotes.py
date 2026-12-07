#!/usr/bin/env python3
"""Mutation-test the quotation gate's own selftest, and put its control to the proof.

"A test that cannot be made to fail by the regression it names is not a
test." (AGENTS.md.) `check_rfc_quotes.py selftest` is the only thing that says
the gate can report a quotation, and it is code too. This breaks the gate, one
rule at a time, and requires the selftest to notice every break.

The gate's negative control is a check as well. So for every mutant that would
let a broken quotation through, the control must say NOT noticed when the gate
with that mutant is put to it: the control breaks three accepted quotations in
a copy of the real tree (a word inserted, a letter's case changed, a piece
hidden behind an elision), and a gate with that mutant reports too few of
them. A mutant that touches something else must leave the control passing. One
control mutant changes only a comment and must go unnoticed by both.

A mutant that no longer applies means the code moved, and the mutant must
follow it. `--selftest` runs the harness's own judgement on outcomes that are
known; CI runs it first.

The control half reads the real tree against the RFC cache: without the cache
(python3 tools/rfc_tool.py fetch --all), or on a tree the gate does not find
clean, this exits 2 and says so.

Usage: python3 tools/mutation_test_rfc_quotes.py [--selftest] [--tool PATH]
"""
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
TOOL = HERE / "check_rfc_quotes.py"
CACHE = HERE / "rfcs/cache"

# (name, old text, new text). Every one must make the selftest FAIL, the control excepted.
MUTANTS = [
    # -- the verdict --
    ("exit 0 whatever happened",
     "    if findings:\n        return 1, findings, passed\n",
     "    if findings:\n        return 0, findings, passed\n"),
    ("case is forgiven",
     '        return phrase in self.plain or LOOSE.sub("", phrase) in self.loose\n',
     '        return phrase in self.plain or LOOSE.sub("", phrase) in self.loose or phrase.lower() in self.lower\n'),
    ("any cached document clears a quotation",
     "            anywhere = not labels  # a section reference and no document: any cached one\n"
     "            if anywhere:\n"
     "                labels = list(docs)\n",
     "            anywhere = not labels\n"
     "            if True:\n"
     "                labels = list(docs)\n"),
    ("a section reference alone does not attribute",
     "            anywhere = not labels  # a section reference and no document: any cached one\n",
     "            anywhere = False\n"),
    ("a quotation in a block that cites nothing is checked against every document",
     "            if not quotes or not (labels or has_section):\n",
     "            if not quotes:\n"),
    ("a draft's file name is not a citation",
     "    labels += DRAFT.findall(text)\n",
     "    labels += []\n"),
    ("a citation split by a line wrap is not read",
     'RFC_LIST = re.compile(r"' + r'\bRFCs?\s*((?:\d{4}(?:\s*(?:,|/|and|or|&)\s*)?)+)' + '")\n',
     'RFC_LIST = re.compile(r"' + r'\bRFCs?\s?((?:\d{4}(?:\s*(?:,|/|and|or|&)\s*)?)+)' + '")\n'),
    ("two words are a quotation",
     "MIN_WORDS = 3\n",
     "MIN_WORDS = 2\n"),
    ("an RFC that is not cached is no complaint",
     "    if uncached:\n",
     "    if False:\n"),
    ("--min is not enforced",
     "    if checked < minimum:\n",
     "    if False:\n"),
    ("a quotation is reported at the first line of its block",
     '                line = text.count("\\n", 0, unit.start + offset) + 1\n',
     '                line = text.count("\\n", 0, unit.start) + 1\n'),
    # -- what is forgiven --
    ("page junk is kept",
     '        text = PAGE_JUNK.sub("", raw)\n',
     "        text = raw\n"),
    ("hyphens and quote marks inside a quotation are compared",
     'LOOSE = re.compile(r"-' + r'\s*|[' + "'" + '\\' + '"' + ']' + '")\n',
     'LOOSE = re.compile(r"(?!)")\n'),
    ("an elision is never checked",
     "    if not ELISION.search(phrase):\n"
     "        return False, None\n",
     "    if ELISION.search(phrase):\n"
     "        return True, []\n"),
    ("a full stop that ends the quotation is not forgiven",
     '        if phrase.endswith("."):\n'
     "            forms.append(phrase[:-1])\n",
     "        if False:\n"
     "            forms.append(phrase[:-1])\n"),
    ("the first letter's case is not forgiven",
     "        forms = [phrase, first_case_flipped(phrase)]\n",
     "        forms = [phrase]\n"),
    ("the comment marks inside a wrapped quotation are kept",
     '    return DECORATION.sub(" ", raw) if kind in ("cpp", "py", "hash") else raw\n',
     "    return raw\n"),
    # -- what is read as a comment --
    ("a string literal is a comment",
     "        elif c == '\"':\n"
     "            i += 1\n"
     "            while i < n and text[i] != '\"':\n"
     '                i += 2 if text[i] == "\\\\" else 1\n'
     "            i += 1\n",
     "        elif c == '\"':\n"
     "            i += 1\n"),
    ("a digit separator is a character literal",
     '''        elif c == "'" and i > 0 and text[i - 1] in DIGITS and text[i + 1:i + 2] in DIGITS:\n''',
     '''        elif c == "'" and False:\n'''),
    ("a trailing comment joins the comment above it",
     "        if whole_line and run and not text[run[1]:start].strip():\n",
     "        if run:\n"),
    ("a quoted scalar's # starts a comment",
     "        elif c in \"\\\"'\":\n"
     "            quote = c\n",
     "        elif c in \"\\\"'\":\n"
     "            quote = None\n"),
    ("a docstring is not read",
     '        units.append(Unit(path, start, text[start:end], "pydoc"))\n',
     "        pass\n"),
    ("inline code is prose",
     '    return INLINE_CODE.sub(lambda m: " " * len(m.group(0)), text)\n',
     "    return text\n"),
    ("fenced code is prose",
     "        elif m:\n"
     "            flush()\n"
     "            fence = m.group(1)\n",
     "        elif False:\n"
     "            flush()\n"
     "            fence = m.group(1)\n"),
    ("a Markdown paragraph is dropped at a blank line",
     "        elif not line.strip():\n"
     "            flush()\n",
     "        elif not line.strip():\n"
     "            run = None\n"),
    ("a list item does not start a block of its own",
     "            starts = run is None or LIST_ITEM.match(line) or (BLOCKQUOTE.match(line) and not quoted)\n",
     "            starts = run is None\n"),
    # the control: a comment, and nothing else
    ("CONTROL a comment only",
     "# Page headers and footers would otherwise sit inside a sentence that spans\n",
     "# Page headers and footers sit inside a sentence that spans\n"),
]


# The control must fail under every mutant but these. What they touch is not
# what the control breaks: two exit paths, the rule for a block that names no
# document (the broken quotations are in no document at all), and three ways of
# reading literals, which the quotations the control breaks do not sit after.
LEAVES_CONTROL_ALONE = {
    "CONTROL a comment only",
    "any cached document clears a quotation",
    "an RFC that is not cached is no complaint",
    "--min is not enforced",
    "a string literal is a comment",
    "a digit separator is a character literal",
    "a quoted scalar's # starts a comment",
}


def run(tool, args):
    r = subprocess.run([sys.executable, str(tool), *args], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def judge_selftest(name, applied, status, output):
    """(accepted, reason): did the selftest give the verdict every mutant must get, a FAIL?"""
    if not applied:
        return False, "the text no longer occurs in the tool: the code moved, and the mutant must follow it"
    if status == 0:
        return False, "UNNOTICED: the selftest still passes with this break"
    if "selftest FAIL" not in output:
        return False, "not a notice: the selftest exited non-zero without naming a scenario"
    return True, "noticed"


def judge_control(name, must_break, applied, status, output):
    """(accepted, reason): did the control give the verdict this mutant must get?"""
    if not applied:
        return False, "the text no longer occurs in the tool: the code moved, and the mutant must follow it"
    if must_break:
        if status == 0:
            return False, "UNNOTICED: the control still passes with a gate that lets a broken quotation through"
        if "control NOT noticed" not in output and "is not clean to begin with" not in output:
            return False, "not a notice: the control exited non-zero without saying what it saw"
        return True, "the control failed on it, as it must"
    if status != 0:
        return False, "the control was failed by a mutant that does not touch what the control breaks"
    return True, "the control still passes, as it must"


def first_line(output):
    lines = [l for l in output.split("\n") if l.startswith("control")]
    return lines[0][:160] if lines else "(the control printed nothing)"


def main(argv):
    if "--selftest" in argv:
        # (judge, name, what the judge is asked, did the mutant's text apply, exit, output, accepted?)
        scenarios = [
            (judge_selftest, "a break the selftest sees", True, True, 1, "selftest FAIL  case is not forgiven: exit 0 (wanted 1)", True),
            (judge_selftest, "a break nobody sees", True, True, 0, "selftest: 46 of 46 cases as they must be", False),
            (judge_selftest, "a crash is not a notice", True, True, 1, "Traceback (most recent call last):", False),
            (judge_selftest, "the text moved", True, False, 1, "", False),
            (judge_control, "the control survives a mutant it must survive", False, True, 0, "control noticed: the gate reported 3 of 3", True),
            (judge_control, "the control is failed by a mutant it need not fear", False, True, 1, "control NOT noticed: the gate reported 2 of 3", False),
            (judge_control, "the control notices a gate that lets a quotation through", True, True, 1, "control NOT noticed: the gate reported 2 of 3", True),
            (judge_control, "the control passes a gate that lets a quotation through", True, True, 0, "control noticed: the gate reported 3 of 3", False),
            (judge_control, "a control that exits 2 without saying why is not a notice", True, True, 2, "check_rfc_quotes.py: no cached text", False),
        ]
        bad = 0
        for judge, name, asked, applied, status, output, want in scenarios:
            ok, reason = (judge(name, applied, status, output) if judge is judge_selftest
                          else judge(name, asked, applied, status, output))
            good = ok == want
            bad += not good
            print(f"{'ok  ' if good else 'FAIL'}  {name}: judged {'accepted' if ok else 'rejected'} -- {reason}")
        print(f"selftest: {len(scenarios) - bad} of {len(scenarios)} outcomes judged as they must be")
        return 1 if bad else 0
    tool = pathlib.Path(argv[argv.index("--tool") + 1]) if "--tool" in argv else TOOL
    source = tool.read_text()
    cached = sorted(CACHE.glob("*.txt")) if tool == TOOL else sorted(tool.parent.glob("rfcs/cache/*.txt"))
    if not cached:
        print(f"no cached RFC text under {CACHE}: run python3 tools/rfc_tool.py fetch --all first")
        return 2
    bad = 0
    with tempfile.TemporaryDirectory() as d:
        for name, old, new in MUTANTS:
            must_break = name not in LEAVES_CONTROL_ALONE
            copy = pathlib.Path(d) / "check_rfc_quotes.py"
            applied = source.count(old) == 1
            copy.write_text(source.replace(old, new) if applied else source)
            status, output = run(copy, ["selftest"])
            if name.startswith("CONTROL"):
                ok, reason = judge_control(name, False, applied, status, output)
                ok, reason = ok, "the selftest still passes, as it must" if ok else reason
            else:
                ok, reason = judge_selftest(name, applied, status, output)
            bad += not ok
            seen = sorted(set(__import__("re").findall(r"selftest FAIL  (.*?): exit", output)))
            print(f"{'ok  ' if ok else 'FAIL'}  {name}: {reason}" + (f" -- by: {'; '.join(seen[:4])}" if seen else ""))
            if not applied:
                continue
            cstatus, coutput = run(copy, ["control", "--root", str(tool.parent.parent), "--cache", str(cached[0].parent)])
            cok, creason = judge_control(name, must_break, applied, cstatus, coutput)
            bad += not cok
            print(f"       control {'ok  ' if cok else 'FAIL'}: {creason} -- {first_line(coutput)}")
    print("every break noticed, the control as it must be" if not bad
          else f"{bad} verdict(s) not as they must be")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
