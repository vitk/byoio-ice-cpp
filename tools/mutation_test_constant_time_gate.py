#!/usr/bin/env python3
"""Mutation-test the constant-time gate's own tests.

"A test that cannot be made to fail by the regression it names is not a
test." (AGENTS.md.) tools/test_constant_time_gate.py pins the rules of the
analyzer in check_constant_time.py; this breaks the analyzer, one rule at a
time, and requires at least one of those tests to notice every break.

Each mutant below is a small, deliberate change to the analyzer's source.
Several are bugs the analyzer really had while it was written (a conditional
branch that did not end a basic block; a register table that mapped %dl to
%rdi; a reporting pass guarded by the truth value of an empty set). A mutant
that no test kills is a rule nothing is testing; a mutant that no longer
applies means the rule moved, and the mutant must follow it.

Two controls must go unnoticed (CONTROLS). Every mutant being killed proves
something only if the tests do not fail on a change that cannot matter: a
suite that fails on any replaced module would kill all of them for free. A
control that fails tests is reported as NOTICED and fails the harness.

Usage: python3 tools/mutation_test_constant_time_gate.py [--full]
       --selftest   the harness against outcomes that are known (every
                    replaced module fails; every one passes; a pattern that no
                    longer applies), each of which it must reject. Runs no
                    test of the gate; CI runs it before the harness.
       --full also runs the end-to-end tests for each mutant (they compile the
               real header; about ten times slower). CI runs the default.
"""
import io
import os
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import check_constant_time as gate  # noqa: E402
import test_constant_time_gate as tests  # noqa: E402

SOURCE = os.path.join(HERE, "check_constant_time.py")

MUTANTS = [
    ("a conditional branch does not end a basic block", [
        ('        if ins.kind in ("jcc", "jmp", "jmp_ind", "ret") and k + 1 < n:',
         '        if ins.kind in ("jmp", "jmp_ind", "ret") and k + 1 < n:')]),
    ("8-bit register names built from the first letter", [
        ('    _FAMILIES[(_b[0] if _b in ("ax", "bx", "cx", "dx") else _b) + "l"] = (_r, False)',
         '    _FAMILIES[(_b[0] if len(_b) == 2 else _b) + "l"] = (_r, False)')]),
    ("alignment padding kept in the control flow graph", [
        ("    code = [i for i, ins in enumerate(instrs) if not _padding(ins)]",
         "    code = [i for i, ins in enumerate(instrs)]")]),
    ("reporting guarded by the truth value of an empty set", [
        ("            if found is not None:\n                found.add((i, kind, detail))",
         "            if found:\n                found.add((i, kind, detail))")]),
    ("calls allowed", [
        ('''                if target is None or not is_helper(target):
                    record(i, TAIL_CALL if ins.kind in ("jmp", "jcc") else CALL,
                           "target: " + (target or "an indirect target"))''',
         '''                if target is None or not is_helper(target):
                    pass''')]),
    ("a direct read of the compared bytes does not taint", [
        ("                src = i if key is None else st.get(key)",
         "                src = None if key is None else st.get(key)")]),
    ("setcc does not draw from EFLAGS", [
        ("                flag = st.get(FLAGS) if ins.uses_flags else None\n"
         "                put(st, ins.dst, _or(t, _or(flag, old)))",
         "                put(st, ins.dst, _or(t, old))")]),
    ("stack slots not tracked", [
        ('''        if _is_stack(op, rbp_is_fp):
            ins.reads.append((op, "s:" + op))
        elif not _stack_guard(op):
            ins.reads.append((op, None))''',
         '''        if not _stack_guard(op) and not _is_stack(op, rbp_is_fp):
            ins.reads.append((op, None))''')]),
    ("a narrow register write clears the register", [
        ("            old = st.get(ins.dst) if ins.dst is not None and (ins.rmw or ins.partial) else None",
         "            old = st.get(ins.dst) if ins.dst is not None and ins.rmw else None")]),
    ("push/pop channel removed", [
        ('''            if ins.special == "push":
                put(st, PUSHPOP, t)
            elif ins.special == "pop":
                put(st, ins.dst, _or(st.get(PUSHPOP), old))''',
         '''            if ins.special == "push":
                pass
            elif ins.special == "pop":
                put(st, ins.dst, None)''')]),
    ("single pass, no fixed point", [
        ("        if not changed:\n            break\n    found = set()",
         "        break\n    found = set()")]),
    ("string compares allowed", [
        ('''            if re.match(r"^(cmps|scas)", m):
                ins.struct = STRING
                continue''',
         '''            if re.match(r"^(cmps|scas)", m):
                continue''')]),
    ("cmov allowed", [
        ('''        if m.startswith("cmov"):
            ins.struct = CMOV
            ins.uses_flags = True''',
         '''        if m.startswith("cmov"):
            ins.uses_flags = True''')]),
    ("the stack canary counts as compared data", [
        ('    return op.startswith("%fs:") or op.startswith("%gs:")',
         "    return False")]),
    ("any store clears a stack slot", [
        ("            ins.partial = _store_width(ins) < 8",
         "            ins.partial = False")]),
    ("indirect jump: no successors", [
        ('''        if ins.kind == "jmp_ind":
            return list(range(nblocks))         # unknown target: anywhere''',
         '''        if ins.kind == "jmp_ind":
            return []''')]),
    ("indirect jump on data allowed", [
        ('            elif ins.kind == "jmp_ind" and t is not None:',
         '            elif False:')]),
    ("rbp never treated as the frame pointer", [
        ('''    rbp_is_fp = any(m == "mov" and o in (["%rsp", "%rbp"], ["%esp", "%ebp"])
                    for m, o in split)''',
         "    rbp_is_fp = False")]),
    ("zeroing idiom not recognized", [
        ('''    return mnem.endswith("xor") or re.match(r"^v?p?sub[bwdq]?$", mnem) is not None''',
         "    return False")]),
    ("xchg not modeled", [
        ('''            elif ins.special == "xchg":
                a, c = _reg_key(ins.ops[0]), _reg_key(ins.ops[1])
                a0, c0 = st.get(a), st.get(c)
                put(st, a, c0)
                put(st, c, a0)''',
         '''            elif ins.special == "xchg":
                pass''')]),
    ("the helper is not followed", [
        ('''                else:
                    reached.add(target)
                    st["r:rax"] = i             # the result is derived from the compared bytes''',
         '''                else:
                    pass''')]),
    ("unknown instruction without operands ignored", [
        ("        _exactly(ins, 2, at_least=True)\n        stem = _stem(m)",
         "        if not ops:\n            continue\n        _exactly(ins, 2, at_least=True)\n        stem = _stem(m)")]),
    ("unrecognized operands ignored", [
        ('''    m = _REGISTER.match(op)
    if not m:
        raise GateError("unrecognized operand %r in %r" % (op, ins.text))''',
         '''    m = _REGISTER.match(op)
    if not m:
        return'''),
        ('''    m = _REGISTER.match(op)
    if not m:
        raise GateError("unrecognized destination %r in %r" % (op, ins.text))''',
         '''    m = _REGISTER.match(op)
    if not m:
        return None''')]),
    ("cdq not modeled", [
        ('''            elif ins.special == "signext":
                put(st, "r:rdx", _or(st.get("r:rdx"), st.get("r:rax")))''',
         '''            elif ins.special == "signext":
                pass''')]),
    ("jcxz/loop read rcx only as a flag condition", [
        ('''            ins.cond = ["r:rcx"] + ([FLAGS] if m != "loop" else [])''',
         '''            pass''')]),
    ("unreachable block assumed clean", [
        ("            return {} if b == 0 else dict.fromkeys(keys, code[0])",
         "            return {}")]),
    ("helper matched by substring", [
        ("    return HELPER_SYMBOL.search(symbol) is not None",
         '    return "fixed_time_equal" in symbol')]),
    ("relocation addend kept", [
        ('            cur[-1].reloc = re.sub(r"[+-]0x[0-9a-f]+$", "", m.group(2))',
         "            cur[-1].reloc = m.group(2)")]),
    ("only the first code section is read (objdump -j .text)", [
        ("    units, cur = {}, None", "    units, cur, done = {}, None, False"),
        ('''        if cur is None or raw.startswith("Disassembly of section "):
            continue''',
         '''        if raw.startswith("Disassembly of section "):
            done = True
        if done or cur is None:
            continue''')]),
    ("SSE cmpsd is not treated as a compare", [
        ('    "ucomisd", "vcomiss", "vcomisd", "vucomiss", "vucomisd", "cmpss", "cmpsd",',
         '    "ucomisd", "vcomiss", "vcomisd", "vucomiss", "vucomisd",'),
        ('"vucomisd", "cmpss", "cmpsd", "vcmpss",', '"vucomisd", "vcmpss",')]),
    ("unparseable objdump line ignored", [
        ('''        if raw.strip():
            raise GateError("unrecognized objdump line: %r" % raw)''',
         "        pass")]),
    ("read-modify-write instructions treated as pure writes", [
        ("        ins.rmw = ((not zero and not _PURE_DST.match(m) and not vex3)\n"
         "                   or _NOT_PURE.match(m) is not None or ins.masked)",
         "        ins.rmw = False")]),
    # --- found on the runner, 2026-12-05 -----------------------------------
    ("rip-relative comment kept in the operand", [
        ('    toks = text.split("#", 1)[0].split()', "    toks = text.split()")]),
    ("brace suffixes not stripped from operands", [
        ('    ops = [_BRACES.sub("", op) for op in _split_operands(rest)] if rest else []',
         "    ops = _split_operands(rest) if rest else []")]),
    ("a zeroing mask treated as a merge mask", [
        ("            if not any(zeroing for _, zeroing in masks):",
         "            if True:")]),
    ("a merge mask treated as a full overwrite", [
        ("            if not any(zeroing for _, zeroing in masks):",
         "            if False:")]),
    ("the write mask is not read", [
        ('                    _read(ins, "%" + name, rbp_is_fp)',
         "                    pass")]),
    ("kortest does not set EFLAGS", [
        ('    "vpcmpestri", "vpcmpestrm", "ktest", "kortest", "vcmpss", "vcmpsd",',
         '    "vpcmpestri", "vpcmpestrm", "vcmpss", "vcmpsd",')]),
    ("ptest is not treated as a compare", [
        ('    "ptest", "vptest", "vtestps", "vtestpd", "pcmpestri", "pcmpestrm",',
         '    "pcmpestri", "pcmpestrm",'),
        ('{"cmp", "test", "ktest", "kortest", "ptest", "vptest", "vtestps",\n'
         '             "vtestpd", "comiss",',
         '{"cmp", "test", "ktest", "kortest",\n'
         '             "comiss",')]),
    ("the 32-bit suffix is never 'd'", [
        ('    return mnem[:-1] if mnem[-1:] in "bwlqd" and mnem[:-1] in _FLAG_SETTERS else mnem',
         '    return mnem[:-1] if mnem[-1:] in "bwlq" and mnem[:-1] in _FLAG_SETTERS else mnem')]),
    ("a three-operand compare reads only its first source", [
        ('''            if len(ops) >= 3:                     # imm, src, src, dst: vcmpsd $0,%xmm1,%xmm2,%xmm3
                for op in ops[:-1]:''',
         '''            if len(ops) >= 3:                     # imm, src, src, dst: vcmpsd $0,%xmm1,%xmm2,%xmm3
                for op in ops[:1]:''')]),
]

# Changes the tests must NOT notice. Every mutant above being killed proves the
# tests see each rule only if they are blind to what cannot matter: a suite
# that fails on any replaced module (an identity compared across modules, an
# import that only works the first time) kills all of them for free. A control
# that is noticed is reported as NOTICED and fails the harness: until it is
# fixed, no kill above means anything. --selftest runs the harness against
# outcomes that are known, this one included.
CONTROLS = [
    ("CONTROL: a comment is reworded", [
        ('# Three entry points, because the compiler generates three different shapes:',
         '# Three entry points: the compiler generates three shapes.')]),
    ("CONTROL: a name nothing reads is added", [
        ('import tempfile\n', 'import tempfile\n_CONTROL = 1  # nothing reads this\n')]),
]


def leaves(suite):
    """The test cases in a suite of suites of cases."""
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            for case in leaves(item):
                yield case
        else:
            yield item


def run(module, full):
    """Run the gate's tests with the analyzer replaced by `module` -- all of
    them, or everything but the end-to-end ones. A TestSuite empties itself
    when run, so it is assembled anew every time.
    -> (number of tests that failed, the runner's output)."""
    tests.gate = module
    plan = unittest.TestSuite(c for c in leaves(unittest.defaultTestLoader.loadTestsFromModule(tests))
                              if full or ".EndToEnd." not in c.id())
    out = io.StringIO()
    result = unittest.TextTestRunner(stream=out, verbosity=0).run(plan)
    return len(result.failures) + len(result.errors), out.getvalue()


def tests_run(output):
    """'Ran 62 tests in 0.4s' -> 62."""
    import re
    m = re.search(r"^Ran (\d+) test", output, re.M)
    return int(m.group(1)) if m else 0


def evaluate(source, full, run_tests=run):
    """One pass of the harness over `source`, the analyzer with `run_tests` in
    place of its tests. -> (exit status, output lines)."""
    out = []
    failed, baseline = run_tests(gate, full)
    out.append("baseline: %d tests against the real analyzer, %d failed"
               % (tests_run(baseline), failed))
    if failed:
        out.append(baseline[-3000:])
        return 1, out

    def module_with(edits):
        """(the source with `edits` applied and executed, None) or (None, how
        often the first pattern that did not apply was found)."""
        src = source
        for old, new in edits:
            if src.count(old) != 1:
                return None, src.count(old)
            src = src.replace(old, new)
        module = types.ModuleType("check_constant_time_mutant")
        module.__file__ = SOURCE
        exec(compile(src, SOURCE, "exec"), module.__dict__)
        return module, None

    survivors, unapplied, noticed, controls_unapplied = [], [], [], []
    for name, edits in MUTANTS:
        module, count = module_with(edits)
        if module is None:
            out.append("  NOT APPLIED  %-62s (pattern found %d times)" % (name, count))
            unapplied.append(name)
        else:
            failed, _ = run_tests(module, full)
            if failed:
                out.append("  killed       %-62s by %d test(s)" % (name, failed))
            else:
                out.append("  SURVIVED     %s" % name)
                survivors.append(name)
    for name, edits in CONTROLS:
        module, count = module_with(edits)
        if module is None:
            out.append("  NOT APPLIED  %-62s (pattern found %d times)" % (name, count))
            controls_unapplied.append(name)
            continue
        failed, _ = run_tests(module, full)
        if failed:
            out.append("  NOTICED      %-62s by %d test(s)" % (name, failed))
            noticed.append(name)
        else:
            out.append("  unnoticed    %s" % name)
    tests.gate = gate
    out.append("%d mutants, %d killed, %d survived, %d not applied; "
               "%d controls, %d unnoticed (as they must be), %d noticed, %d not applied"
               % (len(MUTANTS), len(MUTANTS) - len(survivors) - len(unapplied),
                  len(survivors), len(unapplied),
                  len(CONTROLS), len(CONTROLS) - len(noticed) - len(controls_unapplied),
                  len(noticed), len(controls_unapplied)))
    return (1 if survivors or unapplied or noticed or controls_unapplied else 0), out


def selftest():
    """The harness against outcomes that are known, with its tests replaced
    so nothing is compiled or run. Each must be rejected for the one reason
    it is about: where a pattern is missing, every other mutant is killed and
    the controls go unnoticed, so that nothing but the missing pattern can
    make the harness exit 1. (A scenario rejected for another reason is how
    this selftest passed twice while it was written.)"""
    with open(SOURCE) as f:
        source = f.read()
    ran = "Ran 1 test in 0.0s"

    def passes(module, full):
        return 0, ran

    def fails_all(module, full):
        return 1, ran

    def fails_replacements(module, full):
        # The realistic failure: the real analyzer passes, every replaced
        # module fails -- the control included.
        return (0, ran) if module is gate else (1, ran)

    def healthy_except(mutants_applied):
        """What a healthy run looks like to the harness when `mutants_applied`
        of the mutants compile: each one that runs fails a test, and each
        control, which runs after them, passes."""
        calls = []

        def run_tests(module, full):
            if module is gate:
                return 0, ran
            calls.append(module)
            return (1, ran) if len(calls) <= mutants_applied else (0, ran)
        return run_tests

    def gone(pattern):
        """`pattern` with a space inside it, so that it no longer occurs in
        the source it was taken from."""
        cut = len(pattern) // 2
        return pattern[:cut] + " " + pattern[cut:]

    VERDICTS = ("  killed", "  SURVIVED", "  NOT APPLIED", "  NOTICED", "  unnoticed")

    def shows(marker):
        return lambda status, out: status == 1 and any(marker in line for line in out)

    scenarios = [  # (name, source, the tests, what counts as rejection, said how)
        ("the real analyzer's own tests fail", source, fails_all,
         lambda status, out: status == 1 and not any(l.startswith(VERDICTS) for l in out),
         "exit 1 before any verdict"),
        ("the tests fail on every replaced module, the control included",
         source, fails_replacements, shows("NOTICED"), "a NOTICED line"),
        ("the tests pass on every replaced module, the mutants included",
         source, passes, shows("SURVIVED"), "a SURVIVED line"),
        ("a mutant's pattern is no longer in the analyzer",
         source.replace(MUTANTS[0][1][0][0], gone(MUTANTS[0][1][0][0])),
         healthy_except(len(MUTANTS) - 1), shows("NOT APPLIED"), "a NOT APPLIED line"),
        ("a control's pattern is no longer in the analyzer",
         source.replace(CONTROLS[0][1][0][0], gone(CONTROLS[0][1][0][0])),
         healthy_except(len(MUTANTS)), shows("NOT APPLIED"), "a NOT APPLIED line"),
    ]
    rejected = 0
    for name, src, run_tests, is_rejected, how in scenarios:
        status, out = evaluate(src, False, run_tests)
        if is_rejected(status, out):
            rejected += 1
            print("selftest OK: %s -- rejected (%s)" % (name, how))
        else:
            print("selftest FAILED: %s -- not rejected (exit %d, expected %s):"
                  % (name, status, how))
            print("\n".join(out[-25:]))
    print("selftest: %d scenarios, %d rejected" % (len(scenarios), rejected))
    return 0 if rejected == len(scenarios) else 1


def main(argv):
    if "--selftest" in argv:
        return selftest()
    full = "--full" in argv
    with open(SOURCE) as f:
        source = f.read()
    status, out = evaluate(source, full)
    print("\n".join(out))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
