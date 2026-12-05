#!/usr/bin/env python3
"""Verify that byoio::stun::fixed_time_equal compiles to code whose control
flow does not depend on the bytes being compared.

WHY A SCRIPT AND NOT A UNIT TEST: constant-time-ness is a property of the
OPTIMIZED MACHINE CODE, not of the source. std::equal and an XOR-fold are
functionally identical, so no behavioral test can tell them apart -- this was
confirmed empirically (a std::equal mutation passed every unit test).

METHOD: compile noinline wrappers around the real helper with a production
optimization level, disassemble them, and run a taint analysis over the
instructions of every function involved:

  * A register (or stack slot) is TAINTED once it has received a value read
    from memory that is not the function's own stack frame -- i.e. the bytes
    being compared -- and stays tainted through every instruction that
    computes from it, including the trip through EFLAGS (compare -> setcc ->
    register -> compare). A write of an untainted value clears it.
  * A conditional jump, an indirect jump or a conditional move whose condition
    is tainted is a data-dependent branch: the timing reveals WHERE the inputs
    differ.
  * Any call is rejected outright. A callee's control flow is invisible here,
    and a call to memcmp/bcmp is exactly how a short-circuiting compare
    reappears after the compiler is done with std::equal. The one callee the
    gate follows is fixed_time_equal itself (unoptimized and size-optimized
    builds keep it out of line): it is analyzed like a wrapper.
  * String compares (cmps/scas, with or without `rep`) are rejected: the
    iteration count of `repe cmpsb` IS the length of the matching prefix.

The analysis is done on the disassembly, so it does not depend on inputs: it
covers every path, not only the ones a test happens to execute. It is
compiler- and flag-dependent, which is why it does not gate the normal suite;
CI runs it on every push. Anything the parser does not recognize fails the
gate (a format it cannot read must never read as "no violations").

Scope: x86-64 AT&T syntax as printed by `objdump -dr -M att` (GNU binutils),
every code section. Baseline x86-64 through AVX-512: masked writes and
embedded broadcasts are read as what they are.

Usage: tools/check_constant_time.py [compiler] [flags]
       default: clang++ -O2 (the CI release configuration)
       INCLUDE=<dir>   override the include root, to check a mutated copy
                       (tools/constant_time_negative_control.sh uses this to
                       prove the gate discriminates)

Exit status: 0 if every function is clean, 1 on any violation, 2 if the gate
could not analyze the code.

tools/test_constant_time_gate.py holds the analyzer's own tests.
"""
import os
import re
import shlex
import subprocess
import sys
import tempfile

# --------------------------------------------------------------------------
# The probe
# --------------------------------------------------------------------------

# Three entry points, because the compiler generates three different shapes:
# the generic loop for a length known only at run time, and the fully
# unrolled/vectorized code for the two MAC lengths the library actually
# compares (HMAC-SHA1: 20 bytes, HMAC-SHA256: 32 bytes).
PROBE = r"""#include "byoio/stun/integrity.hpp"

extern "C" __attribute__((noinline)) bool real_compare(const std::byte* a,
                                                        const std::byte* b, std::size_t n) {
    return byoio::stun::fixed_time_equal(a, b, n);
}
extern "C" __attribute__((noinline)) bool real_compare_sha1(const std::byte* a,
                                                            const std::byte* b) {
    return byoio::stun::fixed_time_equal(a, b, 20);
}
extern "C" __attribute__((noinline)) bool real_compare_sha256(const std::byte* a,
                                                              const std::byte* b) {
    return byoio::stun::fixed_time_equal(a, b, 32);
}
"""

PROBES = ("real_compare", "real_compare_sha1", "real_compare_sha256")

BRANCH = "data-dependent branch"
INDIRECT = "indirect jump through loaded data"
CALL = "call"
TAIL_CALL = "tail call"
STRING = "string-compare"
CMOV = "cmov"

# The helper's identifier inside its mangled name. It appears verbatim in
# Itanium (...4stun16fixed_time_equalE...) and MSVC (...?fixed_time_equal@stun@
# byoio@@...) names alike.
HELPER_SYMBOL = re.compile(r"(?<![A-Za-z_])fixed_time_equal(?![a-z0-9_])")


class GateError(Exception):
    """The gate could not analyze this code. Fails closed: never a pass."""


def is_helper(symbol):
    return HELPER_SYMBOL.search(symbol) is not None


# --------------------------------------------------------------------------
# Parsing objdump output
# --------------------------------------------------------------------------

_SYMBOL_RE = re.compile(r"^[0-9a-f]+ <([^>]+)>:$")
_INSTR_RE = re.compile(r"^\s*([0-9a-f]+):\t(.*)$")
_RELOC_RE = re.compile(r"^\s*[0-9a-f]+:\s+(R_X86_64_\w+)\s+(\S+)")
_TARGET_RE = re.compile(r"([0-9a-f]+) <[^>]*>$")
_REGISTER = re.compile(r"^%([a-z0-9]+)$")

# Instruction prefixes objdump prints as separate words before the mnemonic.
_PREFIXES = {"lock", "rep", "repe", "repz", "repne", "repnz", "bnd", "notrack",
             "data16", "rex", "rex.w", "cs", "ds", "es", "fs", "gs", "ss",
             "addr32"}

# Near forms of the unconditional transfers, printed with a suffix by some
# binutils versions.
_ALIASES = {"callq": "call", "jmpq": "jmp", "jmpl": "jmp"}

# Instructions without operands that have no effect on data: CET landing pads,
# flag and barrier instructions. Anything else without operands is unmodeled
# and fails the gate.
_INERT = {"endbr64", "endbr32", "clc", "stc", "cmc", "cld", "std", "lfence",
          "mfence", "sfence", "vzeroupper"}

# Instructions whose EFLAGS result reflects their operands' values.
_FLAG_SETTERS = {
    "cmp", "test", "add", "sub", "adc", "sbb", "and", "or", "xor", "neg",
    "inc", "dec", "imul", "mul", "idiv", "div", "shl", "sal", "shr", "sar",
    "rol", "ror", "shld", "shrd", "bt", "bts", "btr", "btc", "bsf", "bsr",
    "tzcnt", "lzcnt", "cmpxchg", "xadd", "comiss", "comisd", "ucomiss",
    "ucomisd", "vcomiss", "vcomisd", "vucomiss", "vucomisd", "cmpss", "cmpsd",
    "ptest", "vptest", "vtestps", "vtestpd", "pcmpestri", "pcmpestrm",
    "vpcmpestri", "vpcmpestrm", "ktest", "kortest", "vcmpss", "vcmpsd",
    "vcmpps", "vcmppd",
}

# Instructions that only compare: every operand is read, nothing is written
# except by the three-operand AVX forms, which also write their mask.
_COMPARES = {"cmp", "test", "ktest", "kortest", "ptest", "vptest", "vtestps",
             "vtestpd", "comiss", "comisd", "ucomiss", "ucomisd", "vcomiss",
             "vcomisd", "vucomiss", "vucomisd", "cmpss", "cmpsd", "vcmpss",
             "vcmpsd", "vcmpps", "vcmppd"}

# Read-modify-write instructions with a single operand.
_UNARY_RMW = re.compile(r"^(inc|dec|neg|not|bswap)[bwlq]?$")

# Instructions whose LAST operand is written without being read (a pure
# destination). Every other instruction is treated as read-modify-write: the
# old destination counts as a source. That is the conservative default -- the
# SSE2 two-operand forms (por %xmm3,%xmm2) really do read their destination --
# so this list only needs the instructions that would otherwise cause false
# positives, chiefly the moves.
# Deliberately NOT here: movsd/movss (they merge into the old destination),
# cvtsi2* (same), and cmovcc (it keeps the old destination when the condition
# is false).
_PURE_DST = re.compile(
    r"(v?mov[a-z0-9]*|lea[ql]?|set[a-z]+|[vp]?movmsk[bp]d?|v?pextr[bdqw]|"
    r"vp?broadcast[a-z]*|v?insert[a-z]*|v?extract[a-z]*|v?pmov[a-z0-9]*|"
    r"popcnt|andn|bzhi|shlx|shrx|sarx|rorx|bextr|pdep|pext|v?pslldq|v?psrldq)$")
_NOT_PURE = re.compile(r"^v?(movsd|movss|movlps|movhps|movlpd|movhpd|movlhps|movhlps)$")

# Three-operand forms that still read their destination.
_RMW_3OP = {"shld", "shrd", "palignr", "pinsrb", "pinsrw", "pinsrd", "pinsrq",
            "cmpxchg", "cmpxchg8b", "cmpxchg16b"}

# Taint keys: "r:<register family>", "s:<stack slot text>", FLAGS (EFLAGS),
# PUSHPOP (the stack slot push writes and pop reads).
FLAGS = "f"
PUSHPOP = "p"

_GPR64 = ("rax rbx rcx rdx rsi rdi rbp rsp").split()
_FAMILIES = {}
for _r in _GPR64:
    _b = _r[1:]
    _FAMILIES[_r] = (_r, True)             # 64-bit write
    _FAMILIES["e" + _b] = (_r, True)       # 32-bit write zero-extends
    _FAMILIES[_b] = (_r, False)            # 16-bit write keeps the upper bits
    # 8-bit low: %al/%bl/%cl/%dl, but %sil/%dil/%bpl/%spl
    _FAMILIES[(_b[0] if _b in ("ax", "bx", "cx", "dx") else _b) + "l"] = (_r, False)
    if _b[0] in "abcd":
        _FAMILIES[_b[0] + "h"] = (_r, False)
_R8_15 = re.compile(r"^r(\d+)([bwd])?$")
_VEC = re.compile(r"^([xyz])mm(\d+)$")
_OTHER_REG = re.compile(r"^(mm[0-7]|k[0-7]|st\([0-7]\))$")
_SIZES = {"b": 1, "w": 2, "l": 4, "q": 8}
_BASE_REGS = re.compile(r"%([a-z0-9]+)")


class Instr(object):
    """One instruction of the disassembly, with its effect on taint."""

    def __init__(self, addr, text):
        self.addr = addr            # hex string, as printed
        self.text = text            # mnemonic + operands, as printed
        self.reloc = None           # symbol of a relocation against this instruction
        self.mnem = None
        self.ops = []
        # Filled in by _semantics():
        self.kind = "other"         # other | jcc | jmp | jmp_ind | ret | call
        self.target = None          # hex string: local branch target
        self.indirect = False       # branch through a register
        self.cond = []              # taint keys that make this branch data-dependent
        self.struct = None          # CALL | TAIL_CALL | STRING | CMOV
        self.reads = []             # (operand text, taint key) read; key None = the compared bytes themselves
        self.dst = None             # taint key written
        self.dst_op = ""            # operand text of the destination
        self.partial = False        # the write keeps part of the old value
        self.rmw = False            # the old destination is also a source
        self.sets_flags = False
        self.uses_flags = False     # setcc/cmovcc: result drawn from EFLAGS
        self.special = None         # push | pop | leave | xchg | signext | muldiv
        self.masked = False         # merge-masked write: keeps part of the old destination


def _split_operands(s):
    """'0x4(%rsi,%rcx,1), %r9d' -> ['0x4(%rsi,%rcx,1)', '%r9d']."""
    ops, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise GateError("unbalanced parentheses in %r" % s)
        if ch == "," and depth == 0:
            ops.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        ops.append(cur.strip())
    return ops


# AVX-512 operand suffixes: a write mask (%ymm0{%k1}), zeroing ({z}), an
# embedded broadcast ((%rsp){1to8}), a rounding mode ({rz-sae}).
_BRACES = re.compile(r"\{[^}]*\}")
_MASK_REG = re.compile(r"\{%([a-z0-9]+)\}")


def _split_instr(text):
    """'vmovdqa 0x0(%rip),%ymm1  # 37 <f+0x37>' -> ('vmovdqa', ['0x0(%rip)', '%ymm1']);
    'data16 cs nopw 0x0(%rax,%rax,1)' -> ('nopw', ['0x0(%rax,%rax,1)']).
    objdump appends the target address of a rip-relative operand as a
    comment; brace suffixes are returned separately by _masks()."""
    toks = text.split("#", 1)[0].split()
    i = 0
    while i < len(toks) and toks[i].lower() in _PREFIXES:
        i += 1
    if i == len(toks):
        raise GateError("instruction without a mnemonic: %r" % text)
    mnem = toks[i].lower()
    mnem = _ALIASES.get(mnem, mnem)
    rest = " ".join(toks[i + 1:])
    ops = [_BRACES.sub("", op) for op in _split_operands(rest)] if rest else []
    return mnem, ops


def _masks(text):
    """Write masks of an instruction, as (register name, zeroing) tuples."""
    return [(m.group(1), "{z}" in text[m.end():m.end() + 4]) for m in _MASK_REG.finditer(text)]


def _family(name):
    """'r8d' -> ('r8', full write). The family is the 64-bit register: a value
    can move between %al, %ax, %eax and %rax without being rewritten."""
    m = _R8_15.match(name)
    if m:
        return "r" + m.group(1), m.group(2) not in ("b", "w")
    if name in _FAMILIES:
        return _FAMILIES[name]
    m = _VEC.match(name)
    if m:
        return "v" + m.group(2), True
    if _OTHER_REG.match(name):
        return name, True
    raise GateError("unknown register %%%s" % name)


def _is_stack(op, rbp_is_fp):
    """A memory operand on the function's own frame (rsp-relative, or rbp
    when rbp is the frame pointer) rather than in the compared buffers."""
    regs = _BASE_REGS.findall(op)
    return (any(r in ("rsp", "esp") for r in regs)
            or (rbp_is_fp and any(r in ("rbp", "ebp") for r in regs)))


def _stack_guard(op):
    """The thread-local stack canary (`%fs:0x28`) is loaded from memory, but
    it is not one of the compared bytes: its value is independent of them."""
    return op.startswith("%fs:") or op.startswith("%gs:")


def parse_objdump(text):
    """`objdump -dr` output -> {symbol: [Instr, ...]} for every function in
    every code section."""
    units, cur = {}, None
    for raw in text.splitlines():
        m = _SYMBOL_RE.match(raw)
        if m:
            if m.group(1) in units:
                raise GateError("symbol %s defined twice" % m.group(1))
            cur = units[m.group(1)] = []
            continue
        if cur is None or raw.startswith("Disassembly of section "):
            continue            # file header and the section headings
        m = _RELOC_RE.match(raw)
        if m:
            # Attached to the preceding instruction. The target address printed
            # for an external branch is only the relocation's addend: the
            # symbol is the truth.
            if not cur:
                raise GateError("relocation before the first instruction: %r" % raw)
            cur[-1].reloc = re.sub(r"[+-]0x[0-9a-f]+$", "", m.group(2))
            continue
        m = _INSTR_RE.match(raw)
        if m:
            cur.append(Instr(m.group(1), m.group(2).strip()))
            continue
        if raw.strip():
            raise GateError("unrecognized objdump line: %r" % raw)
    return units


def _stem(mnem):
    """Drop the AT&T size suffix where the result is a real mnemonic:
    'cmpb' -> 'cmp', 'imull' -> 'imul' (but 'sal' stays 'sal'). The 32-bit
    suffix is 'l' in the classic mnemonics and 'd' in AVX-512's ('kortestd')."""
    return mnem[:-1] if mnem[-1:] in "bwlqd" and mnem[:-1] in _FLAG_SETTERS else mnem


def _zero_idiom(mnem, ops):
    """`xor %rax,%rax` / `pxor %xmm1,%xmm1` / `vpxor %xmm0,%xmm0,%xmm0`
    write zero: untainted, and the old destination is not a source."""
    if len(ops) < 2 or any(o != ops[0] for o in ops):
        return False
    return mnem.endswith("xor") or re.match(r"^v?p?sub[bwdq]?$", mnem) is not None


def _is_string_op(m, ops):
    """cmps/scas/movs/stos/lods with implicit operands. The SSE spellings
    movsd and cmpsd are the same words, but they carry an xmm operand."""
    if any("mm" in op for op in ops):
        return False
    return re.match(r"^(cmps|scas|movs|stos|lods)[bwlq]?$", m) is not None


def _read(ins, op, rbp_is_fp):
    """Record a read of one operand."""
    if op.startswith("$"):
        return                                   # immediate
    if "(" in op or ":" in op:                   # memory
        if _is_stack(op, rbp_is_fp):
            ins.reads.append((op, "s:" + op))
        elif not _stack_guard(op):
            ins.reads.append((op, None))         # the compared bytes themselves
        return
    m = _REGISTER.match(op)
    if not m:
        raise GateError("unrecognized operand %r in %r" % (op, ins.text))
    if m.group(1) not in ("riz", "eiz"):         # assembler placeholders: no data
        ins.reads.append((op, "r:" + _family(m.group(1))[0]))


_MOV_STORE = re.compile(r"^(v?mov[a-z0-9]*)$")


def _reg_width(name):
    """Bytes in the register, by its AT&T name."""
    m = _R8_15.match(name)
    if m:
        return {"b": 1, "w": 2, "d": 4}.get(m.group(2), 8)
    m = _VEC.match(name)
    if m:
        return {"x": 16, "y": 32, "z": 64}[m.group(1)]
    if name[0] == "e":
        return 4
    if name[0] == "r":
        return 8
    return 1 if name.endswith(("l", "h")) else 2


def _store_width(ins):
    """Bytes a plain move writes. Only a store of at least 8 bytes rewrites
    everything a later load through the same operand could read."""
    if not _MOV_STORE.match(ins.mnem) or not ins.ops:
        return 0
    src = ins.ops[0]
    if src.startswith("%"):
        return _reg_width(src[1:])
    if src.startswith("$"):
        return _SIZES.get(ins.mnem[-1], 8)
    return 0


def _write(ins, op, rbp_is_fp):
    """-> the taint key this operand writes (None for a store elsewhere)."""
    ins.dst_op = op
    if "(" in op or ":" in op:
        if _is_stack(op, rbp_is_fp):
            ins.partial = _store_width(ins) < 8  # narrower: a later load may be wider
            return "s:" + op
        return None                              # the compared buffers are read-only here
    m = _REGISTER.match(op)
    if not m:
        raise GateError("unrecognized destination %r in %r" % (op, ins.text))
    fam, full = _family(m.group(1))
    ins.partial = not full
    return "r:" + fam


def _reg_key(op):
    if not op.startswith("%"):
        raise GateError("expected a register operand, got %r" % op)
    return "r:" + _family(op[1:])[0]


def _exactly(ins, n, at_least=False):
    ok = len(ins.ops) >= n if at_least else len(ins.ops) == n
    if not ok:
        raise GateError("unmodeled instruction: %r" % ins.text)


def _semantics(instrs, rbp_is_fp):
    """Fill in every instruction's effect on taint."""
    for ins in instrs:
        ins.mnem, ins.ops = _split_instr(ins.text)
        m, ops = ins.mnem, ins.ops
        ins.kind, ins.struct = "other", None
        ins.reads = []
        ins.dst, ins.dst_op, ins.partial, ins.rmw = None, "", False, False
        ins.sets_flags, ins.uses_flags, ins.special = False, False, None
        ins.cond, ins.target, ins.indirect = [], None, False
        ins.masked = False

        if m.startswith("nop"):
            continue            # padding; objdump gives it a dummy operand
        if m in _INERT:
            continue
        if m in ("ret", "retq", "retl"):
            ins.kind = "ret"
            _exactly(ins, 0)
            continue
        if m == "call":
            ins.kind = "call"
            continue
        if m == "jmp" or m.startswith("j") or m.startswith("loop"):
            _branch(ins, rbp_is_fp)
            continue
        if _is_string_op(m, ops):
            if re.match(r"^(cmps|scas)", m):
                ins.struct = STRING
                continue
            raise GateError("string instruction with implicit operands: %r" % ins.text)
        if m in ("cbw", "cwde", "cdqe"):
            continue            # sign-extend within the same register family
        if m in ("cdq", "cqo", "cwd"):
            ins.special = "signext"     # rdx <- sign of rax/eax, never named as an operand
            _exactly(ins, 0)
            continue
        if m in ("mul", "imul", "div", "idiv") and len(ops) == 1:
            ins.special = "muldiv"      # writes rdx:rax, never named as operands
            _read(ins, ops[0], rbp_is_fp)
            ins.sets_flags = True
            continue
        if m == "xchg":
            ins.special = "xchg"
            if len(ops) != 2 or not all(o.startswith("%") for o in ops):
                raise GateError("unmodeled %r" % ins.text)
            continue
        if m == "leave":
            ins.special = "leave"
            _exactly(ins, 0)
            continue
        if m == "push":
            ins.special = "push"
            _exactly(ins, 1)
            _read(ins, ops[0], rbp_is_fp)
            continue
        if m == "pop":
            ins.special = "pop"
            _exactly(ins, 1)
            ins.dst = _write(ins, ops[0], rbp_is_fp)
            continue
        masks = _masks(ins.text)
        if masks:
            # A masked write selects elements with the mask: it is read, and
            # without {z} the unselected elements keep the old destination.
            for name, zeroing in masks:
                if name != "k0":                 # k0 is not a mask: "all elements"
                    _read(ins, "%" + name, rbp_is_fp)
            if not any(zeroing for _, zeroing in masks):
                ins.masked = True
        if m.startswith("cmov"):
            ins.struct = CMOV
            ins.uses_flags = True
        elif m.startswith("set"):
            _exactly(ins, 1)
            ins.uses_flags = True
            ins.dst = _write(ins, ops[0], rbp_is_fp)      # a pure destination
            continue
        if m in ("lea", "leal", "leaq"):
            # Computes an address: the registers inside the memory operand are
            # the sources, and nothing is read from memory.
            _exactly(ins, 2)
            for r in _BASE_REGS.findall(ops[0]):
                ins.reads.append((ops[0], "r:" + _family(r)[0]))
            ins.dst = _write(ins, ops[1], rbp_is_fp)
            continue
        if _UNARY_RMW.match(m):
            _exactly(ins, 1)
            _read(ins, ops[0], rbp_is_fp)
            ins.dst = _write(ins, ops[0], rbp_is_fp)
            ins.rmw = True                                 # reads what it writes
            ins.sets_flags = _stem(m) in _FLAG_SETTERS
            continue
        _exactly(ins, 2, at_least=True)
        stem = _stem(m)
        if stem in _COMPARES:
            if len(ops) >= 3:                     # imm, src, src, dst: vcmpsd $0,%xmm1,%xmm2,%xmm3
                for op in ops[:-1]:
                    _read(ins, op, rbp_is_fp)
                ins.dst = _write(ins, ops[-1], rbp_is_fp)
            else:
                for op in ops:
                    _read(ins, op, rbp_is_fp)
            ins.sets_flags = True
            continue

        zero = _zero_idiom(m, ops)
        if not zero:
            for op in ops[:-1]:
                _read(ins, op, rbp_is_fp)
        ins.dst = _write(ins, ops[-1], rbp_is_fp)
        vex3 = m.startswith("v") and len(ops) >= 3 and stem not in _RMW_3OP
        ins.rmw = ((not zero and not _PURE_DST.match(m) and not vex3)
                   or _NOT_PURE.match(m) is not None or ins.masked)
        if ins.rmw and ins.dst is None:
            ins.reads.append((ins.dst_op, None))           # add %eax,(%rcx): reads what it writes
        ins.sets_flags = stem in _FLAG_SETTERS


def _branch(ins, rbp_is_fp):
    """jmp, jcc, jcxz, loop*: classify and find the target."""
    m, ops = ins.mnem, ins.ops
    _exactly(ins, 1)
    op = ops[0]
    if m == "jmp":
        ins.kind = "jmp"
    else:
        ins.kind = "jcc"
        ins.cond = [FLAGS]                       # a condition code in EFLAGS
        if m in ("jcxz", "jecxz", "jrcxz") or m.startswith("loop"):
            ins.cond = ["r:rcx"] + ([FLAGS] if m != "loop" else [])
    if op.startswith("*"):
        ins.indirect = True
        if m == "jmp":
            ins.kind = "jmp_ind"
        _read(ins, op[1:], rbp_is_fp)
        return
    if ins.reloc is not None:
        return                                   # external: the relocation names the target
    m2 = _TARGET_RE.search(op)
    if not m2:
        raise GateError("unrecognized branch target %r" % op)
    ins.target = m2.group(1)


def _or(a, b):
    """Union of two taint values (None = clean), keeping the provenance."""
    return a if a is not None else b


def _padding(ins):
    """Alignment fill: never executed, no effect. `xchg %ax,%ax` is the
    two-byte nop; the assembler prints it as an exchange."""
    return ins.mnem.startswith("nop") or (ins.mnem == "xchg" and ins.ops == ["%ax", "%ax"])


def analyze(instrs):
    """Run the taint analysis over one function. Returns the violations --
    (instruction index, kind, detail) tuples -- and the symbols of the helper
    this function calls (the gate follows those)."""
    split = [_split_instr(ins.text) for ins in instrs]
    rbp_is_fp = any(m == "mov" and o in (["%rsp", "%rbp"], ["%esp", "%ebp"])
                    for m, o in split)
    _semantics(instrs, rbp_is_fp)

    # Padding is dropped before the CFG is built: it sits between an
    # unconditional branch and that branch's target, and must not turn into a
    # block of its own that "falls through" into the target.
    code = [i for i, ins in enumerate(instrs) if not _padding(ins)]
    if not code:
        raise GateError("empty function")
    n = len(code)
    pos, seen = {}, set()
    for k, i in enumerate(code):
        if instrs[i].addr in seen:
            raise GateError("duplicate instruction address %s" % instrs[i].addr)
        seen.add(instrs[i].addr)
        pos[instrs[i].addr] = k

    # ---- control flow graph (over positions in `code`) ------------------
    leaders, indirect = {0}, False
    for k, i in enumerate(code):
        ins = instrs[i]
        if ins.kind in ("jcc", "jmp"):
            if ins.indirect:
                indirect = True
            elif ins.reloc is None:             # a local branch
                if ins.target not in pos:
                    raise GateError("branch target is not an instruction boundary: %r" % ins.text)
                leaders.add(pos[ins.target])
        if ins.kind in ("jcc", "jmp", "jmp_ind", "ret") and k + 1 < n:
            leaders.add(k + 1)                  # a branch ends its block
    starts = sorted(leaders)
    nblocks = len(starts)
    block_of, last = {}, []
    for b, s in enumerate(starts):
        e = starts[b + 1] if b + 1 < nblocks else n
        last.append(e - 1)
        for k in range(s, e):
            block_of[k] = b

    def successors(b):
        ins = instrs[code[last[b]]]
        fall = [b + 1] if b + 1 < nblocks else []
        if ins.kind == "ret":
            return []
        if ins.kind == "jmp_ind":
            return list(range(nblocks))         # unknown target: anywhere
        if ins.kind == "jmp":
            return [] if ins.reloc is not None else [block_of[pos[ins.target]]]
        if ins.kind == "jcc":
            if indirect:
                return list(range(nblocks))
            if ins.reloc is not None:
                return fall
            return [block_of[pos[ins.target]]] + fall
        return fall

    succ = [successors(b) for b in range(nblocks)]
    preds = [[] for _ in range(nblocks)]
    for b in range(nblocks):
        for s in succ[b]:
            preds[s].append(b)

    keys = {FLAGS, PUSHPOP}
    for i in code:
        ins = instrs[i]
        keys.update(key for _, key in ins.reads if key is not None)
        keys.update(ins.cond)
        if ins.dst:
            keys.add(ins.dst)

    # ---- the transfer function -----------------------------------------
    # The taint state maps a key to the index of the instruction the compared
    # bytes came from, or has no entry for it: taint with provenance.
    reached = set()

    def at(i):
        return "see: %s" % instrs[i].text

    def put(st, key, value):
        """key takes `value`'s taint (None clears it)."""
        if key is None:
            return
        if value is None:
            st.pop(key, None)
        else:
            st[key] = value

    def transfer(b, st, found):
        """Propagate the taint state through block b, recording violations
        (instruction index, kind, detail) if `found` is not None."""
        flag_src, flag_why = None, ""   # what last set EFLAGS in this block

        def record(i, kind, detail):
            if found is not None:
                found.add((i, kind, detail))

        for k in range(starts[b], last[b] + 1):
            i = code[k]
            ins = instrs[i]
            if ins.mnem in _INERT:
                continue
            if ins.struct:
                record(i, ins.struct, "")

            # Everything this instruction computes with.
            t, why = None, ""
            for op, key in ins.reads:
                src = i if key is None else st.get(key)
                if src is None:
                    continue
                t = _or(t, src)
                if key is None:                 # it reads the compared bytes itself
                    why = "it reads the compared bytes directly (%s)" % op
                    break
                if not why:
                    why = "%s holds compared data (%s)" % (op, at(src))
            old = st.get(ins.dst) if ins.dst is not None and (ins.rmw or ins.partial) else None
            if t is None and old is not None:
                t, why = old, "%s keeps compared data (%s)" % (ins.dst_op, at(old))

            # Control flow.
            if ins.kind == "jcc":
                for key in ins.cond:
                    src = st.get(key)
                    if src is None:
                        continue
                    if key == FLAGS:
                        by = instrs[flag_src].text if flag_src is not None else "a predecessor block"
                        record(i, BRANCH, "EFLAGS set by: %s%s" % (by, " -- " + flag_why if flag_why else ""))
                    else:
                        record(i, BRANCH, "%%rcx holds compared data (%s)" % at(src))
            elif ins.kind == "jmp_ind" and t is not None:
                record(i, INDIRECT, "the target address is derived from compared data (%s)" % why)
            if ins.kind == "call" or (ins.kind in ("jmp", "jcc") and ins.reloc is not None):
                target = ins.reloc
                if target is None:               # a local call: no relocation
                    target = "@local" if ins.ops and not ins.ops[0].startswith("*") else None
                if target is None or not is_helper(target):
                    record(i, TAIL_CALL if ins.kind in ("jmp", "jcc") else CALL,
                           "target: " + (target or "an indirect target"))
                else:
                    reached.add(target)
                    st["r:rax"] = i             # the result is derived from the compared bytes

            # EFLAGS.
            if ins.sets_flags:
                put(st, FLAGS, t)
                flag_src, flag_why = (i, why) if t is not None else (None, "")

            # The value written.
            if ins.special == "push":
                put(st, PUSHPOP, t)
            elif ins.special == "pop":
                put(st, ins.dst, _or(st.get(PUSHPOP), old))
            elif ins.special == "signext":
                put(st, "r:rdx", _or(st.get("r:rdx"), st.get("r:rax")))
            elif ins.special == "muldiv":
                put(st, "r:rdx", _or(t, st.get("r:rax")))
                put(st, "r:rax", _or(t, st.get("r:rax")))
            elif ins.special == "xchg":
                a, c = _reg_key(ins.ops[0]), _reg_key(ins.ops[1])
                a0, c0 = st.get(a), st.get(c)
                put(st, a, c0)
                put(st, c, a0)
            elif ins.special == "leave":
                put(st, "r:rbp", st.get(PUSHPOP))
            elif ins.dst is not None:
                flag = st.get(FLAGS) if ins.uses_flags else None
                put(st, ins.dst, _or(t, _or(flag, old)))
        return st

    def entry(b):
        # A block nothing jumps to and that is not the first one is either dead
        # code or a CFG edge this analysis failed to see: assume the worst.
        if not preds[b]:
            return {} if b == 0 else dict.fromkeys(keys, code[0])
        st = {}
        for p in preds[b]:
            st.update(out[p])
        return st

    out = [{} for _ in range(nblocks)]
    while True:
        changed = False
        for b in range(nblocks):
            o = transfer(b, entry(b), None)
            changed = changed or set(o) != set(out[b])
            out[b] = o
        if not changed:
            break
    found = set()
    for b in range(nblocks):
        transfer(b, entry(b), found)
    return sorted(found), reached


# --------------------------------------------------------------------------
# Driver
# --------------------------------------------------------------------------

def check(compiler, flags, include_root):
    """-> (ok, report lines). Raises GateError if the code cannot be analyzed."""
    with tempfile.TemporaryDirectory(prefix="byoio-ct-") as tmp:
        src = os.path.join(tmp, "probe.cpp")
        with open(src, "w") as f:
            f.write(PROBE)
        obj = os.path.join(tmp, "probe.o")
        cmd = [compiler, "-std=c++20"] + list(flags) + ["-I", include_root, "-c", "-o", obj, src]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True)
        except OSError as e:
            raise GateError("cannot run %s: %s" % (compiler, e))
        if r.returncode != 0:
            return False, ["  the probe does not compile:"] + ["  " + l for l in r.stderr.splitlines()]
        r = subprocess.run(["objdump", "-dr", "--no-show-raw-insn", "-M", "att", obj],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise GateError("objdump failed: " + r.stderr.strip())
        units = parse_objdump(r.stdout)

    lines, ok = [], True
    pending, seen = list(PROBES), set()
    while pending:
        sym = pending.pop(0)
        if sym in seen:
            continue
        seen.add(sym)
        if sym not in units:
            raise GateError("function %s not found in the object file" % sym)
        found, reached = analyze(units[sym])
        pending.extend(reached - seen)
        for i, kind, detail in found:
            ok = False
            lines.append("  %-22s %s: %s" % (kind + ":", sym, units[sym][i].text))
            if detail:
                lines.append("  %-22s %s" % ("", detail))
    return ok, lines


def main(argv):
    args = []
    for a in argv[1:]:
        args.extend(shlex.split(a))
    compiler = args[0] if args else "clang++"
    flags = args[1:] or ["-O2"]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    inc = os.environ.get("INCLUDE") or os.path.join(root, "include")
    where = "%s %s, %s" % (compiler, " ".join(flags), inc)
    try:
        ok, lines = check(compiler, flags, inc)
    except GateError as e:
        print("FAIL: the gate could not analyze the code (%s): %s" % (where, e))
        return 2
    if ok:
        print("OK: fixed_time_equal has no data-dependent control flow (%s)" % where)
        return 0
    print("FAIL: data-dependent control flow in fixed_time_equal (%s):" % where)
    for line in lines:
        print(line)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
