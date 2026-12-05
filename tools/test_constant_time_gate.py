#!/usr/bin/env python3
"""Tests for the constant-time gate's analyzer (check_constant_time.py).

Two kinds:

  * Fixtures: short functions written directly in AT&T disassembly, one per
    way compared bytes can reach a branch -- through a compare with memory,
    through two registers, through EFLAGS and setcc, through the stack, through
    a vector compare, through a call -- plus the shapes that must NOT be
    flagged: loop bounds, a register reused for something else, alignment
    padding. They need no compiler, so they say in a few lines what a compiled
    sample cannot.
  * End to end: the real helper and every mutation in
    mutate_constant_time.py, compiled with whatever compiler is installed.
    Skipped when there is none.

Run: python3 tools/test_constant_time_gate.py [-v]
"""
import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import check_constant_time as gate  # noqa: E402
import mutate_constant_time as mutator  # noqa: E402

BRANCH, CALL, TAIL_CALL, STRING, CMOV, INDIRECT = (
    gate.BRANCH, gate.CALL, gate.TAIL_CALL, gate.STRING, gate.CMOV, gate.INDIRECT)

# byoio::stun::fixed_time_equal(std::byte const*, std::byte const*, unsigned long)
HELPER = "_ZN5byoio4stun16fixed_time_equalEPKSt4byteS3_m"


def asm(*items, **kw):
    """Assemble a toy function into the text `objdump -dr` prints.

    Each item is one instruction and gets the next address. "L:" defines a
    label; "jmp L" resolves it to the branch target objdump prints. The operand
    "EXTERN <symbol>" attaches a relocation to the instruction (an external
    call or tail call).
    """
    symbol = kw.get("symbol", "f")
    labels, code = {}, []
    for item in items:
        if item.endswith(":"):
            labels[item[:-1]] = len(code)
        else:
            code.append(item)
    out = ["0000000000000000 <%s>:" % symbol]
    for addr, item in enumerate(code):
        mnem, _, rest = item.partition(" ")
        reloc = None
        if rest.startswith("EXTERN "):
            reloc, text = rest[len("EXTERN "):], "%s 0 <%s>" % (mnem, symbol)
        elif rest in labels:
            text = "%s %x <%s+0x%x>" % (mnem, labels[rest], symbol, labels[rest])
        else:
            text = item
        out.append("   %x:\t%s" % (addr, text))
        if reloc:
            out.append("\t\t\t%x: R_X86_64_PLT32\t%s-0x4" % (addr + 1, reloc))
    return "\n".join(out) + "\n"


def run(*items, **kw):
    """-> (violations, reached helper symbols) for the toy function."""
    return gate.analyze(gate.parse_objdump(asm(*items, **kw))[kw.get("symbol", "f")])


def kinds(*items, **kw):
    return [k for _, k, _ in run(*items, **kw)[0]]


def details(*items, **kw):
    return [d for _, _, d in run(*items, **kw)[0]]


# The helper as g++ -O1 writes it: a byte-at-a-time fold with one test of the
# accumulator at the end. Everything a correct implementation does, and
# nothing the gate may flag.
FOLD = [
    "test %rdx,%rdx", "je EMPTY",
    "xor %ecx,%ecx",                      # accumulator
    "xor %eax,%eax",                      # index
    "LOOP:",
    "movzbl (%rsi,%rax,1),%r8d",          # b[i]
    "xor (%rdi,%rax,1),%r8b",             # ^= a[i]
    "movzbl %r8b,%r8d",
    "or %r8d,%ecx",
    "inc %rax",
    "cmp %rdx,%rax",
    "jne LOOP",
    "test %ecx,%ecx",
    "sete %al",                           # one test, after the loop
    "ret",
    "EMPTY:", "mov $0x1,%al", "ret",
]


class DataPathsToABranch(unittest.TestCase):
    """Every way the compared bytes can reach a branch must be flagged."""

    def test_compare_against_memory(self):
        # The loop libstdc++ 13 makes of std::equal.
        self.assertEqual(kinds(
            "xor %eax,%eax",
            "LOOP:",
            "movzbl (%rsi,%rax,1),%edx",
            "cmp %dl,(%rdi,%rax,1)", "je NEXT",
            "ret",
            "NEXT:", "inc %rax", "cmp %rcx,%rax", "jne LOOP", "ret"), [BRANCH])
        self.assertIn("reads the compared bytes directly", " ".join(details(
            "xor %eax,%eax", "LOOP:", "movzbl (%rsi,%rax,1),%edx",
            "cmp %dl,(%rdi,%rax,1)", "je NEXT", "ret",
            "NEXT:", "inc %rax", "cmp %rcx,%rax", "jne LOOP", "ret")))

    def test_compare_of_two_loaded_registers(self):
        # Blind spot of the gate that only looked for a compare with a memory
        # operand: both bytes are in registers by the time of the compare.
        found, _ = run("movzbl (%rdi),%eax", "movzbl (%rsi),%ecx",
                       "cmp %ecx,%eax", "jne OUT", "ret", "OUT:", "ret")
        self.assertEqual([k for _, k, _ in found], [BRANCH])
        # ... and the report says where the data came from: one of the loads.
        self.assertIn("holds compared data (see: movzbl (", found[0][2])

    def test_branch_on_a_block_accumulator(self):
        # A fold that gives up after the first differing block. The branch is
        # on a register built from the bytes, never on a compare with memory.
        self.assertEqual(kinds(
            "xor %ecx,%ecx",
            "LOOP:",
            "mov (%rsi,%rax,1),%r8d", "xor (%rdi,%rax,1),%r8d", "or %r8d,%ecx",
            "add $0x8,%rax",
            "cmp %rdx,%rax", "jae DONE",
            "test %ecx,%ecx", "jne OUT",     # early exit on accumulated data
            "jmp LOOP",
            "DONE:", "test %ecx,%ecx", "sete %al", "ret",
            "OUT:", "xor %eax,%eax", "ret"), [BRANCH])

    def test_through_eflags_setcc_and_a_register(self):
        self.assertEqual(kinds(
            "movzbl (%rdi),%eax", "cmp (%rsi),%al",
            "sete %dl", "movzbl %dl,%edx",   # the comparison, as a value...
            "test %edx,%edx", "je OUT",      # ...reaches a branch anyway
            "ret", "OUT:", "ret"), [BRANCH])

    def test_through_a_narrow_register_write(self):
        # Writing %al leaves the upper 56 bits of %rax alone.
        self.assertEqual(kinds(
            "movzbl (%rdi),%eax", "mov $0x0,%al", "cmp %eax,%ecx", "je OUT", "ret",
            "OUT:", "ret"), [BRANCH])
        # A 32-bit write zero-extends: the register is clean again.
        self.assertEqual(kinds(
            "movzbl (%rdi),%eax", "mov $0x0,%eax", "cmp %eax,%ecx", "je OUT", "ret",
            "OUT:", "ret"), [])

    def test_through_eflags_to_a_cmov(self):
        self.assertEqual(kinds("cmp (%rdi),%al", "cmovne %edx,%ecx", "ret"), [CMOV])

    def test_vector_compare(self):
        self.assertEqual(kinds(
            "movdqu (%rdi),%xmm0", "movdqu (%rsi),%xmm1", "pxor %xmm1,%xmm0",
            "pxor %xmm2,%xmm2", "pcmpeqb %xmm2,%xmm0",
            "pmovmskb %xmm0,%eax", "cmp $0xffff,%eax", "jne OUT",
            "ret", "OUT:", "ret"), [BRANCH])
        # The same, ending in setcc instead of a jump: constant-time.
        self.assertEqual(kinds(
            "movdqu (%rdi),%xmm0", "movdqu (%rsi),%xmm1", "pxor %xmm1,%xmm0",
            "pxor %xmm2,%xmm2", "pcmpeqb %xmm2,%xmm0",
            "pmovmskb %xmm0,%eax", "cmp $0xffff,%eax", "sete %al", "ret"), [])

    def test_sse_compare_instruction(self):
        # `cmpsd` on xmm registers is an SSE compare (it sets EFLAGS), not the
        # string instruction of the same spelling.
        self.assertEqual(kinds(
            "movsd (%rdi),%xmm0", "movsd (%rsi),%xmm1", "cmpsd %xmm1,%xmm0",
            "je OUT", "ret", "OUT:", "ret"), [BRANCH])

    def test_avx2_compare(self):
        self.assertEqual(kinds(
            "vmovdqu (%rdi),%ymm0", "vmovdqu (%rsi),%ymm1", "vpxor %ymm0,%ymm1,%ymm2",
            "vpcmpeqb %ymm3,%ymm3,%ymm4", "vpternlogd $0x0,%ymm4,%ymm2,%ymm2",
            "vmovdqa 0x0(%rip),%ymm1        # 37 <f+0x37>",
            "vpandn %ymm2,%ymm1,%ymm2", "vpmovmskb %ymm2,%eax", "test %eax,%eax",
            "jne OUT", "ret", "OUT:", "ret"), [BRANCH])

    def test_avx512_compare_through_a_mask_register(self):
        # The result of the compare is a mask; it is branched on with kortest.
        self.assertEqual(kinds(
            "vmovdqu (%rdi),%ymm0", "vmovdqu (%rsi),%ymm1",
            "vpcmpeqb %ymm0,%ymm1,%k0", "kortestd %k0,%k0", "jne OUT",
            "ret", "OUT:", "ret"), [BRANCH])
        # ... and through ptest on the way back from SSE code.
        self.assertEqual(kinds(
            "movdqu (%rdi),%xmm0", "movdqu (%rsi),%xmm4", "pxor %xmm4,%xmm0",
            "ptest %xmm0,%xmm4", "jne OUT", "ret", "OUT:", "ret"), [BRANCH])

    def test_three_operand_compare_reads_both_sources(self):
        # vcmpsd $imm,src1,src2,dst: a compare with a destination.
        self.assertEqual(kinds(
            "movzbl (%rdi),%eax", "vmovd %eax,%xmm2",
            "vcmpsd $0x0,%xmm1,%xmm2,%xmm3",
            "vmovq %xmm3,%rax", "test %rax,%rax", "je OUT", "ret", "OUT:", "ret"), [BRANCH])

    def test_embedded_broadcast_reads_memory(self):
        self.assertEqual(kinds(
            "vpbroadcastq (%rdi),%ymm0", "vptest %ymm0,%ymm0", "jne OUT", "ret",
            "OUT:", "ret"), [BRANCH])

    def test_masked_writes(self):
        loaded = ["movzbl (%rdi),%eax", "vmovd %eax,%xmm0",       # holds compared data
                  "vpxor %ymm1,%ymm1,%ymm2", "mov $0xff,%eax", "kmovb %eax,%k1"]
        tail = ["vmovq %xmm0,%rax", "cmp %rax,%rdx", "je OUT", "ret", "OUT:", "ret"]
        # A zeroing mask rewrites the whole destination.
        self.assertEqual(kinds(*(loaded + ["vmovdqu32 %ymm2,%ymm0{%k1}{z}"] + tail)), [])
        # A merge mask leaves the unselected elements alone.
        self.assertEqual(kinds(*(loaded + ["vmovdqu32 %ymm2,%ymm0{%k1}"] + tail)), [BRANCH])
        # The mask is an input too.
        self.assertEqual(kinds(
            "movzbl (%rdi),%eax", "kmovb %eax,%k1", "vpxor %ymm1,%ymm1,%ymm2",
            "vmovdqu32 %ymm2,%ymm0{%k1}{z}", "vmovq %xmm0,%rax",
            "cmp %rax,%rdx", "je OUT", "ret", "OUT:", "ret"), [BRANCH])

    def test_vector_instructions_do_not_set_eflags(self):
        # vpxord ends in 'd' like kortestd, but it does not touch EFLAGS: a
        # compiler may schedule it between a compare and its jump. Were the
        # gate to count it as a flag setter, the loop bound here -- on data
        # it has nothing to do with -- would look tainted.
        self.assertEqual(kinds(
            "movzbl (%rdi),%eax", "vmovd %eax,%xmm1",
            "xor %ecx,%ecx", "cmp %rdx,%rcx",
            "vpxord %ymm1,%ymm1,%ymm3", "vpblendd %ymm3,%ymm1,%ymm3,%ymm5",
            "je OUT", "ret", "OUT:", "ret"), [])

    def test_through_the_stack_frame(self):
        # What -O0 does with a local: spill it, reload it, compare it.
        self.assertEqual(kinds(
            "push %rbp", "mov %rsp,%rbp",
            "movzbl (%rdi),%eax", "mov %al,-0x4(%rbp)",
            "movzbl (%rsi),%ecx", "mov %cl,-0x8(%rbp)",
            "mov -0x8(%rbp),%ecx", "mov -0x4(%rbp),%eax",
            "cmp %ecx,%eax", "jne OUT",
            "mov $0x1,%eax", "leave", "ret",
            "OUT:", "xor %eax,%eax", "leave", "ret"), [BRANCH])

    def test_stack_slot_cleared_by_a_wide_store(self):
        tainted = ["movzbl (%rdi),%eax", "mov %rax,-0x8(%rsp)",
                   "cmp -0x8(%rsp),%rcx", "je OUT", "ret", "OUT:", "ret"]
        self.assertEqual(kinds(*tainted), [BRANCH])
        # A store of 8 bytes rewrites the whole slot; a 4-byte one may not.
        self.assertEqual(kinds("movzbl (%rdi),%eax", "mov %rax,-0x8(%rsp)",
                               "mov $0x0,%r9", "mov %r9,-0x8(%rsp)",
                               "mov -0x8(%rsp),%rcx", "cmp %rcx,%rdx", "je OUT", "ret",
                               "OUT:", "ret"), [])
        self.assertEqual(kinds("movzbl (%rdi),%eax", "mov %rax,-0x8(%rsp)",
                               "movl $0x0,-0x8(%rsp)",
                               "mov -0x8(%rsp),%rcx", "cmp %rcx,%rdx", "je OUT", "ret",
                               "OUT:", "ret"), [BRANCH])

    def test_through_push_and_pop(self):
        self.assertEqual(kinds(
            "movzbl (%rdi),%eax", "push %rax", "pop %rcx",
            "cmp %ecx,%edx", "je OUT", "ret", "OUT:", "ret"), [BRANCH])

    def test_rbp_is_a_data_pointer_unless_it_is_the_frame_pointer(self):
        loads_rbp = ["mov -0x8(%rbp),%eax", "cmp %ecx,%eax", "je OUT", "ret", "OUT:", "ret"]
        self.assertEqual(kinds(*loads_rbp), [BRANCH])
        self.assertEqual(kinds("push %rbp", "mov %rsp,%rbp", *loads_rbp), [])

    def test_pointer_to_the_bytes_reloaded_from_the_frame(self):
        # The pointer is spilled and reloaded; what it points at is the data.
        self.assertEqual(kinds(
            "push %rbp", "mov %rsp,%rbp", "mov %rdi,-0x8(%rbp)",
            "mov -0x8(%rbp),%rax", "movzbl (%rax),%ecx",
            "cmp %edx,%ecx", "je OUT", "leave", "ret",
            "OUT:", "leave", "ret"), [BRANCH])

    def test_on_a_back_edge(self):
        # Clean on the first iteration: the index is only loaded on the way
        # back. A one-pass scan in address order would miss it.
        self.assertEqual(kinds(
            "xor %eax,%eax",
            "HEAD:", "cmp %rax,%rcx", "je OUT",
            "mov (%rsi,%rcx,1),%eax", "inc %rcx",
            "jmp HEAD",
            "OUT:", "ret"), [BRANCH])

    def test_through_a_chain_of_back_edges(self):
        # The taint has to travel X3 -> X2 -> X1 -> HEAD, each hop against the
        # address order: two passes are not enough to carry it. The analysis
        # has to run to a fixed point, not a fixed number of times.
        self.assertEqual(kinds(
            "xor %eax,%eax",
            "HEAD:", "cmp %rax,%r9", "je OUT", "jmp X3",
            "X1:", "mov %rbx,%r10", "jmp HEAD",
            "X2:", "mov %rbx,%r11", "jmp X1",
            "X3:", "mov (%rsi,%rcx,1),%eax", "inc %rcx", "jmp X2",
            "OUT:", "ret"), [BRANCH])

    def test_indirect_jump_through_loaded_data(self):
        self.assertEqual(kinds(
            "mov (%rdi),%rax", "jmp *%rax", "X:", "cmp %eax,%ecx", "je Y", "Y:", "ret"),
            [INDIRECT, BRANCH])
        # ... and a jump table on a public value is fine. Its targets are
        # unknown, so every block is reachable from it -- WITH the state at
        # the jump, which here is clean. (Not as "unreachable code": that
        # would make the loop bound below look data-dependent.)
        self.assertEqual(kinds(
            "xor %eax,%eax", "xor %ecx,%ecx", "jmp *%rdx",
            "X:", "movzbl (%rsi),%r8d", "xor (%rdi),%r8b",
            "inc %eax", "cmp %ecx,%eax", "jne X",
            "test %r8d,%r8d", "sete %al", "ret"), [])
        # And the other way round: what is tainted at the jump is tainted in
        # every block it can jump to.
        self.assertEqual(kinds(
            "movzbl (%rdi),%eax", "xor %ecx,%ecx", "jmp *%rdx",
            "X:", "inc %ecx", "cmp %r9,%rcx", "jne X",
            "cmp %eax,%r10", "je Y", "ret", "Y:", "ret"), [BRANCH])

    def test_jcxz_loop_and_implicit_registers(self):
        self.assertEqual(kinds("movzbl (%rdi),%ecx", "jecxz OUT", "ret", "OUT:", "ret"), [BRANCH])
        self.assertEqual(kinds("mov $0x8,%ecx", "L:", "dec %ecx", "loop L", "ret"), [])
        # cdq writes %rdx from the sign of %eax; mul writes %rdx:%rax.
        self.assertEqual(kinds("movzbl (%rdi),%eax", "cdq", "cmp %rdx,%rsi", "je OUT", "ret",
                               "OUT:", "ret"), [BRANCH])
        self.assertEqual(kinds("movzbl (%rdi),%eax", "mul %ecx", "test %rdx,%rdx", "je OUT",
                               "ret", "OUT:", "ret"), [BRANCH])

    def test_xchg_swaps_the_two_registers(self):
        self.assertEqual(kinds(
            "movzbl (%rdi),%eax", "xchg %eax,%ecx", "cmp %ecx,%edx", "je OUT", "ret",
            "OUT:", "ret"), [BRANCH])
        self.assertEqual(kinds(
            "movzbl (%rdi),%eax", "xchg %eax,%ecx", "cmp %eax,%edx", "je OUT", "ret",
            "OUT:", "ret"), [])


class CallsAndStringCompares(unittest.TestCase):
    """Control flow the gate cannot look into is rejected outright."""

    def test_call_to_memcmp_or_bcmp(self):
        for callee in ("memcmp", "bcmp", "__memcmp_avx2"):
            found, reached = run("test %rdx,%rdx", "je ZERO",
                                 "call EXTERN " + callee,
                                 "test %eax,%eax", "sete %al", "ret",
                                 "ZERO:", "mov $0x1,%al", "ret")
            self.assertEqual([(k, d) for _, k, d in found], [(CALL, "target: " + callee)])
            self.assertEqual(reached, set())

    def test_local_and_indirect_calls(self):
        self.assertEqual(kinds("call 1 <f+0x1>", "ret"), [CALL])
        self.assertEqual(kinds("call *%rax", "ret"), [CALL])

    def test_tail_call(self):
        self.assertEqual(kinds("push $0x14", "pop %rdx", "jmp EXTERN memcmp"),
                         [TAIL_CALL])

    def test_string_compare(self):
        for insn in ("cmpsb", "repe cmpsq", "rep cmpsb", "scasb", "repne scasq"):
            self.assertEqual(kinds(insn), [STRING])

    def test_stack_canary_is_not_compared_data(self):
        # The canary is loaded from memory, and the function branches on it.
        # Its value has nothing to do with the bytes being compared.
        self.assertEqual(kinds(
            "push %rbp", "mov %rsp,%rbp",
            "mov %fs:0x28,%rax", "mov %rax,-0x8(%rbp)",     # save the canary
            "movzbl (%rdi),%r8d", "xor (%rsi),%r8b",        # the fold
            "test %r8d,%r8d", "sete %r9b",
            "mov -0x8(%rbp),%rax", "xor %fs:0x28,%rax", "jne BAD",
            "mov %r9b,%eax", "leave", "ret",
            "BAD:", "ret"), [])


class FollowingTheHelperItself(unittest.TestCase):
    """Unoptimized and size-optimized builds keep fixed_time_equal out of
    line. That call is the comparison, not a hole in it."""

    def test_call_to_the_helper_is_followed(self):
        found, reached = run("call EXTERN " + HELPER, "and $0x1,%al",
                             "movzbl %al,%eax", "ret")
        self.assertEqual(found, [])
        self.assertEqual(reached, {HELPER})

    def test_tail_call_to_the_helper_is_followed(self):
        found, reached = run("mov $0x14,%edx", "jmp EXTERN " + HELPER)
        self.assertEqual(found, [])
        self.assertEqual(reached, {HELPER})

    def test_result_of_the_helper_is_data(self):
        self.assertEqual(kinds("call EXTERN " + HELPER, "test %eax,%eax", "je OUT", "ret",
                               "OUT:", "ret"), [BRANCH])

    def test_itanium_and_msvc_names(self):
        self.assertTrue(gate.is_helper(HELPER))
        self.assertTrue(gate.is_helper("?fixed_time_equal@stun@byoio@@YA_NPEBD0_K@Z"))
        self.assertFalse(gate.is_helper("_ZN5byoio4stun21not_fixed_time_equalEv"))
        self.assertFalse(gate.is_helper("_ZN5byoio4stun17fixed_time_equal2Ev"))
        self.assertFalse(gate.is_helper("memcmp"))


class WhatMustNotBeFlagged(unittest.TestCase):
    """A false positive on the real helper would make the gate useless."""

    def test_the_fold(self):
        self.assertEqual(kinds(*FOLD), [])

    def test_branches_on_the_length_and_the_index(self):
        # Every jump in the helper: n == 0, n >= 8, the loop bounds.
        self.assertEqual(kinds(
            "test %rdx,%rdx", "je EMPTY",
            "cmp $0x8,%rdx", "jae WIDE",
            "xor %eax,%eax", "xor %ecx,%ecx", "jmp TAIL",
            "WIDE:", "mov %rdx,%r9", "and $0xfffffff8,%r9", "xor %r8d,%r8d",
            "VEC:",
            "movdqu (%rdi,%r8,1),%xmm0", "pxor (%rsi,%r8,1),%xmm0",
            "por %xmm0,%xmm1", "add $0x10,%r8", "cmp %r9,%r8", "jne VEC",
            "pxor %xmm0,%xmm0", "pcmpeqb %xmm1,%xmm0", "pmovmskb %xmm0,%ecx",
            "cmp $0xffff,%ecx",                      # all sixteen bytes were equal?
            "mov %r9,%rax",
            "TAIL:", "cmp %rdx,%rax", "je DONE",
            "movzbl (%rsi,%rax,1),%r8d", "xor (%rdi,%rax,1),%r8b", "movzbl %r8b,%r8d",
            "or %r8d,%ecx", "inc %rax", "jmp TAIL",
            "DONE:", "test %ecx,%ecx", "sete %al", "ret",
            "EMPTY:", "mov $0x1,%al", "ret"), [])

    def test_a_register_reused_after_the_loop(self):
        # %rcx indexes the vector loop and holds the accumulator afterwards.
        # Nothing may "remember" the later taint during the loop.
        self.assertEqual(kinds(
            "xor %ecx,%ecx", "mov %rdx,%rax", "and $0xfffffff8,%rax",
            "VEC:", "movdqu (%rdi,%rcx,1),%xmm0", "pxor (%rsi,%rcx,1),%xmm0",
            "por %xmm0,%xmm1", "add $0x10,%rcx", "cmp %rcx,%rax", "jne VEC",
            "pmovmskb %xmm1,%ecx",                     # now it is the accumulator
            "cmp %rdx,%rax", "jae DONE",
            "TAIL:", "movzbl (%rsi,%rax,1),%r8d", "xor (%rdi,%rax,1),%r8b",
            "or %r8d,%ecx", "inc %rax", "cmp %rdx,%rax", "jne TAIL",
            "DONE:", "test %ecx,%ecx", "sete %al", "ret"), [])

    def test_fall_through_of_a_conditional_branch(self):
        # The block after `jae` is reached only by falling through. It is not
        # unreachable code, and must not be analyzed as "assume the worst".
        self.assertEqual(kinds(
            "test %rdx,%rdx", "je T",
            "cmp $0x8,%rdx", "jae V",
            "xor %eax,%eax", "jmp S",
            "T:", "ret",
            "V:", "mov %rdx,%rax", "and $-8,%rax", "xor %ecx,%ecx",
            "S:", "cmp %rcx,%rax", "jne S", "ret"), [])

    def test_alignment_padding(self):
        # Padding sits between an unconditional jump and its target. It is
        # never executed and must not become a block that falls into the
        # target carrying a worst-case state -- which would make the loop
        # bound below look data-dependent.
        for pad in ("nopw %cs:0x0(%rax,%rax,1)", "nopl 0x0(%rax)", "xchg %ax,%ax",
                    "data16 cs nopw 0x0(%rax,%rax,1)"):
            self.assertEqual(kinds("jmp REAL", pad,
                                   "REAL:", "xor %eax,%eax",
                                   "LOOP:", "movzbl (%rsi,%rax,1),%ecx",
                                   "xor (%rdi,%rax,1),%cl", "or %ecx,%edx",
                                   "inc %rax", "cmp %r8,%rax", "jne LOOP",
                                   "test %edx,%edx", "sete %al", "ret"), [], pad)

    def test_zeroing_idiom(self):
        self.assertEqual(kinds("movzbl (%rdi),%eax", "xor %eax,%eax",
                               "cmp %eax,%ecx", "je OUT", "ret", "OUT:", "ret"), [])
        self.assertEqual(kinds("movdqu (%rdi),%xmm1", "pxor %xmm1,%xmm1",
                               "por %xmm1,%xmm2", "pmovmskb %xmm2,%eax",
                               "cmp $0xffff,%eax", "je OUT", "ret", "OUT:", "ret"), [])
        # The idiom has to be a register with itself.
        self.assertEqual(kinds("movzbl (%rdi),%eax", "xor %eax,%ecx",
                               "test %ecx,%ecx", "je OUT", "ret", "OUT:", "ret"), [BRANCH])

    def test_prefixes_and_inert_instructions(self):
        self.assertEqual(kinds("endbr64", "push %rbp", "mov %rsp,%rbp",
                               "mov %rdi,-0x8(%rbp)", "mov -0x8(%rbp),%rax",
                               "movzbl (%rax),%ecx", "test %ecx,%ecx", "sete %al",
                               "pop %rbp", "ret"), [])

    def test_any_other_call_is_a_violation(self):
        self.assertEqual(kinds("mov %rdi,%rsi", "mov $0x14,%edx",
                               "xor %eax,%eax", "call EXTERN printf", "ret"), [CALL])


class FailsClosed(unittest.TestCase):
    """Whatever the parser cannot read must be an error, never a pass."""

    def check_error(self, *items):
        with self.assertRaises(gate.GateError):
            run(*items)

    def test_intel_syntax(self):
        # An objdump without -M att: nothing here is an AT&T operand.
        self.check_error("mov rax, rcx", "cmp rax, rdx", "jne 0x3 <f+0x3>", "ret")

    def test_unknown_instruction_without_operands(self):
        self.check_error("frobnicate")

    def test_unknown_register(self):
        self.check_error("mov %qrax,%rax")

    def test_string_data_instructions(self):
        for insn in ("rep movsb", "stosq", "lodsb"):
            self.check_error(insn)

    def test_bad_disassembly(self):
        self.check_error("(bad)")
        self.check_error("<unknown>")

    def test_branch_into_the_middle_of_nothing(self):
        self.check_error("jmp 5 <f+0x5>", "ret")

    def test_empty_function(self):
        self.check_error()

    def test_unparseable_objdump_line(self):
        with self.assertRaises(gate.GateError):
            gate.parse_objdump("0000000000000000 <f>:\n   0:\tret\n what is this line\n")

    def test_unreachable_block_assumes_the_worst(self):
        # Dead code, or an edge this analysis failed to see: either way the
        # gate does not stay silent about a branch in it.
        self.assertEqual(kinds("jmp END", "DEAD:", "cmp %rax,%rcx", "je D2", "D2:", "ret",
                               "END:", "ret"), [BRANCH])


class Parsing(unittest.TestCase):

    def test_operands_with_commas_inside_parentheses(self):
        self.assertEqual(gate._split_instr("mov    0x4(%rsi,%rcx,1),%r9d"),
                         ("mov", ["0x4(%rsi,%rcx,1)", "%r9d"]))
        self.assertEqual(gate._split_instr("data16 cs nopw 0x0(%rax,%rax,1)"),
                         ("nopw", ["0x0(%rax,%rax,1)"]))
        self.assertEqual(gate._split_instr("rep cmpsb"), ("cmpsb", []))
        self.assertEqual(gate._split_instr("callq  1a <f+0x1a>"), ("call", ["1a <f+0x1a>"]))

    def test_rip_relative_comment_and_brace_suffixes(self):
        # objdump appends the target address of a rip-relative operand.
        self.assertEqual(gate._split_instr("vmovdqa 0x0(%rip),%ymm1        # 37 <f+0x37>"),
                         ("vmovdqa", ["0x0(%rip)", "%ymm1"]))
        # AVX-512 write masks, zeroing, embedded broadcast.
        self.assertEqual(gate._split_instr("vpaddq (%rdi,%rax,8){1to8},%ymm3,%ymm4{%k5}"),
                         ("vpaddq", ["(%rdi,%rax,8)", "%ymm3", "%ymm4"]))
        self.assertEqual(gate._masks("vpaddq (%rdi,%rax,8){1to8},%ymm3,%ymm4{%k5}"), [("k5", False)])
        self.assertEqual(gate._masks("vmovdqu8 %ymm1,%ymm2{%k1}{z}"), [("k1", True)])
        self.assertEqual(gate._masks("vpxor %ymm1,%ymm1,%ymm2"), [])

    def test_register_families(self):
        for narrow in ("al", "ax", "eax", "rax", "ah"):
            self.assertEqual(gate._family(narrow)[0], "rax")
        self.assertEqual(gate._family("sil")[0], "rsi")
        self.assertEqual(gate._family("dil")[0], "rdi")
        self.assertEqual(gate._family("r10b")[0], "r10")
        # A 32-bit write covers the whole 64-bit register; an 8-bit one does not.
        self.assertEqual(gate._family("edx"), ("rdx", True))
        self.assertEqual(gate._family("dl"), ("rdx", False))
        self.assertEqual(gate._family("r8w"), ("r8", False))
        self.assertEqual(gate._family("ymm3"), ("v3", True))
        with self.assertRaises(gate.GateError):
            gate._family("qrax")

    def test_size_suffixes(self):
        self.assertEqual(gate._stem("cmpb"), "cmp")
        self.assertEqual(gate._stem("imull"), "imul")
        self.assertEqual(gate._stem("sal"), "sal")
        self.assertEqual(gate._stem("sete"), "sete")
        # The 32-bit suffix is 'd' in AVX-512's mask mnemonics.
        self.assertEqual(gate._stem("kortestd"), "kortest")
        self.assertEqual(gate._stem("ktestw"), "ktest")
        self.assertTrue(gate._stem("kortestd") in gate._FLAG_SETTERS)
        self.assertTrue(gate._stem("kortestd") in gate._COMPARES)
        # ... which must not turn vector instructions into flag setters.
        for not_flags in ("vpxord", "vpand", "vpblendd", "vpcmpeqd", "kmovd"):
            self.assertFalse(gate._stem(not_flags) in gate._FLAG_SETTERS, not_flags)

    def test_relocation_names_the_target(self):
        units = gate.parse_objdump(asm("call EXTERN bcmp", "ret"))
        self.assertEqual(units["f"][0].reloc, "bcmp")
        units = gate.parse_objdump(asm("jmp EXTERN " + HELPER))
        self.assertTrue(gate.is_helper(units["f"][0].reloc))

    def test_every_code_section(self):
        # An inline function's out-of-line copy lives in its own section, with
        # addresses that start over.
        text = asm("call EXTERN " + HELPER, "ret", symbol="wrap") + \
            "Disassembly of section .text." + HELPER[1:] + ":\n\n" + \
            asm(*FOLD, symbol=HELPER)
        units = gate.parse_objdump(text)
        self.assertEqual(sorted(units), sorted(["wrap", HELPER]))
        self.assertEqual(units[HELPER][0].addr, "0")

    def test_symbol_twice(self):
        with self.assertRaises(gate.GateError):
            gate.parse_objdump(asm("ret") + asm("ret"))

    def test_gate_follows_the_helper_across_sections(self):
        units = gate.parse_objdump(asm("call EXTERN " + HELPER, "ret", symbol="wrap")
                                   + asm(*FOLD, symbol=HELPER))
        found, reached = gate.analyze(units["wrap"])
        self.assertEqual((found, reached), ([], {HELPER}))
        self.assertEqual(gate.analyze(units[HELPER]), ([], set()))


class Mutator(unittest.TestCase):

    def mutate(self, *args):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "integrity.hpp")
            shutil.copy(os.path.join(HERE, "..", "include", "byoio", "stun", "integrity.hpp"), path)
            with open(path) as f:
                before = f.read()
            with contextlib.redirect_stdout(io.StringIO()):
                rc = mutator.main(["mutate_constant_time.py", path] + list(args))
            with open(path) as f:
                after = f.read()
        return rc, before, after

    def test_every_mutation_replaces_the_helper(self):
        for name in mutator.MUTATIONS:
            rc, before, after = self.mutate(name)
            self.assertEqual(rc, 0)
            self.assertNotEqual(before, after, name)
            # The rest of the header is untouched.
            head = before.index("// Constant-time equality for fixed-length secrets")
            self.assertEqual(before[:head], after[:head])
            tail = "namespace detail {"
            self.assertEqual(before[before.index(tail):], after[after.index(tail):], name)

    def test_default_mutation_is_still_std_equal(self):
        self.assertEqual(self.mutate()[2], self.mutate("std::equal")[2])

    def test_unknown_mutation_fails(self):
        with self.assertRaises(SystemExit):
            self.mutate("no-such-mutation")

    def test_missing_helper_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "x.hpp")
            with open(path, "w") as f:
                f.write("int main() {}\n")
            with self.assertRaises(SystemExit):
                mutator.main(["mutate_constant_time.py", path])


class EndToEnd(unittest.TestCase):
    """The real header, a real compiler, the real command."""

    def setUp(self):
        self.cc = shutil.which("clang++") or shutil.which("g++")
        if not self.cc or not shutil.which("objdump"):
            self.skipTest("needs a C++ compiler and objdump")
        self.include = os.path.join(HERE, "..", "include")

    def mutated(self, name):
        tmp = tempfile.mkdtemp(prefix="byoio-ct-test-")
        self.addCleanup(shutil.rmtree, tmp)
        inc = os.path.join(tmp, "include")
        shutil.copytree(self.include, inc)
        header = os.path.join(inc, "byoio", "stun", "integrity.hpp")
        subprocess.run([sys.executable, os.path.join(HERE, "mutate_constant_time.py"), header, name],
                       check=True, stdout=subprocess.DEVNULL)
        return inc

    def test_the_real_helper_passes(self):
        for opt in ("-O2", "-O3"):
            ok, lines = gate.check(self.cc, [opt], os.path.normpath(self.include))
            self.assertTrue(ok, " ".join(lines))

    def test_every_mutation_fails_as_a_violation(self):
        # Not as "could not analyze": the gate has to see the branch or the
        # call and name it.
        for name in mutator.MUTATIONS:
            inc = self.mutated(name)
            for opt in ("-O2", "-O3"):
                ok, lines = gate.check(self.cc, [opt], inc)
                self.assertFalse(ok, "%s %s passed" % (name, opt))
                self.assertTrue(any("target:" in l or "EFLAGS set by" in l for l in lines),
                                "%s %s: no branch or call was named:\n%s" % (name, opt, lines))

    def test_command_line_exit_status(self):
        def call(*argv, **env):
            out = io.StringIO()
            saved = {k: os.environ.get(k) for k in env}
            os.environ.update(env)
            try:
                with contextlib.redirect_stdout(out):
                    rc = gate.main(["check_constant_time.py"] + list(argv))
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            return rc, out.getvalue()

        rc, out = call(self.cc, "-O2")
        self.assertEqual((rc, out.split(":")[0]), (0, "OK"))

        rc, out = call(self.cc, "-O2", INCLUDE=self.mutated("memcmp"))
        self.assertEqual((rc, out.split(":")[0]), (1, "FAIL"))
        self.assertIn("call", out)

        # The default compiler and flags are the CI release configuration.
        rc, out = call()
        self.assertEqual(rc, 0)
        self.assertIn("clang++ -O2", out)

        # Not analyzable is a third state, distinct from a violation.
        rc, out = call("no-such-compiler-xyz", "-O2")
        self.assertEqual((rc, out.split(":")[0]), (2, "FAIL"))
        self.assertIn("could not analyze", out)

        # A header that does not compile is reported, not swallowed.
        with tempfile.TemporaryDirectory() as tmp:
            rc, out = call(self.cc, "-O2", INCLUDE=tmp)
        self.assertEqual(rc, 1)
        self.assertIn("does not compile", out)

    def test_flags_are_passed_through(self):
        for opt in ("-O1", "-Os"):
            ok, lines = gate.check(self.cc, [opt], os.path.normpath(self.include))
            self.assertTrue(ok, " ".join(lines))

    def test_wider_instruction_sets(self):
        # x86-64-v3 (AVX2) and AVX-512: ymm/zmm registers, masked writes,
        # rip-relative constants. Whether the installed compiler defaults to
        # any of them is not assumed -- the flags are passed explicitly.
        # (The hosted runner's g++ emits AVX2 with no flag at all.)
        for march in ("-march=x86-64-v2", "-march=x86-64-v3", "-march=skylake-avx512"):
            for opt in ("-O2", "-O3"):
                ok, lines = gate.check(self.cc, [opt, march], os.path.normpath(self.include))
                self.assertTrue(ok, "%s %s: %s" % (march, opt, " ".join(lines)))


if __name__ == "__main__":
    unittest.main()
