#!/usr/bin/env bash
# Verify that a fixed-length secret comparison compiles to code with no
# data-dependent control flow.
#
# WHY A SCRIPT AND NOT A UNIT TEST: constant-time-ness is a property of the
# OPTIMIZED MACHINE CODE, not of the source. std::equal and an XOR-fold are
# functionally identical, so no behavioral test can tell them apart -- this
# was confirmed empirically (a std::equal mutation passed every unit test).
# It is also compiler- and flag-dependent, which is exactly why it must NOT
# gate the normal suite: a Debug build, -O0, or a different compiler emits
# a different (still correct) shape. Run this when the helper, the
# compiler, or the optimization flags change.
#
# METHOD: compile a noinline wrapper around the real helper with the
# production optimization level, disassemble it, and reject any conditional
# jump/cmov whose condition derives from a compare against LOADED DATA
# (a memory operand). Branches on the loop index or the length are fine:
# the length is public.
#
# Usage: tools/check_constant_time.sh [compiler] [flags]
#        default: clang++ -O2 (the CI release configuration)
#        INCLUDE=<dir>   override the include root (to check a mutated copy
#                        and prove the script discriminates -- see the
#                        negative control recorded in the commit that added it)
set -euo pipefail

CC="${1:-clang++}"
FLAGS="${2:--O2}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INC="${INCLUDE:-$ROOT/include}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/probe.cpp" <<'CPP'
#include "byoio/stun/integrity.hpp"
extern "C" __attribute__((noinline)) bool real_compare(const std::byte* a,
                                                        const std::byte* b, std::size_t n) {
    return byoio::stun::fixed_time_equal(a, b, n);
}
CPP

"$CC" -std=c++20 $FLAGS -I "$INC" -c -o "$TMP/probe.o" "$TMP/probe.cpp"

# Full body of real_compare (by symbol, not "until first ret": the length-0
# early return would truncate the dump).
objdump -d --no-show-raw-insn -j .text "$TMP/probe.o" |
    awk '/^[0-9a-f]+ <real_compare>:/{f=1; print; next}
         f && /^[0-9a-f]+ </{exit}
         f{print}' > "$TMP/body.txt"

if ! grep -q real_compare "$TMP/body.txt"; then
    echo "FAIL: real_compare not found in the disassembly" >&2; exit 1
fi

# A data-dependent branch = a conditional jump that follows a compare with a
# memory operand within the same basic block. Walk the body and flag any
# `cmp`/`test` that references `(%r..)` and is followed by a jump before the
# next compare. (The legitimate loop-bound compares are reg/reg or imm.)
violations=$(awk '
    /^[[:space:]]*[0-9a-f]+:/ {
        line = $0
        is_cmp   = (line ~ /[[:space:]](cmp|test)[bwlq]?[[:space:]]/)
        cmp_mem  = (line ~ /[[:space:]](cmp|test)[bwlq]?[[:space:]].*[(]%r/)
        is_jcc   = (line ~ /[[:space:]]j(e|ne|l|g|b|a|be|ae|le|ge|s|ns|z|nz)[[:space:]]/)
        is_cmov  = (line ~ /[[:space:]]cmov[a-z]+[[:space:]]/)
        if (is_cmp)  { data_cmp = cmp_mem; pending = line; next }
        if (is_jcc && data_cmp) {
            print "  data-dependent branch after: " pending
            print "                       at: " line
        }
        if (is_cmov) { print "  cmov (data select): " line }
        if (line ~ /[[:space:]]ret/) { data_cmp = 0 }
    }' "$TMP/body.txt")

if [ -n "$violations" ]; then
    echo "FAIL: data-dependent control flow in fixed_time_equal ($CC $FLAGS, $INC):"
    echo "$violations"
    exit 1
fi
echo "OK: fixed_time_equal has no data-dependent control flow ($CC $FLAGS, $INC)"
