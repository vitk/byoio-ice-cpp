#!/usr/bin/env bash
# Negative control for tools/check_constant_time.py: prove that the gate still
# fails on the code it exists to reject, on every compiler and optimization
# level its positive steps check.
#
# A positive step ("the real helper passes") says nothing about whether the
# gate would notice a short-circuiting compare. And which shape that compare
# takes depends on the toolchain: std::equal is a compare loop with libstdc++
# 13 and a call to memcmp with libstdc++ 15. The gate that only looked for the
# compare instruction passed its control locally and failed on its first run
# on the runner, where std::equal compiles to the call. So every mutation in
# tools/mutate_constant_time.py is checked here, with every compiler/level pair.
#
# Exit status 0 only if each (mutation, compiler, level) makes the gate exit
# with status 1: a VIOLATION, named. Exit 0 from the gate is a gate that has
# gone blind; exit 2 ("could not analyze") is a gate that choked, which is not
# detection either. Both are reported as errors.
#
# Usage: tools/constant_time_negative_control.sh [compiler ...]
#        default: clang++ and g++, at -O2 and -O3 each
#        GATE=<path>   run a different gate, to prove that THIS control fails
#                      when the gate is broken (see tools/README.md).
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GATE="${GATE:-$ROOT/tools/check_constant_time.py}"
MUTATE="$ROOT/tools/mutate_constant_time.py"

run_gate() {
    if [ -x "$GATE" ]; then "$GATE" "$@"; else python3 "$GATE" "$@"; fi
}

compilers=("$@")
[ ${#compilers[@]} -eq 0 ] && compilers=(clang++ g++)

broken=0
while read -r mutation; do
    mut="$(mktemp -d)"
    cp -r "$ROOT/include" "$mut/include"
    # Fail HERE if the mutator cannot find the helper (renamed?). Left alone,
    # the copy would be unmutated, the gate would rightly pass it, and this
    # control would blame the gate.
    if ! python3 "$MUTATE" "$mut/include/byoio/stun/integrity.hpp" "$mutation" > /dev/null; then
        echo "::error::could not apply the '$mutation' mutation -- was fixed_time_equal renamed?"
        rm -rf "$mut"
        exit 2
    fi
    for cc in "${compilers[@]}"; do
        for opt in -O2 -O3; do
            # `|| status=$?` is errexit-safe: under `bash -e` a bare failing
            # assignment would exit before the status is captured.
            status=0
            output="$(INCLUDE="$mut/include" run_gate "$cc" "$opt" 2>&1)" || status=$?
            if [ "$status" -eq 1 ]; then
                echo "negative control OK: $cc $opt rejects '$mutation' as a violation"
            elif [ "$status" -eq 0 ]; then
                echo "::error::the gate PASSED a '$mutation' body with $cc $opt -- it no longer detects what it exists to detect"
                broken=1
            else
                echo "::error::the gate could not analyze the '$mutation' body with $cc $opt (exit $status) -- that is not detection:"
                printf '%s\n' "$output" | sed 's/^/    /'
                broken=1
            fi
        done
    done
    rm -rf "$mut"
done < <(python3 "$MUTATE" --list)

[ "$broken" -eq 0 ] || echo "::error::the constant-time gate is broken for at least one compiler/level pair -- see above"
exit "$broken"
