#!/usr/bin/env python3
"""Negative-control helper for tools/check_constant_time.sh.

Replaces the body of byoio::stun::fixed_time_equal in a COPY of the include
tree with a short-circuiting std::equal, so the gate can be proven to fail
on exactly the code it exists to reject.

Usage: tools/mutate_constant_time.py <path-to-integrity.hpp>

Kept out of the CI YAML on purpose: the mutation involves regex + C++ source
and was unreadable (and initially malformed) when inlined as a nested
heredoc. Exit status is non-zero if the helper could not be found, so a
renamed function makes the negative control FAIL rather than pass vacuously.
"""
import re
import sys

if len(sys.argv) != 2:
    sys.exit("usage: mutate_constant_time.py <path-to-integrity.hpp>")

path = sys.argv[1]
src = open(path).read()

# The helper: attribute, signature, then a body up to the first "\n}\n".
pattern = re.compile(
    r"\[\[nodiscard\]\] inline bool fixed_time_equal\(.*?\n\}\n", re.S)
match = pattern.search(src)
if not match:
    sys.exit("fixed_time_equal not found in " + path +
             " -- rename the helper? the negative control needs it")

mutated = (
    "[[nodiscard]] inline bool fixed_time_equal(const std::byte* a, "
    "const std::byte* b,\n"
    "                                           std::size_t n) noexcept {\n"
    "    return std::equal(a, a + n, b);\n"
    "}\n")
open(path, "w").write(src[:match.start()] + mutated + src[match.end():])
print("mutated fixed_time_equal -> std::equal in", path)
