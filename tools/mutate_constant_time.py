#!/usr/bin/env python3
"""Negative-control helper for tools/check_constant_time.py.

Replaces byoio::stun::fixed_time_equal in a COPY of the include tree with a
comparison that IS allowed to short-circuit, so the gate can be proven to fail
on the code it exists to reject.

Usage: tools/mutate_constant_time.py <path-to-integrity.hpp> [mutation]
       tools/mutate_constant_time.py --list

There are several mutations on purpose: each one compiles to a DIFFERENT
shape, and a different rule in the gate has to catch it --

  std::equal   std::equal(a, a + n, b). Whatever the standard library makes of
               it: a byte-at-a-time loop with a compare against memory
               (libstdc++ 13), or a call to memcmp (libstdc++ 15 -- this form
               slipped through an earlier version of the gate, which only
               looked for compare instructions).
  memcmp       __builtin_memcmp(a, b, n) == 0. A call, on every toolchain.
  early-exit   An explicit loop that returns at the first differing byte. The
               straightforward short-circuit, written by hand.
  block-fold   Folds eight bytes at a time but returns as soon as a block
               differs. The branch is on an ACCUMULATOR held in a register,
               never on a compare with a memory operand -- a second blind spot
               of the earlier gate.

Exit status is non-zero if the helper or the mutation could not be found, so a
renamed function or a typo makes the negative control FAIL rather than pass
vacuously.
"""
import re
import sys

SIGNATURE = ("[[nodiscard]] inline bool fixed_time_equal(const std::byte* a, "
             "const std::byte* b,\n"
             "                                           std::size_t n) noexcept {\n")

MUTATIONS = {
    "std::equal": SIGNATURE + "    return std::equal(a, a + n, b);\n}\n",
    "memcmp": SIGNATURE + "    return __builtin_memcmp(a, b, n) == 0;\n}\n",
    "early-exit": SIGNATURE + """\
    for (std::size_t i = 0; i < n; ++i) {
        const auto x = std::to_integer<std::uint8_t>(a[i]);
        const auto y = std::to_integer<std::uint8_t>(b[i]);
        if (x != y) return false;
    }
    return true;
}
""",
    "block-fold": SIGNATURE + """\
    for (std::size_t i = 0; i < n; i += 8) {
        unsigned block = 0;
        const std::size_t end = std::min(i + 8, n);
        for (std::size_t j = i; j < end; ++j) {
            block |= static_cast<unsigned>(std::to_integer<std::uint8_t>(a[j])) ^
                     static_cast<unsigned>(std::to_integer<std::uint8_t>(b[j]));
        }
        if (block != 0) return false;
    }
    return true;
}
""",
}

DEFAULT = "std::equal"


def main(argv):
    if argv[1:] == ["--list"]:
        for name in MUTATIONS:
            print(name)
        return 0
    if len(argv) not in (2, 3):
        sys.exit("usage: mutate_constant_time.py <path-to-integrity.hpp> "
                 "[mutation]  (or --list)")
    name = argv[2] if len(argv) == 3 else DEFAULT
    if name not in MUTATIONS:
        sys.exit("unknown mutation %r -- choose one of: %s"
                 % (name, ", ".join(MUTATIONS)))
    path = argv[1]
    with open(path) as f:
        src = f.read()

    # The helper: attribute, signature, then a body up to the first "\n}\n".
    pattern = re.compile(
        r"\[\[nodiscard\]\] inline bool fixed_time_equal\(.*?\n\}\n", re.S)
    match = pattern.search(src)
    if not match:
        sys.exit("fixed_time_equal not found in " + path +
                 " -- rename the helper? the negative control needs it")

    with open(path, "w") as f:
        f.write(src[:match.start()] + MUTATIONS[name] + src[match.end():])
    print("mutated fixed_time_equal -> %s in %s" % (name, path))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
