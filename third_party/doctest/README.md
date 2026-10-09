# Vendored doctest

Version: **2.5.3** (upstream tag `v2.5.3`).

- Project: https://github.com/doctest/doctest
- Release: https://github.com/doctest/doctest/releases/tag/v2.5.3
- Header: https://raw.githubusercontent.com/doctest/doctest/v2.5.3/doctest/doctest.h
- License: upstream `LICENSE.txt` (MIT), included alongside the header.
- Header SHA-256: `cfd518a3ef90f67e1f3ba514df23fb3627437de1a2feeba78cf5062a40021421`

The header is an unmodified upstream release artifact. It is used only by the
repository's tests, through the `byoio_doctest` CMake interface target.

To update, download the single header and license from a tagged upstream release,
update this version/checksum, and rebuild/run all tests with GCC and Clang while
keeping warnings-as-errors enabled. Avoid editing the generated header locally;
prefer an upstream release containing any required compatibility fixes.

2.5.3 replaces the previous 2.4.11 copy and local `<ciso646>` compatibility patch.
Upstream now uses `<version>` with modern C++ language modes, avoiding the
libstdc++ 15 warning encountered after the system upgrade.
