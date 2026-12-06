#!/usr/bin/env bash
# A consumer's view of a release commit or tag, and the checks that keep this
# script honest.
#
#   tools/release_check/release-check.sh check <commit-ish>
#       Run before pushing a tag; CI runs it on every push. Exports the tree
#       with git archive (no .git, and nothing gitignored comes along), then
#       follows the README's "Install + pkg-config" and "Using this as a
#       dependency" against a scratch prefix: configure, build, ctest,
#       install, and a consumer built three ways (pkg-config, find_package,
#       FetchContent pinned to that commit). The version must also agree in
#       the three sites it is written to in the tree, in the installed
#       byoio.pc and byoioConfigVersion.cmake, in what pkg-config reports,
#       and -- for a vX.Y.Z tag -- in the tag's own name.
#   tools/release_check/release-check.sh selftest
#       The comparisons reject broken input: a wrong version at every site, a
#       truncated or reworded line, a ctest summary with the wrong number of
#       suites. No build; seconds.
#   tools/release_check/release-check.sh control
#       Three broken bumps of HEAD, each put through `check` end to end, each
#       of which must be rejected before anything is built. Seconds.
#
# Environment:
#   RELCHECK_DIR          scratch directory for the logs and everything a run
#                         builds. Default: <repo>/tmp/release-check
#                         (git-ignored).
#   BYOIO_REPOSITORY      what FetchContent clones from, a path or a URL.
#                         Default: this clone. CI passes its own checkout, so
#                         the job needs neither a second copy of the
#                         repository nor a credential.
#   BYOIO_CONSUMER_EXPECT (control) the HMAC sum the consumer must see.
#   JOBS                  parallel compile jobs. Default: 4, the CI runner's.
#
# Needs cmake >= 3.22, a C++20 compiler, pkg-config and OpenSSL's development
# headers. The default build registers the 25 test suites and no example:
# nothing here needs coturn or libnice, so no test skips and no fixture is
# started.
set -uo pipefail

S=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$S/../.." && pwd)
W=${RELCHECK_DIR:-$ROOT/tmp/release-check}   # logs
O=$W/out                                   # everything a run builds
BYOIO_REPOSITORY=${BYOIO_REPOSITORY:-$ROOT}
EXPECT_SUITES=25   # what the default build registers (tests/CMakeLists.txt)
JOBS=${JOBS:-4}    # parallel compile jobs
fail=0
rev=""

step() { echo; echo "== $*"; }
ok() { echo "   ok ($*)"; }
bad() { echo "   FAILED ($*)"; fail=1; }
check() { if [ "$1" -eq 0 ]; then ok "$2"; else bad "$2 exit $1"; fi; }
# A step nothing later can survive: stop at its first failure.
must() { if [ "$1" -eq 0 ]; then ok "$2"; else bad "$2 exit $1"; finish; fi; }
finish() {
    echo
    if [ "$fail" -eq 0 ]; then echo "release check $rev: PASS"; else echo "release check $rev: FAIL"; fi
    exit "$fail"
}
no_warnings() {  # <log>
    local n
    n=$(grep -c 'warning:' "$1" 2>/dev/null)
    if [ "${n:-0}" -eq 0 ]; then ok "no compiler warnings"; else bad "$n compiler warnings ($1)"; fi
}

# ---- Reading and comparing the version ---------------------------------
# Each pattern is the whole line, closing paren included: a truncated or
# reworded line does not match and so reads as empty, which the comparison
# reports like any other wrong value.
read_tree_versions() {  # <exported tree>
    v_cmake=$(sed -nE 's/^project\(byoio_ice_cpp LANGUAGES CXX VERSION ([0-9]+\.[0-9]+\.[0-9]+)\)$/\1/p' "$1/CMakeLists.txt")
    v_readme=$(sed -nE 's/^This is a `([0-9]+\.[0-9]+\.[0-9]+)`, pre-1\.0 library:$/\1/p' "$1/README.md")
    v_log=$(sed -nE 's/^## \[([0-9]+\.[0-9]+\.[0-9]+)\] — [0-9]{4}-[0-9]{2}-[0-9]{2}$/\1/p' "$1/CHANGELOG.md" | head -1)
}

# Prints what is wrong with a site that reads `got` when the version is
# `want`, and answers 1. Prints nothing and answers 0 when they agree. An
# empty reading is always wrong: two sites that both read nothing do not
# agree.
site_problem() {  # <site> <got> <want>
    if [ -n "$3" ] && [ "$2" = "$3" ]; then return 0; fi
    echo "$1 says '$2', CMakeLists.txt says '$3'"
    return 1
}

# What is wrong with the versions in a tree: one line per problem, answering
# 1 when there is any. `want` is the version a vX.Y.Z tag names, empty for a
# commit.
tree_problems() {  # <tree> <want>
    local pair problem any=0
    read_tree_versions "$1"
    if [ -z "$v_cmake" ]; then
        echo "CMakeLists.txt has no whole line 'project(byoio_ice_cpp LANGUAGES CXX VERSION x.y.z)'"
        any=1
    fi
    for pair in "README.md=$v_readme" "newest CHANGELOG release=$v_log"; do
        problem=$(site_problem "${pair%%=*}" "${pair#*=}" "$v_cmake") || { echo "$problem"; any=1; }
    done
    if [ -n "$2" ] && [ "$v_cmake" != "$2" ]; then
        echo "the tag names '$2', CMakeLists.txt says '$v_cmake'"
        any=1
    fi
    return "$any"
}

# The versions the installed package reports. PKG_CONFIG_PATH must already
# point at its lib/pkgconfig. A file that is not there reads as empty.
read_installed_versions() {  # <prefix>
    v_pc=$(sed -nE 's/^Version: (.*)$/\1/p' "$1/lib/pkgconfig/byoio.pc" 2>/dev/null)
    v_pkg=$(pkg-config --modversion byoio 2>/dev/null)
    v_cfg=$(sed -nE 's/^set\(PACKAGE_VERSION "([0-9]+\.[0-9]+\.[0-9]+)"\)$/\1/p' \
            "$1/lib/cmake/byoio/byoioConfigVersion.cmake" 2>/dev/null)
}

# The same for the installed package, against v_cmake.
installed_problems() {
    local pair problem any=0
    for pair in "installed byoio.pc=$v_pc" "pkg-config --modversion byoio=$v_pkg" \
                "installed byoioConfigVersion.cmake=$v_cfg"; do
        problem=$(site_problem "${pair%%=*}" "${pair#*=}" "$v_cmake") || { echo "$problem"; any=1; }
    done
    return "$any"
}

# Prints what is wrong with a ctest log, and answers 1, unless every suite
# passed and there were EXPECT_SUITES of them: "0 tests failed out of 0" is a
# run that registered nothing, not a pass. CTest 4.5 and later name the
# failures only when there are some; either wording is taken, and no other.
ctest_problem() {  # <log>
    local line re
    line=$(grep -E 'tests passed|tests failed' "$1" 2>/dev/null | tail -1)
    re="^100% tests passed(, 0 tests failed)? out of $EXPECT_SUITES$"
    if [[ $line =~ $re ]]; then return 0; fi
    echo "ctest: '${line:-no summary line}', expected '100% tests passed out of $EXPECT_SUITES' and none failed"
    return 1
}

# Runs one of the *_problem functions: one ok line when it found nothing,
# one FAILED line per problem otherwise.
report() {  # <what is true when clean> <function> [arguments...]
    local what=$1 fn=$2 problems line
    shift 2
    if problems=$("$fn" "$@"); then
        ok "$what"
    elif [ -n "$problems" ]; then
        while IFS= read -r line; do bad "$line"; done <<< "$problems"
    else
        bad "$what: rejected with nothing said"
    fi
}

# The consumer checks what it computes and exits non-zero when an expectation
# fails. Prove that here: run it once more with an expectation it must reject.
consumer_control() {  # <binary>
    if BYOIO_CONSUMER_EXPECT=1 "$1" > /dev/null 2>&1; then
        bad "the consumer accepted an HMAC sum it was told not to expect ($1): a consumer that cannot fail is not a check"
    else
        ok "the consumer rejects a wrong expectation"
    fi
}

# ---- check --------------------------------------------------------------
cmd_check() {
    local from_dir="" want="" what="CMakeLists.txt, README.md and the newest CHANGELOG release agree"
    local commit rc got flags
    if [ "${1:-}" = "--from-dir" ]; then from_dir=$2; shift 2; fi
    rev=${1:?commit-ish}
    O=$W/out
    if [ -n "$from_dir" ]; then O=$W/from-dir-out; fi
    cd "$ROOT" || exit 1
    step "$rev"
    commit=$(git rev-parse --verify --quiet "$rev^{commit}") || { echo "   no commit '$rev'"; exit 1; }
    echo "   commit $commit"
    if [[ $rev =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
        want=${BASH_REMATCH[1]}
        what="CMakeLists.txt, README.md, the newest CHANGELOG release and the tag name agree"
    fi
    rm -rf "$O"
    if [ -n "$from_dir" ]; then
        mkdir -p "$O"
        cp -a "$from_dir" "$O/src"
        must $? "copy of $from_dir"
    else
        git for-each-ref "refs/tags/$rev" --format='tag %(objectname:short) -> %(*objectname:short)'
        mkdir -p "$O/src"
        git archive "$commit" | tar -x -C "$O/src"
        must $? "git archive"
    fi

    step "version in the tree"
    read_tree_versions "$O/src"
    echo "   CMakeLists.txt '$v_cmake'   README.md '$v_readme'   newest CHANGELOG release '$v_log'"
    report "$what" tree_problems "$O/src" "$want"
    # Wrong in the tree is wrong in everything built from it: stop here.
    [ "$fail" -eq 0 ] || finish

    step "cmake -S . -B build"
    cmake -S "$O/src" -B "$O/build" -DCMAKE_BUILD_TYPE=Debug > "$W/configure.log" 2>&1
    must $? configure

    step "cmake --build build -j $JOBS"
    cmake --build "$O/build" -j "$JOBS" > "$W/build.log" 2>&1
    must $? build
    no_warnings "$W/build.log"

    step "ctest"
    rc=0
    ctest --test-dir "$O/build" --output-on-failure --timeout 900 > "$W/ctest.log" 2>&1 || rc=$?
    grep -E 'tests passed|tests failed' "$W/ctest.log"
    if [ "$rc" -ne 0 ]; then bad "ctest exit $rc"; finish; fi
    report "all $EXPECT_SUITES suites passed" ctest_problem "$W/ctest.log"
    [ "$fail" -eq 0 ] || finish

    step "cmake --install build --prefix <scratch>"
    cmake --install "$O/build" --prefix "$O/prefix" > "$W/install.log" 2>&1
    must $? install
    diff -r "$O/src/include" "$O/prefix/include" > "$W/install.diff" 2>&1
    check $? "installed headers are the exported include/ (diff -r)"

    step "version in the installed package"
    export PKG_CONFIG_PATH="$O/prefix/lib/pkgconfig"
    read_installed_versions "$O/prefix"
    echo "   byoio.pc '$v_pc'   pkg-config '$v_pkg'   byoioConfigVersion.cmake '$v_cfg'"
    report "installed byoio.pc, pkg-config and byoioConfigVersion.cmake agree with the tree" installed_problems

    step "consumer through pkg-config"
    flags=$(pkg-config --cflags --libs byoio)
    check $? "pkg-config --cflags --libs byoio"
    echo "   $flags"
    rc=0
    c++ "$S/consumer/consumer.cpp" -o "$O/consumer-pc" -Wall -Wextra $flags \
        > "$W/consumer-pc.log" 2>&1 || rc=$?
    check $rc "c++ via pkg-config"
    if [ $rc -eq 0 ]; then
        no_warnings "$W/consumer-pc.log"
        "$O/consumer-pc"
        check $? run
        consumer_control "$O/consumer-pc"
    fi

    step "consumer through find_package(byoio CONFIG REQUIRED)"
    rc=0
    cmake -S "$S/consumer" -B "$O/consumer-build" -DCMAKE_PREFIX_PATH="$O/prefix" \
        > "$W/consumer-configure.log" 2>&1 || rc=$?
    check $rc configure
    if [ $rc -eq 0 ]; then
        rc=0
        cmake --build "$O/consumer-build" -j "$JOBS" > "$W/consumer-build.log" 2>&1 || rc=$?
        check $rc build
        if [ $rc -eq 0 ]; then
            no_warnings "$W/consumer-build.log"
            "$O/consumer-build/my_app"
            check $? run
        fi
    fi

    step "consumer through FetchContent, pinned to $commit"
    rc=0
    cmake -S "$S/fetch" -B "$O/fetch-build" -DBYOIO_REPOSITORY="$BYOIO_REPOSITORY" -DBYOIO_TAG="$commit" \
        > "$W/fetch-configure.log" 2>&1 || rc=$?
    check $rc configure
    if [ $rc -eq 0 ]; then
        got=$(git -C "$O/fetch-build/_deps/byoio-src" rev-parse HEAD 2>/dev/null)
        if [ "$got" = "$commit" ]; then ok "FetchContent checked out $got"
        else bad "FetchContent checked out '$got', not $commit"; finish; fi
        rc=0
        cmake --build "$O/fetch-build" -j "$JOBS" > "$W/fetch-build.log" 2>&1 || rc=$?
        check $rc build
        if [ $rc -eq 0 ]; then
            no_warnings "$W/fetch-build.log"
            "$O/fetch-build/my_app"
            check $? run
        fi
    fi
    finish
}

# ---- selftest -----------------------------------------------------------
# Every comparison the check makes, given the input it must refuse. A
# rejection that says nothing is one too: nothing could report it.
cmd_selftest() {
    local t=$W/selftest problems=0 out
    local good_cmake='project(byoio_ice_cpp LANGUAGES CXX VERSION 0.16.2)'
    local good_readme='This is a `0.16.2`, pre-1.0 library:'
    local good_log='## [0.16.2] — 2026-12-06'
    rev=selftest
    rm -rf "$t"
    mkdir -p "$t"

    rejects() {  # <description> <that the problem must say> <command> [arguments...]
        local what=$1 must_say=$2
        shift 2
        if out=$("$@"); then
            echo "   !!! ACCEPTED: $what"
            problems=$((problems + 1))
            return
        fi
        case $out in
            *"$must_say"*) echo "   rejected: $what -- $out" ;;
            *) echo "   !!! rejected, but not for that: $what -- ${out:-nothing said}"
               problems=$((problems + 1)) ;;
        esac
    }
    accepts() {  # <description> <command> [arguments...]
        local what=$1
        shift
        if out=$("$@") && [ -z "$out" ]; then echo "   accepted: $what"; return; fi
        echo "   !!! REJECTED or noisy: $what -- ${out:-nothing said}"
        problems=$((problems + 1))
    }
    tree() {  # <name> <CMakeLists line> <README line> <CHANGELOG text>; prints the tree's path
        mkdir -p "$t/$1"
        printf '%s\n' "$2" > "$t/$1/CMakeLists.txt"
        printf '%s\n' "$3" > "$t/$1/README.md"
        printf '%b' "$4" > "$t/$1/CHANGELOG.md"
        echo "$t/$1"
    }
    log() {  # <name> <text>; prints the log's path
        printf '%b' "$2" > "$t/$1.log"
        echo "$t/$1.log"
    }
    pc() {  # Version line of the fixture's byoio.pc
        printf 'prefix=/nowhere\n\nName: byoio-ice-cpp\nDescription: fixture\nVersion: %s\n\nCflags: -I${prefix}/include\n' \
            "$1" > "$t/prefix/lib/pkgconfig/byoio.pc"
    }
    cfg() {  # the fixture's byoioConfigVersion.cmake
        printf 'set(PACKAGE_VERSION "%s")\n' "$1" > "$t/prefix/lib/cmake/byoio/byoioConfigVersion.cmake"
    }

    step "one site against the tree's version"
    rejects "README.md one patch behind" "README.md says '0.16.1'" site_problem "README.md" 0.16.1 0.16.2
    rejects "a site that read nothing" "installed byoio.pc says ''" site_problem "installed byoio.pc" "" 0.16.2
    rejects "CMakeLists.txt's line truncated, so empty" "CMakeLists.txt says ''" site_problem "README.md" 0.16.2 ""
    rejects "both empty" "README.md says '', CMakeLists.txt says ''" site_problem "README.md" "" ""
    accepts "equal" site_problem "README.md" 0.16.2 0.16.2

    step "the three sites in a tree"
    accepts "all three bumped together" tree_problems "$(tree good "$good_cmake" "$good_readme" "$good_log")" ""
    rejects "README.md not bumped" "README.md says '0.16.1'" tree_problems \
        "$(tree readme "$good_cmake" 'This is a `0.16.1`, pre-1.0 library:' "$good_log")" ""
    rejects "the newest CHANGELOG release not bumped" "newest CHANGELOG release says '0.16.1'" tree_problems \
        "$(tree changelog "$good_cmake" "$good_readme" '## [0.16.1] — 2026-12-05')" ""
    rejects "CMakeLists.txt's line truncated" "CMakeLists.txt has no whole line" tree_problems \
        "$(tree cmake 'project(byoio_ice_cpp LANGUAGES CXX VERSION 0.16.2' "$good_readme" "$good_log")" ""
    rejects "text after CMakeLists.txt's closing paren" "CMakeLists.txt has no whole line" tree_problems \
        "$(tree after-cmake "$good_cmake) # edited by hand" "$good_readme" "$good_log")" ""
    rejects "text after README.md's colon" "README.md says ''" tree_problems \
        "$(tree after-readme "$good_cmake" 'This is a `0.16.2`, pre-1.0 library: (unreleased)' "$good_log")" ""
    rejects "README.md's line reworded (no backticks)" "README.md says ''" tree_problems \
        "$(tree reworded "$good_cmake" 'This is a 0.16.2, pre-1.0 library:' "$good_log")" ""
    rejects "CHANGELOG heading with a hyphen for the dash" "newest CHANGELOG release says ''" tree_problems \
        "$(tree hyphen "$good_cmake" "$good_readme" '## [0.16.2] - 2026-12-06')" ""
    rejects "a newer heading above the bumped one" "newest CHANGELOG release says '0.16.3'" tree_problems \
        "$(tree newer "$good_cmake" "$good_readme" '## [0.16.3] — 2026-12-07\n'"$good_log")" ""
    accepts "an Unreleased heading above the bumped one" tree_problems \
        "$(tree unreleased "$good_cmake" "$good_readme" '## [Unreleased]\n\n_Nothing yet._\n\n'"$good_log")" ""
    rejects "the tag names another version" "the tag names '0.16.1'" tree_problems "$t/good" 0.16.1
    accepts "the tag names this version" tree_problems "$t/good" 0.16.2

    step "the installed package"
    mkdir -p "$t/prefix/lib/pkgconfig" "$t/prefix/lib/cmake/byoio"
    export PKG_CONFIG_PATH="$t/prefix/lib/pkgconfig"
    v_cmake=0.16.2
    pc 0.16.2
    cfg 0.16.2
    read_installed_versions "$t/prefix"
    accepts "all three agree" installed_problems
    pc 0.16.1
    read_installed_versions "$t/prefix"
    rejects "byoio.pc, and so pkg-config, one patch behind" "pkg-config --modversion byoio says '0.16.1'" installed_problems
    pc 0.16.2
    cfg 0.16.1
    read_installed_versions "$t/prefix"
    rejects "byoioConfigVersion.cmake one patch behind" "byoioConfigVersion.cmake says '0.16.1'" installed_problems
    cfg 0.16.2
    rm "$t/prefix/lib/pkgconfig/byoio.pc"
    read_installed_versions "$t/prefix"
    rejects "byoio.pc not installed" "installed byoio.pc says ''" installed_problems
    pc 0.16.2
    rm "$t/prefix/lib/cmake/byoio/byoioConfigVersion.cmake"
    read_installed_versions "$t/prefix"
    rejects "byoioConfigVersion.cmake not installed" "byoioConfigVersion.cmake says ''" installed_problems

    step "a ctest summary"
    accepts "$EXPECT_SUITES suites passed" ctest_problem "$(log ok '100% tests passed, 0 tests failed out of 25')"
    # CTest 4.5 and later name no failure when there is none.
    accepts "$EXPECT_SUITES suites passed, as CTest 4.5 words it" ctest_problem \
        "$(log ok45 '100% tests passed out of 25')"
    rejects "nothing registered" "out of 0" ctest_problem "$(log none '100% tests passed, 0 tests failed out of 0')"
    rejects "nothing registered, as CTest 4.5 words it" "out of 0" ctest_problem \
        "$(log none45 '100% tests passed out of 0')"
    rejects "one suite fewer" "out of 24" ctest_problem "$(log fewer '100% tests passed, 0 tests failed out of 24')"
    rejects "one suite fewer, as CTest 4.5 words it" "out of 24" ctest_problem \
        "$(log fewer45 '100% tests passed out of 24')"
    rejects "one suite failed" "1 tests failed" ctest_problem \
        "$(log one '99% tests passed, 1 tests failed out of 25\n\nThe following tests FAILED:\n\t12 - byoio_stun_tests (Failed)')"
    rejects "a failed test under a full percentage" "1 tests failed" ctest_problem \
        "$(log contra '100% tests passed, 1 tests failed out of 25')"
    rejects "no summary line" "no summary line" ctest_problem "$t/absent.log"

    step "how a rejection is reported"
    reported() { fail=0; report "$@"; return "$fail"; }
    silent() { return 1; }
    loud() { echo "loud says 'x', CMakeLists.txt says 'y'"; return 1; }
    rejects "a rejection that says nothing" "rejected with nothing said" reported "anything" silent
    rejects "a rejection that names the site" "FAILED (loud says 'x'" reported "anything" loud
    fail=0

    if [ "$problems" -eq 0 ]; then ok "every broken input was rejected, every good one accepted"
    else bad "$problems comparison(s) did not behave"; fi
    finish
}

# ---- control ------------------------------------------------------------
# Three broken bumps of HEAD, each put through `check` the way a release
# goes out. Each breaks ONE site; the others still say what HEAD says, so
# nothing but that site can be the reason for a rejection.
cmd_control() {
    local base=$W/control out rc line
    local bt='`'
    rev=control
    rm -rf "$base"
    mkdir -p "$base/good"
    # git archive run from a subdirectory exports only that subdirectory, so
    # an empty archive is what a root that is not the repository's looks like.
    git -C "$ROOT" archive HEAD | tar -x -C "$base/good"
    if [ $? -ne 0 ] || [ ! -f "$base/good/CMakeLists.txt" ]; then
        echo "cannot export HEAD from $ROOT: the archive has no CMakeLists.txt"
        exit 1
    fi
    bump() {  # <name> <file> <sed script>: the broken tree <name>, from the good one
        rm -rf "$base/$1"
        cp -a "$base/good" "$base/$1"
        sed -i -E "$3" "$base/$1/$2"
        if cmp -s "$base/good/$2" "$base/$1/$2"; then
            bad "control: the edit changed nothing in $2, so '$1' proves nothing"
            finish
        fi
    }
    broken() {  # <name> <what the check must say>
        rc=0
        out=$("$S/release-check.sh" check --from-dir "$base/$1" HEAD 2>&1) || rc=$?
        line=$(grep -m1 'FAILED' <<< "$out")
        if [ "$rc" -eq 0 ]; then
            bad "'$1' went through: the check passed a broken bump"
        elif [[ $out != *"$2"* ]] || [[ $out != *"HEAD: FAIL"* ]]; then
            bad "'$1' was rejected for another reason -- ${line:-the check said nothing}"
        elif [ -e "$W/from-dir-out/build" ]; then
            bad "'$1' was rejected only after building -- ${line#   }"
        else
            ok "'$1' rejected before the build -- ${line#   }"
        fi
    }

    step "three broken bumps of HEAD"
    bump readme README.md \
        "s/^This is a ${bt}([0-9.]+)${bt}, pre-1\.0 library:$/This is a ${bt}0.0.0${bt}, pre-1.0 library:/"
    broken readme "README.md says '0.0.0'"
    bump changelog CHANGELOG.md '0,/^## \[[0-9.]+\] — /s//## [0.0.0] — /'
    broken changelog "newest CHANGELOG release says '0.0.0'"
    bump cmake CMakeLists.txt 's/^project\(byoio_ice_cpp LANGUAGES CXX VERSION [0-9.]+\)$/project(byoio_ice_cpp LANGUAGES CXX VERSION 0.0.0/'
    broken cmake "CMakeLists.txt has no whole line"

    finish
}

case ${1:-} in
    check) shift; cmd_check "$@" ;;
    selftest) cmd_selftest ;;
    control) cmd_control ;;
    *) echo "usage: $0 check <commit-ish> | selftest | control" >&2; exit 2 ;;
esac
