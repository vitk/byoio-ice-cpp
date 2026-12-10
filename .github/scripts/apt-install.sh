#!/usr/bin/env bash
# A CI job's packages, tried again when the runner has no Ubuntu package
# sources yet.
#
#     sudo .github/scripts/apt-install.sh libssl-dev clang
#     .github/scripts/apt-install.sh --selftest      no apt, no root, no network
#
# Twice in four runs on 2026-12-10 a job's machine ran `apt-get update`
# before it had its Ubuntu archive sources: its log shows only
# packages.microsoft.com fetched, and the job ended at
# `E: Unable to locate package clang-format`. Other jobs of the same run,
# on other machines, installed the same packages, and so did a re-run of
# each job. Whether the sources reach such a machine a moment later is not
# known, so every install is tried up to five times, twenty seconds apart,
# and a package that is not there after that still fails the step.
#
# APT_INSTALL_RETRY_SECONDS is the pause between attempts; the selftest
# sets it to 0 or 1.
set -u

attempts=5
seconds=${APT_INSTALL_RETRY_SECONDS:-20}

selftest() {
    # A stand-in apt-get answers as FAKE_PLAN says, one word per attempt:
    # the first letter is `apt-get update`, the second `apt-get install -y`.
    # o works, anything else fails with exit 100, and a call past the plan
    # fails too: a script that tries more often than planned is seen.
    local bare rc calls retries gaveup elapsed t0 ok why bad=0 plan seconds
    bare=$(mktemp -d) || exit 2
    mkdir "$bare/bin"
    cat > "$bare/bin/apt-get" <<'FAKE'
#!/usr/bin/env bash
updates=$(grep -c '^update' "$FAKE_LOG" 2>/dev/null || true)
printf '%s\n' "$*" >> "$FAKE_LOG"
case "$1" in update) attempt=$((${updates:-0} + 1)) ;; *) attempt=${updates:-0} ;; esac
word=$(printf '%s ' $FAKE_PLAN | cut -d' ' -f"$attempt")
case "$1" in update) answer=${word:0:1} ;; *) answer=${word:1:1} ;; esac
[ "$answer" = o ] && exit 0
echo "E: Unable to locate package" >&2
exit 100
FAKE
    chmod +x "$bare/bin/apt-get"

    run_case() {             # <plan> <pause> <packages...>: the helper on the stand-in
        plan=$1 seconds=$2; shift 2
        : > "$bare/log"
        t0=$SECONDS
        PATH="$bare/bin:$PATH" FAKE_PLAN="$plan" FAKE_LOG="$bare/log" \
            APT_INSTALL_RETRY_SECONDS="$seconds" bash "$0" "$@" > "$bare/out" 2>&1
        rc=$?
        elapsed=$((SECONDS - t0))
        calls=$(wc -l < "$bare/log")
        retries=$(grep -c '^apt-install: attempt' "$bare/out")
        gaveup=$(grep -c '^apt-install: gave up' "$bare/out")
    }

    verdict() {              # <name> <exit> <calls, one per line> <retries> <gave up> <seconds at least>
        local name=$1 w_rc=$2 w_calls=$3 w_retries=$4 w_gaveup=$5 w_seconds=$6
        ok=1 why=""
        [ "$rc" = "$w_rc" ] || { ok=0; why="$why exit $rc, not $w_rc;"; }
        [ "$(cat "$bare/log")" = "$w_calls" ] || { ok=0; why="$why apt-get was asked: $(tr '\n' ';' < "$bare/log");"; }
        [ "$retries" = "$w_retries" ] || { ok=0; why="$why $retries lines saying it tries again, not $w_retries;"; }
        [ "$gaveup" = "$w_gaveup" ] || { ok=0; why="$why $gaveup lines saying it gave up, not $w_gaveup;"; }
        [ "$elapsed" -ge "$w_seconds" ] || { ok=0; why="$why $elapsed seconds, under $w_seconds;"; }
        if [ "$ok" = 1 ]; then
            printf 'ok    %s\n' "$name"
        else
            bad=$((bad + 1))
            printf 'FAIL  %s:%s\n' "$name" "$why"
        fi
    }

    run_case oo 0 libssl-dev clang
    verdict "the first attempt installs" 0 $'update\ninstall -y libssl-dev clang' 0 0 0
    run_case "of of oo" 0 clang-format
    verdict "the fault as met: not there twice, there on the third attempt" 0 \
        $'update\ninstall -y clang-format\nupdate\ninstall -y clang-format\nupdate\ninstall -y clang-format' 2 0 0
    run_case "fo fo oo" 0 libssl-dev
    verdict "the package lists cannot be fetched twice" 0 \
        $'update\nupdate\nupdate\ninstall -y libssl-dev' 2 0 0
    run_case "ff ff ff ff ff ff" 1 nosuchpackage
    verdict "a package that is not there fails the step, after five attempts" 1 \
        $'update\nupdate\nupdate\nupdate\nupdate' 4 1 4
    run_case "" 0
    verdict "no package named: apt-get is not asked" 2 "" 0 0 0

    rm -rf "$bare"
    echo "apt-install selftest: 5 cases, $bad not as they must be"
    [ "$bad" = 0 ]
}

if [ "${1:-}" = "--selftest" ]; then
    selftest
    exit $?
fi

if [ $# -eq 0 ]; then
    echo "apt-install: usage: sudo $0 PACKAGE..." >&2
    exit 2
fi

for attempt in $(seq 1 "$attempts"); do
    if apt-get update && apt-get install -y "$@"; then
        exit 0
    fi
    if [ "$attempt" -lt "$attempts" ]; then
        echo "apt-install: attempt $attempt of $attempts could not install $*; again in $seconds seconds"
        sleep "$seconds"
    fi
done
echo "apt-install: gave up: apt-get could not install $* in $attempts attempts"
exit 1
