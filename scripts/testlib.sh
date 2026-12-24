# shellcheck shell=bash
# testlib.sh: what the scripts' test suites (scripts/*_test.sh) share. Sourced,
# never run, after `set -euo pipefail`.

failures=0
passes=0
pass() { passes=$((passes + 1)); echo "ok   $*"; }
bad() { failures=$((failures + 1)); echo "FAIL $*"; }

# test_tmp <name>: sets $tmp to a fresh folder, removed on exit.
test_tmp() {
    local dir=${TMPDIR:-/tmp}
    tmp=$(mktemp -d "${dir%/}/$1.XXXXXX")
    trap 'rm -rf "$tmp"' EXIT
}

# run <cmd...>: sets $out (stdout and stderr) and $rc.
run() {
    rc=0
    out=$("$@" 2>&1) || rc=$?
}
check() { # check <name> <cmd...>: passes when the command succeeds
    local name=$1
    shift
    if "$@"; then pass "$name"; else bad "$name"; fi
}
check_not() { # check_not <name> <cmd...>: passes when the command fails
    local name=$1
    shift
    if "$@"; then bad "$name"; else pass "$name"; fi
}
same() { # same <name> <want> <got>
    if [ "$2" = "$3" ]; then pass "$1"; else bad "$1: want [$2], got [$3]"; fi
}
expect_ok() { # expect_ok <name> <cmd...>
    local name=$1
    shift
    run "$@"
    if [ "$rc" -eq 0 ]; then pass "$name"; else bad "$name: rc=$rc $out"; fi
}
# expect_fail <name> <prefix> <message> <cmd...>: the command fails, and a
# line of its output that starts with the prefix has the message.
expect_fail() {
    local name=$1 prefix=$2 msg=$3 line
    shift 3
    run "$@"
    if [ "$rc" -ne 0 ]; then
        while IFS= read -r line; do
            if [[ $line == "$prefix"* && $line == *"$msg"* ]]; then
                pass "$name"
                return
            fi
        done <<<"$out"
    fi
    bad "$name: want \"$msg\", got rc=$rc $out"
}

# dry_make <target> [make arguments...]: sets $recipe to what make would
# run for the target of the repository at $repo, and $rc. Nothing runs.
dry_make() {
    rc=0
    recipe=$(env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL make -n -C "$repo" "$@" 2>&1) || rc=$?
}

# summary <suite>: the last line of a suite; fails when a test failed.
summary() {
    echo "$1: $passes passed, $failures failed"
    [ "$failures" -eq 0 ]
}
