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
# says <name> <text> [<haystack>]: the haystack ($out when not given) has
# the text. A failure prints the haystack.
says() {
    local hay=${3-$out}
    if grep -qF -- "$2" <<<"$hay"; then pass "$1"; else bad "$1: $hay"; fi
}
says_not() { # says_not <name> <text> [<haystack>]: it does not
    local hay=${3-$out}
    if grep -qF -- "$2" <<<"$hay"; then bad "$1: $hay"; else pass "$1"; fi
}
check_has() { # check_has <file> <text>
    if grep -qF -- "$2" "$1"; then pass "$(basename "$1") has $2"; else bad "$(basename "$1") lacks $2"; fi
}
# lacks <name> <grep args...> <file>: passes only when the file exists and
# nothing matches (grep rc 1); a missing file (rc 2) never passes.
lacks() {
    local name=$1 rc=0
    shift
    grep -q "$@" 2>/dev/null || rc=$?
    if [ "$rc" -eq 1 ]; then pass "$name"; else bad "$name (grep rc=$rc)"; fi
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

# host_arch <suite>: sets $host to the architecture of this machine's
# release tarball; off Linux, and on a machine that has none, the suite stops.
host_arch() {
    if [ "$(uname)" != Linux ]; then
        echo "$1: needs Linux; use make linux-run CMD=scripts/$1.sh" >&2
        exit 1
    fi
    case $(uname -m) in
        x86_64) host=amd64 ;;
        aarch64 | arm64) host=arm64 ;;
        *) echo "$1: no tarball for $(uname -m)" >&2; exit 1 ;;
    esac
}

# one_line: its input's lines, sorted and joined by spaces.
one_line() { LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//'; }

# dry_make <target> [make arguments...]: sets $recipe to what make would
# run for the target of the repository at $repo, and $rc. Nothing runs.
dry_make() {
    rc=0
    recipe=$(clean_make -n "$@" 2>&1) || rc=$?
}
# clean_make <make arguments...>: make in the repository at $repo, with
# nothing of a make that runs the suite.
clean_make() { env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL make -C "$repo" "$@"; }

# summary <suite>: the last line of a suite; fails when a test failed.
summary() {
    echo "$1: $passes passed, $failures failed"
    [ "$failures" -eq 0 ]
}
