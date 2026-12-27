# shellcheck shell=bash
# testbundle.sh: the fixtures of the macOS suites that forge app bundles
# (check-agent_test.sh, check-ui_test.sh, release_test.sh). Sourced after
# testlib.sh and test_tmp, by a suite that has set $here to this folder.
# Programs are compiled, never run by these helpers, and every signature is
# ad hoc. cdhash is bundlelib.sh's. The two check suites call check_suite.

# shellcheck source=scripts/bundlelib.sh
. "$here/bundlelib.sh"

bin="$tmp/bin"
mkdir -p "$bin"

# cc_program <name> <cc arguments...>: compiles an arm64 program to $bin/<name>.
cc_program() {
    local name=$1
    shift
    cc -arch arm64 -o "$bin/$name" "$@"
}

# The stand-in app, and the source of the stand-in CLI, which each suite
# compiles with the VERSION it answers: cc_program cli -DVERSION='"1.2.3"' "$bin/cli.c".
cat >"$bin/app.c" <<'C'
int main(void) { return 0; }
C
cat >"$bin/cli.c" <<'C'
#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "version") == 0) { puts("nazar " VERSION); return 0; }
    return 2;
}
C
cc_program app "$bin/app.c"

# write_plist <path> <identifier> <executable> [version]: a bundle's
# smallest Info.plist.
write_plist() {
    cat >"$1" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$2</string>
<key>CFBundleExecutable</key><string>$3</string>
<key>CFBundlePackageType</key><string>APPL</string>
${4:+<key>CFBundleShortVersionString</key><string>$4</string>}
</dict></plist>
P
}

# An entitlements file no shipped program may be signed with.
cat >"$bin/get-task-allow.plist" <<'P'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.security.get-task-allow</key>
	<true/>
</dict>
</plist>
P

# sign_adhoc <path> [codesign arguments...]: signs ad hoc; with no
# arguments, with the hardened runtime, as the builds do.
sign_adhoc() {
    local path=$1
    shift
    if [ $# -eq 0 ]; then set -- --options runtime; fi
    codesign --force --sign - "$@" "$path" 2>/dev/null
}

# check_suite <checker>: what the suites of check-agent.sh and check-ui.sh
# share, for the checker named (check-agent or check-ui): the programs both
# forge bundles from, and the helpers below. The suite defines
# unsigned_bundle <app> (the layout its make recipe produces) and
# sign_bundle <app> (how that recipe signs it), and sets $R, a fake
# repository holding the checker, and $B, the bundle its cases forge.
check_suite() {
    checker=$1
    cat >"$bin/statusbar.m" <<'M'
#import <AppKit/AppKit.h>
int main(void) { return [NSStatusBar systemStatusBar] == nil; }
M
    cat >"$bin/evil.c" <<'C'
int evil(void) { return 1; }
C
    cat >"$bin/linksevil.c" <<'C'
int evil(void);
int main(void) { return evil(); }
C
    cc -arch x86_64 -o "$bin/app-x86_64" "$bin/app.c"
    cc_program libevil.dylib -dynamiclib -install_name @rpath/libevil.dylib "$bin/evil.c"
    cc_program app-rpath "$bin/linksevil.c" -L"$bin" -levil -Wl,-rpath,@executable_path
    cc_program app-statusbar -framework AppKit "$bin/statusbar.m"

    # These replace testlib.sh's expect_ok and expect_fail: the check's last
    # line says OK, and a refusal never does.
    expect_ok() { # expect_ok <name> <repo> <app> [agent]
        run "$2/scripts/$checker.sh" "$3" ${4:+"$4"}
        if [ "$rc" -eq 0 ] && grep -qxF "$checker: $3 OK" <<<"$out"; then pass "$1"; else bad "$1: want OK, got rc=$rc: $out"; fi
    }
    expect_fail() { # expect_fail <name> <repo> <app> <message> [agent]
        run "$2/scripts/$checker.sh" "$3" ${5:+"$5"}
        if [ "$rc" -ne 0 ] && grep -qF "$checker: $4" <<<"$out" && ! grep -q ' OK$' <<<"$out"; then
            pass "$1"
        else
            bad "$1: want failure \"$4\", got rc=$rc: $out"
        fi
    }

    # good_bundle <app>: built and signed as the make recipe does.
    good_bundle() {
        unsigned_bundle "$1"
        sign_bundle "$1"
    }

    # refuse_bundle <name> <message> <mutate command...>: the bundle $B,
    # built and signed the default way but for the one change the command
    # (often a small function of the suite) makes before signing, must be
    # refused with the message. (A signing that fails on the change is no
    # pass: the message would be the seal's.)
    refuse_bundle() {
        local name=$1 msg=$2
        shift 2
        unsigned_bundle "$B"
        "$@"
        sign_bundle "$B" || true
        expect_fail "$name" "$R" "$B" "$msg"
    }
    # refuse_signed <name> <message> <sign command...>: the bundle $B,
    # built the default way and signed by the command, must be refused
    # with the message.
    refuse_signed() {
        local name=$1 msg=$2
        shift 2
        unsigned_bundle "$B"
        "$@"
        expect_fail "$name" "$R" "$B" "$msg"
    }
    # swap_exe <file in $bin> <name in Contents/MacOS>: a refuse_bundle change.
    swap_exe() { cp "$bin/$1" "$B/Contents/MacOS/$2"; }
    # refuse_plist: for each 'key|type|value|message' line on stdin, $B with
    # that Info.plist value replaced must be refused with the message.
    refuse_plist() {
        local k t v msg
        while IFS='|' read -r k t v msg; do
            refuse_bundle "Info.plist $k=$v ($t) is refused" "$msg" plutil -replace "$k" -"$t" "$v" "$B/Contents/Info.plist"
        done
    }
    # refuse_source <name> <message> <source text>: $B, checked from a fake
    # repository of its own whose source is the text, must be refused with
    # the message.
    sources=0
    refuse_source() {
        sources=$((sources + 1))
        fake_repo "$tmp/repo-source-$sources" "$3"
        expect_fail "$1" "$tmp/repo-source-$sources" "$B" "$2"
    }
    # check_usage_and_sources <sources folder name>: no argument prints the
    # usage, and a repository without that folder under macos/Sources is
    # refused. It leaves $B a good bundle.
    check_usage_and_sources() {
        run "$R/scripts/$checker.sh"
        if [ "$rc" -ne 0 ] && grep -q "usage: $checker.sh" <<<"$out"; then pass "no argument prints the usage"; else bad "no argument: rc=$rc $out"; fi
        good_bundle "$B"
        fake_repo "$tmp/repo-nosrc"
        rm -rf "$tmp/repo-nosrc/macos/Sources/$1"
        expect_fail "missing $1 sources are refused (not silently passed)" "$tmp/repo-nosrc" "$B" "no $1 sources"
    }
}
