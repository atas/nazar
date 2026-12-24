# shellcheck shell=bash
# bundlelib.sh: the checks check-agent.sh and check-ui.sh both make of a
# built bundle. Sourced, never run. The script that sources it defines
# fail (print its message and exit 1) and $plist (the bundle's Info.plist);
# cdhash needs neither, so the Makefile and testbundle.sh source it for that.

# plist_key <key> <type>: the key's value, or nothing when the key is
# missing or of another type.
plist_key() { /usr/bin/plutil -extract "$1" raw -expect "$2" -o - "$plist" 2>/dev/null || true; }

# regular_exe <path>: an executable regular file, never a link (a link
# would let one file stand for another).
regular_exe() { [ -f "$1" ] && [ ! -L "$1" ] && [ -x "$1" ]; }

# only_files <dir> <names, an extended regex>: prints what else is in dir.
only_files() { (cd "$1" && ls -A | grep -vxE "$2" || true); }

# cdhash <path>: the code directory hash of a signed program or bundle.
cdhash() { /usr/bin/codesign -dvvv "$1" 2>&1 | sed -n 's/^CDHash=//p'; }

# has_arm64 <executable>
has_arm64() { /usr/bin/dwarfdump --uuid "$1" | grep -q 'arm64'; }

# system_libs_only <executable> <what> [refuse]: fails unless every library
# the executable links is under /usr/lib or /System/Library; the others are
# printed. With refuse (a regex), a library line that matches it fails too.
# Sets $libs to the linked libraries.
system_libs_only() {
    libs=$(/usr/bin/otool -L "$1") || fail "otool -L $2 failed"
    libs=$(tail -n +2 <<<"$libs")
    if grep -vE '^[[:space:]]+(/usr/lib/|/System/Library/)' <<<"$libs" || { [ -n "${3:-}" ] && grep -q -- "$3" <<<"$libs"; }; then
        fail "$2 links a non-system library"
    fi
}

# no_source_match <pattern> <dir> <message>: fails with the message when a
# Swift source in dir matches the pattern (the lines are printed), and when
# the sources can't be read.
no_source_match() {
    local rc=0
    grep -nE "$1" "$2"/*.swift || rc=$?
    case $rc in
        0) fail "$3" ;;
        1) ;;
        *) fail "cannot read the $(basename "$2") sources" ;;
    esac
}
