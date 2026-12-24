# shellcheck shell=bash
# testbundle.sh: the fixtures of the macOS suites that forge app bundles
# (check-agent_test.sh, check-ui_test.sh, release_test.sh). Sourced after
# testlib.sh and test_tmp, by a suite that has set $here to this folder.
# Programs are compiled, never run by these helpers, and every signature is
# ad hoc. cdhash is bundlelib.sh's.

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
