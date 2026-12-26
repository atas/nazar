# shellcheck shell=bash
# releaselib.sh: the checks release.sh, release-sign.sh and release-linux.sh
# all make, and render. Sourced, never run. The script that sources it defines fail
# (print its message, with the script's own prefix, and exit 1). install.sh
# keeps a version check of its own: it is downloaded alone and runs under sh.

check_version() { # check_version <VERSION>
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "version $1 is not MAJOR.MINOR.PATCH"
}

# plist_version <bundle>: the bundle's CFBundleShortVersionString, or nothing.
plist_version() { /usr/bin/plutil -extract CFBundleShortVersionString raw -o - "$1/Contents/Info.plist" 2>/dev/null || true; }

# says_version <bundle> <VERSION>: fails unless the bundle's Info.plist says
# that version.
says_version() {
    [ "$(plist_version "$1")" = "$2" ] || fail "$1 says version $(plist_version "$1"), not $2"
}

# no_dev_pin <ui bundle>: fails when the UI still has the development pin
# (NazarDevCLICDHash): a release trusts the CLI by team, never by a cdhash.
no_dev_pin() {
    if /usr/bin/plutil -extract NazarDevCLICDHash raw -o - "$1/Contents/Info.plist" >/dev/null 2>&1; then
        fail "$1 still pins a development CLI build (run release.sh prepare)"
    fi
}

# render <template> <out> <placeholder>=<value>...: writes the template to
# out with every placeholder replaced by its value. A placeholder is the
# text to replace: @VERSION@, or "@AGENT_SHA256@" with its quotes. Nothing
# is written when an @PLACEHOLDER@ is left.
render() {
    local tmpl=$1 out=$2 kv edits=()
    shift 2
    for kv in "$@"; do edits+=(-e "s/${kv%%=*}/${kv#*=}/g"); done
    sed "${edits[@]}" "$tmpl" >"$out.tmp"
    if grep -q '@[A-Z0-9_]*@' "$out.tmp"; then
        rm -f "$out.tmp"
        fail "$tmpl still has a placeholder"
    fi
    mv "$out.tmp" "$out"
}

# sha <file>: the file's sha256.
sha() { /usr/bin/shasum -a 256 "$1" | cut -d' ' -f1; }

# ditto_zip <bundle> <zip>: zips the bundle as Homebrew and Apple's notary
# service expect, in place of any zip that was there.
ditto_zip() {
    rm -f "$2"
    /usr/bin/ditto -c -k --sequesterRsrc --keepParent "$1" "$2"
}
