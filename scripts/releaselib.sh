# shellcheck shell=bash
# releaselib.sh: the checks release.sh, release-sign.sh and release-linux.sh
# all make. Sourced, never run. The script that sources it defines fail
# (print its message, with the script's own prefix, and exit 1). install.sh
# keeps a version check of its own: it is downloaded alone and runs under sh.

check_version() { # check_version <VERSION>
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "version $1 is not MAJOR.MINOR.PATCH"
}

# plist_version <bundle>: the bundle's CFBundleShortVersionString, or nothing.
plist_version() { /usr/bin/plutil -extract CFBundleShortVersionString raw -o - "$1/Contents/Info.plist" 2>/dev/null || true; }

# no_dev_pin <ui bundle>: fails when the UI still has the development pin
# (NazarDevCLICDHash): a release trusts the CLI by team, never by a cdhash.
no_dev_pin() {
    if /usr/bin/plutil -extract NazarDevCLICDHash raw -o - "$1/Contents/Info.plist" >/dev/null 2>&1; then
        fail "$1 still pins a development CLI build (run release.sh prepare)"
    fi
}

# sha <file>: the file's sha256.
sha() { /usr/bin/shasum -a 256 "$1" | cut -d' ' -f1; }
