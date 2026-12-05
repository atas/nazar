#!/bin/bash
# nazar-test-world: what `sudo nazar install --system` does for one user,
# for one end-to-end test, under /var/lib/nazar-test/<name> in the test
# image. The test user runs it through sudo (the image's sudoers line).
# Everything stays inside the container.
#
#   nazar-test-world make <name> <src>   the folders of design 15.2:
#       state/           nazar:nazartest 0750   (/var/lib/nazar/<uid>)
#       state/config,
#       state/keys,
#       state/log        nazar:nazartest 2750
#       run/             nazar:nazar 0711       (/run/nazar/<uid>)
#       lib/             root 0755              (/usr/lib/nazar)
#     and in lib, root's copies of <src>/nazar, <src>/nazar-agent,
#     <src>/loaders and <src>/install.json. The agent makes state/vault.
#   nazar-test-world lib <name> <src>    copies <src> into lib again (an upgrade)
#   nazar-test-world rm <name>           kills the test's agent and removes it all
#   nazar-test-world policy nazar|both   installs nazar's polkit action owned by
#     unix-user:nazar alone, as the real install does, or by nazar and the
#     test user, which the platform tests need: they ask polkit as the test
#     user, and polkitd takes the prompt's text only from an owner.
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/sbin:/bin

base=/var/lib/nazar-test
user=nazartest

name() {
    if ! [[ "${1:-}" =~ ^[A-Za-z0-9]{1,32}$ ]]; then
        echo "nazar-test-world: bad name" >&2
        exit 2
    fi
    echo "$base/$1"
}

copy_lib() {
    local lib="$1/lib" src="$2"
    install -o root -g root -m 0755 "$src/nazar" "$src/nazar-agent" "$lib/"
    rm -rf "$lib/loaders"
    cp -R "$src/loaders" "$lib/loaders"
    chown -R root:root "$lib/loaders"
    chmod -R u=rwX,go=rX "$lib/loaders"
    install -o root -g root -m 0644 "$src/install.json" "$lib/install.json.new"
    mv "$lib/install.json.new" "$lib/install.json"
}

case "${1:-}" in
make)
    d="$(name "${2:-}")"
    mkdir -p -m 0755 "$base"
    mkdir -m 0755 "$d"
    install -d -o nazar -g "$user" -m 0750 "$d/state"
    install -d -o nazar -g "$user" -m 2750 "$d/state/config" "$d/state/keys" "$d/state/log"
    install -d -o nazar -g nazar -m 0711 "$d/run"
    install -d -o root -g root -m 0755 "$d/lib"
    copy_lib "$d" "${3:?src}"
    ;;
lib)
    d="$(name "${2:-}")"
    copy_lib "$d" "${3:?src}"
    ;;
rm)
    d="$(name "${2:-}")"
    pkill -KILL -u nazar -f "^$d/lib/nazar-agent " || true
    rm -rf "$d"
    ;;
policy)
    case "${2:-}" in
    nazar) owners="unix-user:nazar" ;;
    both) owners="unix-user:nazar unix-user:$user" ;;
    *) echo "nazar-test-world: policy nazar|both" >&2; exit 2 ;;
    esac
    # The packaging file carries a placeholder for the owner. A file
    # without it would install with no owner and every login gate would
    # fail, so refuse it here, as the installer does.
    src=/work/packaging/linux/dev.nazar.authenticate.policy
    dst=/usr/share/polkit-1/actions/dev.nazar.authenticate.policy
    if ! grep -q '@NAZAR_OWNERS@' "$src"; then
        echo "nazar-test-world: $src has no @NAZAR_OWNERS@ placeholder" >&2
        exit 1
    fi
    sed "s/@NAZAR_OWNERS@/$owners/g" "$src" > "$dst.new"
    chmod 0644 "$dst.new"
    mv "$dst.new" "$dst"
    ;;
*)
    echo "usage: nazar-test-world make|lib|rm <name> [<src>] | policy nazar|both" >&2
    exit 2
    ;;
esac
