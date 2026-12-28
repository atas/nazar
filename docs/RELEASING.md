# Releasing nazar

A release is two zips attached to the GitHub release `vX.Y.Z` of `atas/nazar`, and two casks in
`atas/homebrew-tap` that point at them:

| Zip | Holds | Cask |
|---|---|---|
| `nazar-X.Y.Z.zip` | `nazar-agent.app`, with the `nazar` CLI inside it | `nazar` (links the CLI and the agent; runs nothing) |
| `nazar-ui-X.Y.Z.zip` | `Nazar UI.app` | `nazar-ui` (into `/Applications`) |

Both bundles are signed with a Developer ID Application certificate (hardened runtime, secure
timestamp, no entitlements), notarized, and stapled. The casks are rendered from
`packaging/homebrew/*.rb.in`; never edit the tap's copies.

**Zip, not dmg.** A cask stages a zip as it is, so the `binary` stanzas can link the CLI from
inside `nazar-agent.app` and the agent stays in the Caskroom; a dmg would add a disk image to
sign, notarize and staple and a mount step, for nothing a cask uses. `ditto` keeps the signature
and the stapled ticket, and a zip is what `notarytool` takes. A zip cannot carry a ticket itself,
so the ticket is stapled to each bundle before it is zipped.

[release.yml](../.github/workflows/release.yml) releases weekly when `main` has new
commits, or when you run it (Actions → Release → Run workflow; optional version). It picks the
next patch version, builds, signs, notarizes, publishes and updates the tap. Its secrets live in
the `release` environment only (`scripts/release_test.sh` checks).

**Linux (preview).** The same release also carries Linux files, and the tap a formula:

| File | Holds |
|---|---|
| `nazar-X.Y.Z-linux-amd64.tar.gz`, `nazar-X.Y.Z-linux-arm64.tar.gz` | `nazar`, `nazar-agent`, `LICENSE`, `README.md` in a folder of the same name |
| `SHA256SUMS` | the sums of the two tarballs and `install.sh` |
| `install.sh` | installs into `~/.local/lib/nazar/X.Y.Z` and links `~/.local/bin/nazar`; never runs sudo |
| `nazar-linux.rb` at the tap's root | rendered from `packaging/homebrew/nazar-linux.rb.in` |

The binaries are static, carry no build tags and are not signed: checksums only in v1. A formula
named `nazar` would win over the macOS cask, so it is `nazar-linux`. It sits at the tap's root,
next to the tap's other formulae (`autotunnel.rb`), never under `Formula/`: once a tap has that
folder Homebrew reads formulae from it alone, and the root ones would vanish from every Mac.
Linux stays labelled preview until it has been checked on real hardware or a VM with a vTPM.

The workflow has three jobs:

| Job | Runs on | Secrets | Does |
|---|---|---|---|
| `plan` | Ubuntu | none | picks the version |
| `linux` | Ubuntu | none, no environment | `make test`, `scripts/release-linux.sh tarballs`, and hands on the files |
| `release` | macOS | the `release` environment | builds, signs, notarizes and publishes the zips, publishes the Linux files, and pushes the casks and the formula |

`release` runs after `linux`, whatever `linux` did: a failed Linux job does not stop macOS, it only
makes the release start later. Cancelling the run stops both. When `release` fails before it
publishes, nothing is published for Linux either: the Linux files need the release and the tag that
job creates. When Linux fails, whether in its own job or while `release` publishes it, the casks are
pushed alone, the last formula stays and the run shows as failed. See
[Linux failed](#linux-failed).

## Once

1. **You.** Join the [Apple Developer Program](https://developer.apple.com/programs/enroll/)
   (paid). Only a paid team can create Developer ID certificates; an "Apple Development"
   certificate cannot be notarized.
2. **You.** Create a Developer ID Application certificate: Xcode → Settings → Accounts → the
   team → Manage Certificates → + → Developer ID Application (the team's Account Holder only),
   or on [Certificates](https://developer.apple.com/account/resources/certificates/list) with a
   CSR from Keychain Access. It and its private key land in the login keychain. Check:

   ```bash
   security find-identity -v -p codesigning   # lists "Developer ID Application: NAME (TEAMID)"
   ```

   Export it with its private key (`.p12`) to an offline backup: a lost key means a new
   certificate.
3. **You.** Store the notary credentials in the login keychain under a profile name
   (`nazar-notary` here), with either an app-specific password or an App Store Connect API key
   ([notarization docs](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)):

   ```bash
   # app-specific password: https://account.apple.com → Sign-In and Security → App-Specific Passwords
   xcrun notarytool store-credentials nazar-notary --apple-id APPLE_ID --team-id TEAMID   # asks for it

   # or an API key: https://appstoreconnect.apple.com/access/integrations/api → Team Keys (role: Developer)
   xcrun notarytool store-credentials nazar-notary --key AuthKey_KEYID.p8 --key-id KEYID --issuer ISSUER_ID

   xcrun notarytool history --keychain-profile nazar-notary   # the credentials work
   ```

   An API key's `.p8` downloads once; keep it offline.
4. **You.** The `release` environment
   ([Settings → Environments](https://github.com/atas/nazar/settings/environments)): you as
   deployments from `main` only, and its secrets and variables:

   ```bash
   base64 -i developerID_application.p12 | gh secret set DEVELOPER_ID_P12_BASE64 --env release
   gh secret set DEVELOPER_ID_P12_PASSWORD --env release            # asks for the .p12's password
   gh secret set NOTARY_API_KEY --env release < AuthKey_KEYID.p8
   gh secret set TAP_DEPLOY_KEY --env release < tap_deploy_key       # a write deploy key of atas/homebrew-tap
   gh variable set NAZAR_SIGN_ID --env release --body 'Developer ID Application: NAME (TEAMID)'
   gh variable set NOTARY_KEY_ID --env release --body KEYID
   gh variable set NOTARY_ISSUER_ID --env release --body ISSUER_ID
   ```
5. **You.** The repo must be public: Homebrew downloads the zips without credentials, so it
   cannot install from a private repo's releases. Turn on private vulnerability reporting, which
   `SECURITY.md` sends reports to (it can't be turned on while the repo is private):
   [Code security](https://github.com/atas/nazar/settings/security_analysis) → Private
   vulnerability reporting → Enable.

Keys do not move between builds with different signatures: keys made with an ad-hoc or Apple
Development build stay with that build. After the first Homebrew install, create keys again
with the released CLI (spec 12).

## Each release

1. Nothing: the weekly run releases what is on `main`. To release now, or a minor or major
   version: [Run workflow](https://github.com/atas/nazar/actions/workflows/release.yml), with
   the version or empty for the next patch. The run sets the version in both bundles on a
   release commit only its tag points to.
2. **Dry run** before a risky change (any Mac, no certificate): `NAZAR_SIGN_ID=- DRY_RUN=1 make release`.
3. **Without CI**, from your Mac: set the version in both `macos/Resources/{Agent,UI}/Info.plist`,
   commit, `git tag -a vX.Y.Z -m vX.Y.Z`, then
   `NAZAR_SIGN_ID='Developer ID Application: NAME (TEAMID)' NAZAR_NOTARY_PROFILE=nazar-notary make release`,
   `gh release create` and `make release-tap TAP=../homebrew-tap`.
4. **You.** Smoke test on a clean macOS user account (System Settings → Users & Groups):

   ```bash
   brew update
   brew install --cask atas/tap/nazar   # no deprecation warning; the caveats name nazar install
   nazar install                    # the LaunchAgent names $(brew --prefix)/bin/nazar-agent
   nazar version                    # nazar X.Y.Z
   nazar status                     # the agent answers
   spctl -a -vv -t exec "$(brew --prefix)/Caskroom/nazar/X.Y.Z/nazar-agent.app"   # source=Notarized Developer ID
   brew install --cask atas/tap/nazar-ui && open -a "Nazar UI"
   ```

   Upgrade, on an account with the previous release and a key: `brew upgrade --cask nazar`, and
   nothing else. Within about 15 seconds `pgrep -lf nazar-agent` shows a new pid, `nazar status`
   answers, `nazar ssh-key list` still lists the key and `ssh -T git@github.com` signs with it.
   Uninstall: `nazar uninstall`, then `brew uninstall --cask nazar`; `~/.nazar` is kept. Without
   `nazar uninstall`, the agent removes `~/Library/LaunchAgents/dev.nazar.agent.plist` and leaves
   by itself five minutes after `brew uninstall` (`launchctl print gui/$(id -u)/dev.nazar.agent`
   then finds nothing).

   **From 0.1.10 or older, once.** Those casks ran `nazar install` and `nazar uninstall`
   themselves, in flight blocks Homebrew deprecates. An upgrade from one runs the old cask's
   `nazar uninstall`, and the new cask runs nothing, so the agent is not registered afterwards:
   the user runs `nazar install` once (the caveats say so). Later upgrades need nothing.
5. **You.** Linux, on a machine or VM with a TPM and systemd. The automated tests use a software
   TPM and a container without systemd, so this is the step that can end the preview. Every check
   below is one a person runs: no test runs any of it (threat model 7.6).

   **Install.**

   ```bash
   brew install atas/tap/nazar-linux             # or the release's install.sh
   nazar version                                 # nazar X.Y.Z (Linux preview)
   sudo "$(command -v nazar)" install --system   # no logout after it
   nazar install --no-links                      # after install.sh: nazar install
   nazar status                                  # the agent answers
   ```

   **The unit runs as `nazar` with one capability.** With `U=$(id -u)`:

   ```bash
   systemctl show "nazar-agent@$U.service" -p User -p Group -p SupplementaryGroups \
       -p AmbientCapabilities -p CapabilityBoundingSet -p NoNewPrivileges -p ActiveState
   # User=nazar Group=nazar SupplementaryGroups=tss, both capability lines cap_sys_ptrace alone,
   # NoNewPrivileges=yes, ActiveState=active
   P=$(systemctl show "nazar-agent@$U.service" -p MainPID --value)
   grep -E '^(Uid|Gid|Groups|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):' "/proc/$P/status"
   # Uid and Gid are nazar's on all four fields; Groups are nazar's and tss's;
   # CapPrm, CapEff, CapBnd and CapAmb are 0000000000080000; NoNewPrivs is 1
   systemctl is-enabled "nazar-agent@$U.service" # enabled; reboot once: it is active before you log in
   ```

   **Owners and modes.**

   ```bash
   stat -c '%U:%G %a %n' /run/nazar/$U /run/nazar/$U/*.sock
   # nazar:nazar 711 for the folder (RuntimeDirectory), 666 for agent.sock, control.sock, session.sock, terminal.sock
   stat -c '%U:%G %a %n' /var/lib/nazar /var/lib/nazar/$U /var/lib/nazar/$U/*
   # root:root 755; nazar:<your group> 750; config, keys, log nazar:<your group> 2750; vault nazar:nazar 700
   stat -c '%U:%G %a %n' /usr/lib/nazar /usr/lib/nazar/* /etc/systemd/system/nazar-agent@.service \
       /etc/systemd/user/nazar-session.service /etc/systemd/user/nazar-terminal.service /usr/share/polkit-1/actions/dev.nazar.authenticate.policy
   # all root:root, nothing writable by group or others
   ls -l /dev/tpmrm0                             # group tss, mode 0660
   ```

   **You are shut out.** Each of these must fail with permission denied:

   ```bash
   ls /var/lib/nazar/$U/vault
   : > /var/lib/nazar/$U/config/config.yaml
   : >> /var/lib/nazar/$U/log/audit.log
   : < /dev/tpmrm0
   id -nG | tr ' ' '\n' | grep -x tss            # prints nothing: you are not in tss
   getent group tss                              # lists no person
   ```

   **ssh through the link, and the two gates.** On GNOME and on KDE, each:

   ```bash
   ls -l ~/.nazar                                # four links: config, keys, log, run
   nazar ssh-key create probe                    # the login gate: the desktop's own polkit prompt, your password
   SSH_AUTH_SOCK=~/.nazar/run/agent.sock ssh-add -L   # lists probe through the link
   # put the key on a host and ssh to it with IdentityAgent ~/.nazar/run/agent.sock: a login prompt, then a shell
   nazar secret add PROBE < /dev/null            # a second login prompt; deny it: exit 3, nothing stored
   nazar ssh-key rule add probe --apps any --gate dialog --scope use --allow-loosen-access
   # ssh to the host again: the dialog gate, a real zenity or kdialog window from the session helper; Allow, then Deny
   # lock the screen, then from a terminal: ssh again  → the log says the screen is locked (nazar log --since 5m)
   # unlock; a session-scope approval made before the lock must ask again
   # log out of the desktop, log in on a tty (Ctrl-Alt-F3), ssh there: the login gate asks in that terminal; a dialog rule is an error, no hang
   # run a blocked program (no rule): a desktop notification with the suggested rule
   nazar config edit                             # your editor; add a comment, save: no prompt, the file changed
   ```

   Also look at the polkit prompt itself (its text is the request's lines, with the caller's
   command line) and at the dialog's buttons (Enter on Deny, Tab then Space on Allow).

   **The session helper.**

   ```bash
   systemctl --user status nazar-session.service # active
   systemctl --user stop nazar-session.service   # then ssh with the dialog rule: an error that names the helper, not a denial
   # log out of the desktop and back in: the helper is active again without you starting it, and the dialog shows
   # on sway or Hyprland: the warning nazar install printed, and the start line of docs/CLI.md
   journalctl -u "nazar-agent@$U.service" -n 20  # "session: a helper connected" after each login
   sudo systemctl kill -s KILL "nazar-agent@$U.service"  # a crash: systemd starts the agent again after 2 s
   sleep 10; systemctl --user status nazar-session.service  # active, a new process
   journalctl -u "nazar-agent@$U.service" -n 20  # one more "session: a helper connected"; ssh with the dialog rule shows the dialog
   ```

   **A server.** On a machine with no desktop, over ssh:

   ```bash
   nazar install                                 # "no desktop: …", no warning
   systemctl --user status nazar-terminal.service  # active; log out, log in: active again
   nazar ssh-key create probe                    # your password, asked in this terminal
   nazar ssh-key rule add probe --apps path:/usr/bin/ssh --gate login --allow-loosen-access
   # ssh to a host with the key: the password in this terminal, then a shell. Wrong password: refused
   # Ctrl-C at the prompt: back at the shell, echo on; the same in V=$(ssh …)
   # sftp to the host: the password, then "sftp>"
   nazar ssh-key rule remove probe 1             # the first match wins, so take the login rule away
   nazar ssh-key rule add probe --apps any --gate none --allow-loosen-access
   # log out everywhere; a systemd timer with User=<you> uses the key
   ```

   **`nazar run`.** With a secret and a rule for it: a program in `/usr/bin` gets the value; one
   under your home is refused with `nazar-agent can't read it`, and works after
   `setfacl -m u:nazar:x ~` (take it back with `setfacl -x u:nazar ~`).

   **A second user.** From another account: `nazar status` says nazar-agent isn't running, and
   `nazar install` says nazar is not set up for that user and names the sudo line. After that
   user's own sudo line and `nazar install`, each user lists only their own keys.

   **Upgrade.** On an account with the previous release and a key: upgrade the package. A nazar
   command says `it was upgraded or replaced` and names the sudo line. Run the sudo line and
   nothing else: `nazar ssh-key list` lists the key and ssh signs with it.

   **Migration from 0.1.6.** On a machine with 0.1.6 installed, a key, a secret and a rule: the
   steps of [docs/CLI.md, Linux](CLI.md#linux), "Coming from 0.1.6". Check that the sudo line
   refuses while the old agent runs; that it reports what it copied, that it took you out of
   `tss` and that it tells you to reboot (`systemd-run --user --pipe id -nG` still lists `tss`
   before the reboot and not after it); that ssh is blocked before `nazar config apply` and works after it; that the secret
   reads; that `~/.nazar.v1` is the old folder.

   **Uninstall.**

   ```bash
   nazar ssh-key delete probe
   nazar uninstall                               # the helper stops; the links are gone
   sudo "$(command -v nazar)" uninstall --system # every agent stops; /usr/lib/nazar, the units, the action and the rule are gone
   ls /var/lib/nazar; getent passwd nazar; getent group tss   # all three are kept
   ```

## Linux failed

The macOS release is out and the casks are pushed. Fix it forward: the next release, once main has
a new commit, carries Linux again. Do not re-run the failed jobs of the run: GitHub re-runs what
depends on them too, so `release` builds, signs and notarizes again and then stops at Publish,
because the tag is already there. It changes nothing, and Linux is still not published.

If `Publish Linux` uploaded some files before it failed, this release shows Linux files with no
notes line and no formula. Delete them so nobody takes them for a finished release
(`gh release delete-asset vX.Y.Z FILE`).

To look at the tarballs without releasing: `make linux-tarballs VERSION=X.Y.Z` on Linux leaves them
in `build/release-linux`; on a Mac, `make linux-run CMD='make linux-tarballs VERSION=X.Y.Z'` builds
them in the container's copy of the tree.

## Rollback

**You**, in this order:

1. Revert the tap, so new installs and upgrades get the previous version:

   ```bash
   git -C ../homebrew-tap revert --no-edit HEAD && git -C ../homebrew-tap push
   ```

   Anyone who already upgraded goes back with `brew update && brew reinstall --cask nazar`; the
   previous release has the same signature, so the keys stay. The revert takes the formula back
   too. On Linux, `brew update && brew reinstall nazar-linux`, or the release's
   `install.sh X.Y.Z`, and then the sudo line again (`sudo "$(command -v nazar)" install
   --system`): the CLI and the agent trust each other by the hashes it records. Going back to
   0.1.6 or older is going back to the per-user agent, which does not read `/var/lib/nazar`: not
   run, and not a way back for keys made since.
2. Hide or remove the release: `gh release edit vX.Y.Z --draft` (assets no longer downloadable)
   or `gh release delete vX.Y.Z --cleanup-tag`.
3. Fix forward as `X.Y.Z+1`. Never upload different zips under a published tag: the cask's
   sha256 pins them, and installs would fail or, worse, differ.

For the first release there is nothing to go back to: the revert restores the pre-release casks,
and step 2 leaves them nothing to download.

A leaked certificate key: ask [Apple Developer Support](https://developer.apple.com/contact/) to
revoke the Developer ID certificate (what it signed may then stop passing Gatekeeper), create a
new one and release again.
