# AGENTS.md

Two audiences: agents running on a machine that **uses** nazar, and agents **working on** this repo.
The full user guide is [docs/CLI.md](docs/CLI.md).

## If you are an agent on a machine that uses nazar

nazar guards the user's SSH keys, including from you. A refusal is the user's decision, not a
bug to work around.

These rules also ship as an Agent Skill, [skills/nazar/SKILL.md](skills/nazar/SKILL.md) (a Claude
Code plugin and a Codex skill), with a setup checklist; this file stays the source of truth.

```
 your ssh / git ──▶ nazar-agent ──▶ rule for your app? ──▶ gate ──▶ Secure Enclave signs
                                        │                    │
                                        no → refused (3)     dialog / Touch ID on the
                                                             user's screen; 60 s, then refused
```

**Safe to run any time** (read-only; add `--json`):
`nazar status`, `nazar ssh-key list`, `nazar ssh-key rules <key>`, `nazar secret list`,
`nazar k8s list`, `nazar k8s ca show <context>`, `nazar aws list`, `nazar aws ca show <name>`,
`nazar apps list`, `nazar log --since 1h`, `nazar config check`, `nazar version`, and
`nazar <command> --help` (a command's flags, values and examples).
`nazar status` also runs `ssh -G` on the hosts of `~/.ssh/config` (so a `Match exec` there runs
its command), reads git's global signing settings and asks the agent `$SSH_AUTH_SOCK` names, when
it is not nazar's, for its key list (an agent that prompts for that prompts here too); all
read-only. It prints `setup:` lines (the `setup` field with `--json`) naming what is not wired to
nazar and the fix. Show them to the user; never apply them yourself. `nazar config check` may
report `"Apple" matches nothing; Apple's team is written apple` after an upgrade: that matcher
never matched, and `apple` would match every Apple program; tell the user, don't fix it.

**When something is refused** (`agent refused operation`, `sign_and_send_pubkey: signing failed`,
`Couldn't sign message`, exit 3; or `Permission denied (publickey)` / `Couldn't find key in agent`
when `ssh-add -L` doesn't list the key: nazar offers you only the keys your rules allow):
- Stop. Do not retry in a loop: each retry may put a dialog on the user's screen.
- Do not switch to another key, edit `~/.ssh/config` or `~/.nazar/config/config.yaml`, or set
  `SSH_AUTH_SOCK` to another agent to get around it.
- Tell the user what was refused and why (`nazar log --since 10m --decision blocked` shows it),
  and suggest the rule they could add, for example
  `nazar ssh-key rule add github --apps signed:Q6L2SF6YDW:com.anthropic.claude-code --gate dialog --scope session`.
  For an unsigned program with no app above it (a Homebrew daemon launchd starts), the rule names
  its file: `--apps path:/opt/homebrew/opt/<formula>/bin/<program>`; a path rule is only as safe
  as who can write that file, so say so (`nazar config check` warns).

**Commands that loosen access**: never run them yourself. A rule or gate edit (`ssh-key rule
add`, `secret rule add`, `k8s rule add`, `aws rule add`, `rule set` or `ssh-key set` with a weaker gate) that
loosens access is made only with `--allow-loosen-access`, which writes it and asks for the user's
Touch ID at once (exit 0 in force, 3 denied, 4 the prompt could not be shown: `nazar config
apply` asks). Print the full command, with the flag, for the user to run at their terminal, e.g.
`nazar ssh-key rule add github --apps signed:Q6L2SF6YDW:com.anthropic.claude-code --gate dialog --scope session --allow-loosen-access`.
Without the flag the command refuses (exit 2), changes nothing, and prints what it would loosen
and the command to run: you may run it that way, with `--json`, to preview a rule. `trust --app` and
`ssh-key create`/`delete` put the Touch ID prompt on the user's screen at once (exit 3 if refused).
`ssh-key create <name>` takes two flags, `--always-ask` and `--only-when-unlocked`: the agent writes the key's entry itself (blocked, plus a
login rule for the app the command runs in, which covers you too if you run inside that app; the prompt shows the rule), and the key's rules decide
its Secure Enclave protection. With `--always-ask` (only when the user asks for it) that rule is
`login` with `scope: use` and the chip asks for Touch ID on every signature, for good: a looser
rule for that key is refused (`<name> asks on every use (enforced by the chip)`); don't try to
get around it, suggest another key.
A new key works while the Mac is locked too (once the user has logged in); with
`--only-when-unlocked` (only when the user asks for it; `--always-ask` implies it) the chip refuses
it while the Mac is locked, for good. Every key made before that choice existed is like that:
`ssh-key list` marks them `only when unlocked` (`"whileLocked": false`). Used while the Mac is
locked, such a key fails with an error, not the user's refusal (exit 1 from `nazar get` and
kubectl's plugin, `agent refused operation` from ssh; `nazar log` says `decision=error` and `the
Mac is locked; <name> signs only while it's unlocked`): tell the user it waits for the Mac to be
unlocked, and don't retry in a loop or switch keys. A new key is the only way to change it.
`secret add <name>` and `secret rm <name>` also put the Touch ID prompt on the user's screen at
once. `secret add` reads the value from stdin: never put a value on a command line, and never
add a secret the user did not ask you to store. Like `ssh-key create`, it writes a login rule for
the app the command runs in, which covers you too if you run inside that app, and takes
`--only-when-unlocked`.
Moving a secret out of a shell profile or `.env` file: never read or print the file's lines; find
only the line number (`grep -n '^export NAME=' ~/.zshrc | cut -d: -f1`). The user runs
`printf '%s' "$NAME" | nazar secret add NAME` in a shell that has it, then deletes that line.
`k8s ca create` and `k8s forget` put the Touch ID prompt on the user's screen at once too, and
write the user's kubeconfig (ca create adds a context, a cluster and a user, and keeps one backup
of the file; forget removes them), so run them only when the user asks. Without a terminal,
`k8s ca create <context> <server>` needs both arguments and takes the server's CA from the
kubeconfig cluster with exactly that server; the user compares its fingerprint on the prompt.
It takes `--only-when-unlocked` too; run again for a context set up already, it needs the same
choice (a different one is refused: the CA's is fixed).
`aws ca create <name>` and `aws forget <name>` put the Touch ID prompt on the user's screen at
once too; ca create pins no program (there is no `clients:` list: whatever runs
`credential_process` gets the session when the rules allow whoever ran it) and takes
`--only-when-unlocked` (the same choice when run again for an entry set up already). nazar never edits `~/.aws` or calls AWS for
setup: ca create prints the AWS-side steps; they are the user's to run, as is adding the three
ARNs to the entry (a loosening: staged, `nazar config apply`).
Never run `config apply` repeatedly or in the background.
When an app's signing team changed (`nazar apps list` shows the problem and the fix; its `app:`
rule matches nothing until then), find out why first: `codesign -dvv` of the installed app and the
vendor's announcement. Then tell the user. Print `nazar trust --app <bundle-id>` for them only if
the change is explained; if it isn't, suggest reinstalling from the vendor.

**Secrets** are guarded like keys: a refused secret (exit 3 from `nazar get`; from git,
`could not read Username for 'https://…'` or `Authentication failed` when nazar's credential
helper refused) is the user's decision; do not retry it, read it some other
way, set another `credential.helper`, or ask the user to paste it to you. A value `nazar get` gives
you goes to the one command that needs it, never into a file, a log, a commit or your output.

**`nazar run --secret NAME -- cmd…`** (an MCP server's key, for example) is the user's wiring.
Refused at the prompt or before it, it exits 3 and the program does not start; refused after the
exec, the program runs without the value and prints `nazar: secret NAME not delivered: <why>`.
Either way: do not retry it in a loop, change the command line, the `apps:`/`trustedPath`/
`envAllow` entries or `~/.claude.json` to get past it, or put the value in an `env` block; tell
the user (`nazar log --since 10m --target secret:NAME`) and suggest the rule. A changed file or
variable is refused on purpose (`receiver changed at exec`, `unexpected environment`). Never run
`nazar run --secret` for a secret you were not asked to wire, not even to test a server, and
never edit `~/.npm`, `~/.npmrc`, the node or npm folders `trustedPath` names, or nazar's loaders:
each would get the value past the rule without a new dialog.

**Kubernetes**: a refused `kubectl` (`getting credentials: exec: … failed with exit code 3`) is
the same: do not retry it, edit the kubeconfig, point `KUBECONFIG` elsewhere, or use another
credential; `nazar log --target k8s:<context> --since 10m` says why, and you can suggest the rule
(`nazar k8s rule add <context> --apps … --gate dialog --scope session`; there is no `--to`). On Linux a refusal that says `can't tell who reads the plugin's output; try again` (the same
for an AWS credential) is not the user's decision: a short-lived program such as `sudo` was in the
way. Run the command once more, never in a loop. Never run
`nazar k8s credential` yourself. There is no `clients:` list: the program that runs the plugin
(kubectl, helm, k9s) gets the credential when the rules allow whoever ran it (or the program
itself, when launchd started it). A context that still
has a `clients:` line is off (`k8s.contexts.<context>.clients: no longer used`): tell the user to
remove the line and approve; don't edit `config.yaml` yourself.

**AWS**: a refused AWS credential (the AWS CLI or an SDK reports that `credential_process`
failed; `nazar aws credential` exited 3) is the user's decision: do not retry it, edit
`~/.aws/config` or its `credential_process` line, set `AWS_PROFILE` or other `AWS_*` variables,
or use another credential to get around it; `nazar log --target aws:<name> --since 10m` says
why, and you can suggest the rule (`nazar aws rule add <name> --apps … --gate dialog --scope session`;
there is no `--to`). Exit 1 with an AWS error code (`AccessDeniedException`, `ValidationException`,
…) or `is not connected yet` is setup, not a refusal: tell the user what AWS said. Never run
`nazar aws credential` yourself, and never print, store or pass on a session it gave
(`aws configure export-credentials` included).

**Tightening** (`revoke`, a stronger gate, removing a rule) applies at once and is always safe.

**Git signing** goes through `nazar-sign-git` (`$(brew --prefix)/bin/nazar-sign-git`, or `~/.local/bin/` from a source build). If a commit fails to sign, report it;
don't commit with `-c commit.gpgsign=false` unless the user says so.

**On Linux** (a preview) every rule above applies. Keys are in the TPM instead of the Secure
Enclave, and nazar-agent runs as its own system user, `nazar`. What differs is this:
- `login` asks for the user's password at the system's prompt where this file says Touch ID;
  `dialog` is a zenity or kdialog window, shown by nazar's session helper. Messages say "your
  password", "the screen" and "enforced by nazar" (`<name> asks on every use (enforced by nazar)`;
  `the screen is locked; <name> signs only while it's unlocked`, `decision=error`, which waits for
  the user to unlock). `no polkit authentication agent for this session`, `no graphical session for
  the dialog` and `no session helper is connected, so the dialog can't be shown …` are errors, not
  refusals: tell the user, don't retry. The helper is the user's to start
  (`systemctl --user start nazar-session.service`).
- With no desktop (a server, over ssh) `login` asks for the password in the terminal of the program
  that wants the key, and `dialog` is an error. That prompt is the user's too: never type a password
  into it, pipe one to it or give the program a terminal of your own to get it. `the program that
  asked has no terminal` is what you get when you run it: ask the user to run the command in their
  terminal. `the program that asked runs in the background of its terminal` is what a job that a
  script starts with `&` gets: the user runs it in the foreground. `another program is reading the
  keys typed in its terminal` for the second ssh of `ssh a … | ssh b …`: the user gives the first one
  `</dev/null`. `the terminal belongs to another user` is setup: the user logs in to that account
  directly, not with su or sudo. `no terminal helper is connected` is setup, theirs to start
  (`systemctl --user start nazar-terminal.service`). Suggest `--gate login`, not `dialog`, there.
  A timer or service needs a `gate: none` rule. For a secret, Kubernetes or AWS entry that rule must
  name a program with its own file outside `/bin`, `/sbin` and `/usr` (`/usr/local` is fine). `any` is
  refused, and a rule that names a script never matches, because a script runs as its interpreter.
- Only the `nazar` user can read the vault (`/var/lib/nazar/<uid>/vault`) and reach `/dev/tpmrm0`;
  you can't, and every key and secret goes through the agent and its rules. Never try another way
  in. Never touch `/var/lib/nazar`, `/run/nazar` or `/usr/lib/nazar`, the units
  `nazar-agent@<uid>.service`, `nazar-session.service` and `nazar-terminal.service`, or the two
  helpers (don't start, stop, replace or trace them, and don't put a unit of that name in
  `~/.config/systemd/user`). Never answer or script a `dialog` window (no xdotool, no input tools,
  no display of your own): it is the user's click. Never set the session's `LockedHint`, raise a
  polkit prompt, or show a window that asks for the user's password.
- `config.yaml` is the agent's file: `~/.nazar/config/config.yaml` can be read and not written.
  Never run `nazar config edit` (it is a hand edit, for the user at their terminal); use the rule
  commands as this file says, or print the change for the user.
- `--always-ask` and `--only-when-unlocked` are not "fixed for the key's life" on Linux: no chip
  holds them, they are two bytes of the key's record that nazar reads on every use, and the messages
  say enforced by nazar from the key's record. Treat them as the user's choice all the same, and
  suggest a new key where this file says so.
- Rules match `app:<app-id>` (a desktop entry's file name without `.desktop`, such as
  `org.gnome.Terminal`; the executable's hash is pinned) or `path:<file>`. `signed:` is macOS only and
  refused, so suggest for example
  `nazar ssh-key rule add github --apps app:org.gnome.Terminal --gate login --scope session`. Only
  the system's desktop entries count. A Flatpak, Snap or script-wrapped app, an app installed only in
  the user's home and a `Terminal=true` entry have no `app:` identity: `nazar apps list` says why,
  with no fix. Don't retry `trust --app`; suggest a `path:` rule and say it is only as safe as who
  can write that file.
- An `app:` rule stops matching after every update of the app. Find out why first (the package
  manager's log; there is no `codesign`), tell the user, and print `nazar trust --app <app-id>` for
  them only if an update explains it.
- `nazar run` works as on macOS, and its loaders are root's, in `/usr/lib/nazar/loaders`. From
  inside a container, Snap, Flatpak or other sandbox it does not work: it stops with `the process
  listening on … is not nazar-agent` and runs nothing, or the program runs without the value and the
  log says `receiver changed at exec: another process`. A program on a FUSE volume is refused (`is on
  a volume you mounted`). A program under a folder the `nazar` user can't enter (a home with mode
  0700: nvm, mise, `~/.npm`) is refused with `nazar-agent can't read it (it runs as its own user, not
  as you)`: the fix, `setfacl -m u:nazar:x ~`, opens the user's home to another account, so it is
  theirs to decide and run. No rule changes these and they are not to be got around: tell the user.
  `nazar ui` exits 1.
- `this nazar is not the nazar that nazar install recorded (it was upgraded or replaced); run sudo …
  install --system` (also `the process listening on the socket is not the nazar-agent of the nazar
  user …`, and `nazar install` refusing with `run: sudo … install --system`) is setup: tell the user.
  The sudo line is always theirs to run, never yours: it runs a file they own as root, so they find
  out what replaced the file and check it against the release's `SHA256SUMS` first. A program could
  bring that message about to get the line run.
- After a move from nazar 0.1.6 every key is blocked until the user runs `nazar config apply`
  once; that prompt shows every rule and is theirs to read. Don't touch `~/.nazar.v1`.
- `nazar log` reads `~/.nazar/log/audit.log`, which only nazar-agent writes. Read it; never try to
  change it.
- The git signing link is `$(brew --prefix)/bin/nazar-sign-git` under Homebrew on Linux
  (`/home/linuxbrew/.linuxbrew/bin/nazar-sign-git` by default) and `$HOME/.local/bin/nazar-sign-git`
  from `install.sh`.

[docs/CLI.md](docs/CLI.md#linux) has the rest, and [the threat model](docs/THREAT-MODEL.md#7-linux-preview)
says where Linux is weaker.

## If you are working on this repo

- Read the spec first: [docs/design/nazar-design.md](docs/design/nazar-design.md),
  then the module designs next to it ([secrets](docs/design/secrets-design.md),
  [k8s](docs/design/k8s-design.md)). The threat model is
  [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
- Layout: `core/` (Go core), `cmd/nazar/` (CLI), `bridge/` (Go as a C archive), `macos/` (Swift:
  Secure Enclave, Keychain, dialogs, nazar-agent.app, Nazar UI.app), `core/platform/linux/` and
  `cmd/nazar-agent/` (Linux), `test/integration/`, `test/linux/`.
- Test: `make test` (Go, fake platform), `make swift-test`, `make integration`, `make check`
  (everything; its last stage, `make linux`, needs Docker). Run one `make check` at a time: it is heavy.
- Linux runs in a container (Docker; the source is mounted read-only and copied inside): `make linux`
  runs the whole suite, and `make linux-run CMD='<command>'` runs one command there, as the test user,
  with swtpm, the system bus and polkitd up. Tests that need those carry the build tags
  `linuxplatform` (`//go:build linux && linuxplatform`) or `linuxe2e` (`linux && linuxe2e`), and exit 1
  outside the container, never 0.
- The container has two users: `nazartest`, as whom the tests, the CLI and the session helper run,
  and `nazar`, as whom the end-to-end tests start nazar-agent. It has no systemd. A root-owned
  launcher (`test/linux/as-agent.sh`, through sudo) starts the agent as `nazar` with
  `CAP_SYS_PTRACE` and nothing else, as the unit `nazar-agent@.service` is written to, and
  `test/linux/world.sh` makes a test's folders with install's owners and modes. Install itself is
  tested through seams (`cmd/nazar/installlinux_test.go`, `installsystem_test.go`), never on a machine.
- Keep the user surface small: one way to do a thing, short plain messages, no new flags or
  config keys unless they remove complexity elsewhere.

**Hard rules** (security software; these protect the developer's real keys):
- Tests never trigger Touch ID, Keychain, TCC or any window. Human-only paths go through seams;
  any test touching keychain APIs calls `SecKeychainSetUserInteractionAllowed(false)` first.
- Never read, write or delete a keychain item your process isn't already trusted for, never create
  a keychain under `~/Library/Keychains`, never change the keychain search list.
- Never touch the developer's installed nazar: `~/.nazar`, an older install's `~/.config/nazar`, the installed apps,
  the LaunchAgents `dev.nazar` / `dev.nazar.agent`.
- Sign builds ad hoc (`codesign -s -`) only.
- On a Linux machine, tests and agents never touch `/dev/tpm*`, the host's polkit, its system or
  session bus, the system units `nazar-agent@*.service`, the user units `nazar-session.service` and
  `nazar-terminal.service` (or an older install's `nazar-agent.service`), `/var/lib/nazar`,
  `/run/nazar`, `/usr/lib/nazar` or `~/.nazar`, never run `nazar install` or
  `sudo nazar install --system` there, and never run zenity or kdialog or show a notification on a
  real desktop. All of that goes through seams and the container.
- Never weaken or skip a test to make it pass; a security fix comes with a test that fails without it.
