# Using nazar 🧿

nazar keeps your SSH keys inside the Mac's Secure Enclave and decides, per app, who may use
them. You drive it with one command, `nazar`, and one file, `~/.nazar/config/config.yaml`.
Nazar UI.app is optional: it only shows and edits what the CLI can.

This guide is written for macOS. On Linux (a preview, with keys in the TPM), read [Linux](#linux)
first.

## The picture

```
  you, your terminal, your AI agents
        │
        │  nazar <command>                      ssh, git push, git commit -S
        ▼                                                │
  ┌───────────┐   control socket                         │  agent socket
  │ nazar CLI │ ──────────────────┐    ┌─────────────────┘  ~/.nazar/run/agent.sock
  └───────────┘                   ▼    ▼
  Nazar UI.app ── runs the CLI ─▶ ┌──────────────────────────────────────────────┐
  (optional)                      │ nazar-agent (background, no window, no icon) │
                                  │  1. who is asking?   app + signature + tab   │
  ~/.nazar/config/config.yaml ──▶ │  2. which rule?      first match wins        │
  (loosening edits wait for       │  3. gate             Touch ID / dialog / none│
   your Touch ID)                 │  4. Secure Enclave signs; the key never leaves│
                                  │  5. one line in the macOS log (nazar log)    │
                                  └──────────────────────────────────────────────┘
```

## Setup

nazar edits none of the files below: you add each line yourself, and `nazar status` checks them.

**1. Install.** An Apple silicon Mac on macOS 26 or later ([Linux](#linux) has its own steps):

```bash
brew install atas/tap/nazar        # the agent and the CLI
nazar install                      # once: the LaunchAgent that starts the agent, and ~/.nazar
brew install atas/tap/nazar-ui     # optional: the window
nazar status                       # the agent answers
```

The cask links `nazar`, `nazar-sign-git`, `git-credential-nazar` and `nazar-agent` in
`$(brew --prefix)/bin` and runs nothing. `nazar install` is needed once: `brew upgrade` moves the
links and the running agent restarts itself as the new version. Coming from 0.1.10 or older, run
`nazar install` once more after the upgrade. Before `brew uninstall nazar`, run `nazar uninstall`
(if you forget, the agent removes its own LaunchAgent five minutes after its files are gone).
From source instead, see the [guide's Quick start](GUIDE.md#quick-start); a source build is a
different signature, so its keys don't carry over to the Homebrew one.

**2. A key.** One Touch ID; usable from the terminal app you type it in, blocked for everything else:

```bash
nazar ssh-key create github
nazar ssh-key pubkey github | pbcopy          # add it on https://github.com/settings/keys
                                              # (as Authentication key, and again as Signing key)
```

**3. ssh.** In `~/.ssh/config`:

```
Host github.com
  IdentityAgent ~/.nazar/run/agent.sock
  IdentityFile ~/.nazar/keys/github.pub
  IdentitiesOnly yes
  ControlMaster no
```

`ControlMaster no`: a persisted master connection detaches from your terminal, so it has no app
and matches only `any` or `unknown` rules. Then `ssh -T git@github.com`: a prompt, then "Hi <you>!".

**4. Signed commits** (optional). `gpg.ssh.program` is the link's absolute path
(`$(brew --prefix)/bin/nazar-sign-git` from the cask):

```bash
git config --global gpg.format ssh
git config --global gpg.ssh.program "$HOME/.local/bin/nazar-sign-git"
git config --global user.signingkey ~/.nazar/keys/github.pub
git config --global commit.gpgsign true
```

**5. HTTPS tokens for git** (optional). Store the token with `nazar secret add GITHUB_PERSONAL_ACCESS_TOKEN`
(it asks for the value at a hidden prompt), give its entry the host and receiver
([Secrets](#secrets)), and make nazar git's helper for the host:

```bash
git config --global --replace-all credential.https://github.com.helper ""
git config --global --add credential.https://github.com.helper nazar
```

The [guide's "Secrets: the GitHub token"](GUIDE.md#secrets-the-github-token) has every step.

**6. Shell completion.** One line in your shell's startup file:

```bash
source <(nazar completion bash)      # ~/.bash_profile or ~/.bashrc (needs the bash-completion package)
source <(nazar completion zsh)       # ~/.zshrc, after compinit
nazar completion fish | source       # ~/.config/fish/config.fish
```

**7. Check.** `nazar status` prints a `setup:` line for each thing in steps 3 and 4 that isn't
wired to nazar (and for keys still in Apple's `ssh-agent`), each with the exact fix. None when all
is well.

Coming from an older nazar: nazar-agent moves `~/.config/nazar` into `~/.nazar` when it starts,
and your config stays approved. nazar never edits `~/.ssh/config` or git's settings: `nazar status`
prints the replacement for each line that still names `~/.nazar/agent.sock` or
`~/.nazar/keys`.

### Using nazar from Claude Code or Codex

The nazar skill tells an agent how to help you with nazar: what it may run, and that every
approval stays yours (it shows you the lines to add; it never edits these files or works around
a refusal).

- **Claude Code**: `/plugin marketplace add atas/nazar`, then `/plugin install nazar@nazar`.
- **Codex**: link (or copy) the skill folder into `~/.agents/skills`, from the clone of step 1:
  `mkdir -p ~/.agents/skills && ln -s "$PWD/skills/nazar" ~/.agents/skills/nazar`. Claude Code
  without the plugin takes the same link in `~/.claude/skills`.
- **Any other agent**: tell it "read https://github.com/atas/nazar/blob/main/llms.txt and help me set nazar up".

To let the agent use a key, add a rule for it (Touch ID). For Claude Code, an Allow dialog once per run:

```bash
nazar ssh-key rule add github --apps signed:Q6L2SF6YDW:com.anthropic.claude-code --gate dialog --scope session --at 1
```

## Everyday tasks

| I want to… | Command |
|---|---|
| See what's running and what's approved | `nazar status` |
| Check that ssh and git go through nazar | `nazar status` (the `setup:` lines, each with its fix; none when all is well) |
| Fix a key `nazar status` says it can't read (after a new signature) | its `fix:` line: first unlock the login keychain if it is locked, or reinstall the nazar-agent you had if this one is signed differently, and look again (deleting the item destroys the key for good); if it is still unreadable, `security delete-generic-password -s dev.nazar -a ssh-key/github`, then `nazar ssh-key create github`, then upload the new public key |
| List my keys | `nazar ssh-key list` |
| See who may use a key | `nazar ssh-key rules github` |
| Let an app use a key | `nazar ssh-key rule add github --apps app:com.googlecode.iterm2 --gate login --scope session` |
| Let Claude Code use a key, asking once per run | `nazar ssh-key rule add github --apps signed:Q6L2SF6YDW:com.anthropic.claude-code --gate dialog --scope session` |
| Make a key the chip itself guards (Touch ID on every use, even if nazar is compromised) | `nazar ssh-key create hydra --always-ask` (see [Very sensitive keys](#very-sensitive-keys)) |
| Make a key nothing can use while the Mac is locked | `nazar ssh-key create deploy --only-when-unlocked` (see [While the Mac is locked](#while-the-mac-is-locked)) |
| Change a rule | `nazar ssh-key rule set github 2 --gate login` (2 = the `#` column of `rules`) |
| Remove a rule | `nazar ssh-key rule remove github 2` |
| Store an API token (Touch ID once) | `printf '%s' "$TOKEN" \| nazar secret add NAME` (or type it at the hidden prompt) |
| Let an app receive a secret | `nazar secret rule add NAME --apps app:com.googlecode.iterm2 --to signed:apple:com.apple.git-remote-http --gate login --scope session` (`rule set` and `rule remove` as for a key; the rule numbers are the ones `nazar --json secret list` shows) |
| Let git push and pull with a stored GitHub token | the [guide's "Secrets: the GitHub token"](GUIDE.md#secrets-the-github-token) steps |
| Give a script a secret | `nazar get NAME` (needs `stdout` in its `deliver` and a rule naming the script's interpreter in `to:`) |
| Approve a change left waiting (edited by hand, or an edit whose prompt was denied or could not be shown) | `nazar config apply` (shows the change, then asks) |
| Make a change an agent proposed | run the command it printed, ending in `--allow-loosen-access` (it asks for Touch ID at once) |
| See who used my keys | `nazar log --since 24h` or `nazar log summary --since 7d` |
| Forget every remembered approval now | `nazar revoke --all` |
| Find the apps nazar has seen | `nazar apps list` |
| Check the config file without applying it | `nazar config check` |
| Open the window (macOS) | `nazar ui` |

## Very sensitive keys

For a key that must never sign without you, such as the root login of a production microk8s
node, ask the chip itself to guard it:

```bash
nazar ssh-key create hydra --always-ask        # one Touch ID now; then Touch ID on every use
nazar ssh-key pubkey hydra | ssh ubuntu@hydra 'sudo tee -a /root/.ssh/authorized_keys'
ssh root@hydra                                 # the prompt appears, every time
```

The key is made with Secure Enclave user presence: nazar asks for Touch ID, Apple Watch or your
password on every signature, and the chip refuses to sign unless you authenticated to nazar in
the last few minutes, so even a compromised nazar could only sign right after a prompt you
answered. Its entry is the key's own `gate: block` plus one rule for the terminal you typed it
in, `login` with `scope: use`. Made somewhere that is not a terminal (Nazar UI.app's checkbox "Ask
for Touch ID on every use"), the key gets no rule: it is blocked for every app until you add one,
and only a rule that asks on every use (`--gate login --scope use`) can be added. `nazar ssh-key
list` marks it `asks every time (chip)` (`"userPresence": true` with `--json`).

nazar's own commands never loosen it: a `dialog` or `none` rule, or `login` with `scope: session`
or `app`, is refused, even behind another rule (`hydra asks on every use (enforced by the chip);
create another key for a looser rule`). Only a hand edit of `config.yaml` that you approve with
`nazar config apply` can add one, and `nazar config check` then warns about it. For a name
`config.yaml` already has an entry for, `--always-ask` never rewrites it: it is refused unless
that entry's rules are already all `login` with `scope: use` or `block`.

## While the Mac is locked

A key works while the screen is locked, once you have logged in since the Mac started: a gate
`none` rule lets a background job (a cron job, an agent's `git push`, GitHub Desktop's fetch) sign,
open a secret or get a Kubernetes or AWS credential while you are away. Rules that ask (`login`,
`dialog`) still wait for you. For a key, secret or CA nothing may use while the Mac is locked,
whatever its rules say, make it with `--only-when-unlocked`:

```bash
nazar ssh-key create deploy --only-when-unlocked
nazar secret add NOTES --only-when-unlocked
nazar k8s ca create hydra-nazar --only-when-unlocked
nazar aws ca create prod --only-when-unlocked
```

The chip enforces it, for the key's life: it can't be turned on or off later; make a new key
instead. Nazar UI.app's New key and New secret sheets have the same checkbox, "Only while the Mac
is unlocked" (on, and fixed, while "Ask for Touch ID on every use" is on). A key made with
`--always-ask` is always like this (it needs Touch ID, which a locked Mac can't give), and so is
every key made before nazar had the choice. `ssh-key list`, `secret list`, `k8s list` and
`aws list` mark these `only when unlocked` (`"whileLocked": false` with `--json`). Used while the
Mac is locked, such a key fails with an error, not a refusal (`nazar get`, kubectl's plugin and
`nazar aws credential` exit 1, ssh shows `agent refused operation`), and `nazar log` says `the
Mac is locked; github signs only while it's unlocked`; it works again once you unlock. To let an
old key work while locked, make a new one and replace it where the old public key was.

## Secrets

nazar also keeps API tokens: each is sealed to its own Secure Enclave key, and the same rules
decide who may receive it.

```bash
printf '%s' "$GITHUB_PERSONAL_ACCESS_TOKEN" | nazar secret add GITHUB_PERSONAL_ACCESS_TOKEN
nazar secret add NOTES             # typed at a hidden prompt instead
nazar secret list                  # names, never values
nazar secret rm NOTES              # erased for good; config.yaml keeps its entry
```

The value comes from stdin or a hidden prompt, never from an argument (an argument
is visible in `ps`). `secret add` asks for Touch ID once and writes the secret's entry in
`config.yaml` under `secrets:`: blocked, plus a login rule for the terminal app you typed it in.
Like a key, the secret can be opened while the Mac is locked unless you add it with
`--only-when-unlocked` ([While the Mac is locked](#while-the-mac-is-locked)).
`config check` then warns "no to:" until you name who receives it (`to:`). Added from Nazar UI.app
(its Secrets tab) or anything else that is not a terminal, the secret gets no rule: it is blocked
for every app until you add one; the tab opens its rule editor next. A secret's rules are edited
like a key's, with the same flags and the same Touch ID for a change that loosens access:
`nazar secret rule add|set|remove NAME …`. Its own gate stays `block` (there is no `secret set`).
To change a value,
`nazar secret rm` it and add it again. A value only ever goes to the genuine nazar CLI, never to
another program on the control socket. The hidden prompt takes one line of at most
about 1000 bytes; anything longer or with several lines (a key file, JSON) is piped:
`nazar secret add NAME < file`. Exit codes as for every command: 2 for a bad name or value,
3 when the prompt was denied, 4 when `config.yaml` has changes waiting for approval.

**git and gh** get a token through git's credential helper: give the secret
`helper: {git: {host: github.com, username: <your login>}}` (git needs a username too), a rule with `to:` git's HTTPS transport
(`{signed: {team: apple, id: com.apple.git-remote-http}}`), and run
`git config --global --replace-all credential.https://github.com.helper ""` then
`git config --global --add credential.https://github.com.helper nazar` (the [guide](GUIDE.md#secrets-the-github-token) has the whole
migration). Only `https`, and only the host the secret names, is answered. **Scripts** use
`nazar get NAME`: the value and a newline on stdout, nothing else; exit 3 and nothing printed when
refused. It needs `stdout` in the secret's `deliver` and a rule whose `to:` names what runs the
script; `$(nazar get NAME)` keeps the value in the shell, so prefer giving it to the one command
that needs it.

**Keeping a secret out of `ps`.** Any program running as you can read every command line
(`ps -ww`) and every process's startup environment (`ps eww`). So a secret never goes on a command
line or into an exported variable; each delivery hands it over privately:

```
# helper: git asks git-credential-nazar over its credential protocol (stdin/stdout)
git push

# stdout, into a tool's stdin
nazar get API_TOKEN | sed 's/^/Authorization: Bearer /' | curl -H @- https://api.example.com
nazar get DB_PASSWORD | tool --password-stdin

# late-env: the program sees $BRAVE_API_KEY, set inside it before its first line
nazar run --secret BRAVE_API_KEY -- npx -y @brave/brave-search-mcp-server
```

Not `tool --token "$(nazar get NAME)"` (the value is on the command line for every `ps`), not
`export TOKEN=$(nazar get NAME)` (it is in the startup environment of every child), and not a file.
A tool that saves what it reads in its own store keeps a copy nazar no longer guards.

**MCP servers and other Node or Python programs** use `nazar run --secret NAME -- command…`
(late-env; [Linux](#linux) has what differs there): the value is never on disk, on a command line or in the startup environment of nazar,
`npx` or the program, and is in the program's environment before its first line runs (its own
child processes inherit it). The secret needs `late-env` in `deliver` and a rule whose `to:`
names that exact command line, for example `to: [{command: [npx, -y, "@brave/brave-search-mcp-server"]}]`
(a rule without `to:` is accepted with a warning and gives the value to any
`node` or `python3` command line its callers run). nazar finds `npx`, `node` or `python3` through
`defaults.trustedPath` (a list of folders, default `/usr/bin /bin /usr/sbin /sbin /opt/homebrew/bin
/usr/local/bin`; never your `PATH`, never a mise or asdf shim), runs the program in `/` with an
environment it builds itself (`PATH` from `trustedPath`, your home, user, temp folder, `LANG`,
`LC_*`, `TERM`), and passes on another variable of yours only when the secret's `envAllow:` lists
it (`envAllow: [HTTPS_PROXY]`; variables that load code, such as `NODE_OPTIONS` or `DYLD_*`,
never). One `--secret` per run; `node`, `python3` and `npx` only (not Apple's, Xcode's or Homebrew's
`python3`, which start themselves again), and not from a disk image or share you mounted; under `gate: none` it runs with no prompt for any child of the app the rule names (and `npx` picks what it runs from files you can edit). Refused at the prompt or before it: `nazar run` exits 3 and nothing runs.
Refused after the exec (a pinned file or a variable changed, or a volume was mounted or unmounted
during the run): the program runs without the value
and prints `nazar: secret NAME not delivered: <why>`; `nazar log --target secret:NAME` has the
reason (`receiver changed at exec: …`, `unexpected environment: NAME`). The [guide](GUIDE.md#secrets-an-mcp-servers-key-brave-search) has the Brave
Search migration. **Status:** on the Mac `nazar run` needs a nazar-agent.app with its loaders
inside (the next release); with an older one it refuses, asks nothing and runs nothing.

## The three words in every rule

**apps: who asks.** A rule matches when one of its matchers matches the process chain. In
config.yaml `apps:` and `to:` are always lists, even of one: `apps: [iterm]`, or one `- app: …`
per line. `to: [any]` is an error: leave `to:` out. Apple's team is `apple`, in lower case
(`Apple` matches nothing, so it is an error too). (A file from an older nazar that writes one
matcher alone, `to: [any]`, or a `scope` or `expire` that does nothing is rewritten when nazar-agent
starts, same rules, the old file kept as `config.yaml.bak`. A team written `Apple` is left for
you to fix: `nazar config check` names it, and the approved config stays in force meanwhile.)

| Matcher | Matches | Example |
|---|---|---|
| `app:<bundle-id>` | the GUI app the request came from (team ID pinned on approval) | `app:com.googlecode.iterm2` |
| `signed:<team>[:<id>]` | any process in the chain with this code signature | `signed:Q6L2SF6YDW:com.anthropic.claude-code` |
| `path:<absolute path>` | any process in the chain running that exact file | `path:/opt/homebrew/opt/mytool/bin/mytool` |
| a name | a named matcher from `apps:` in the config | `claude` |
| `any` / `unknown` | anything / a chain with no app | |

`path:` is for an unsigned program with no app above it, such as a Homebrew daemon that launchd
starts. Symlinks in the path are resolved each time, so `/opt/homebrew/opt/<formula>/bin/<x>`
keeps working after `brew upgrade`; nothing is pinned and there is nothing to trust. It is only as
safe as who can write that file: anything under `/opt/homebrew` can be replaced by any program
you run, and `nazar config check` warns about that. It is narrower than `unknown`, weaker than
`signed:`. When a signed app or tool runs the program (your terminal, Claude Code), name that
instead. A path of Apple's (`/bin`, `/usr`, `/System`) is refused under `gate: none`.

**gate: what has to happen.**

| Gate | Effect |
|---|---|
| `login` | Touch ID, Apple Watch or Mac password: proves it's you |
| `dialog` | Allow / Deny dialog: proves someone is at the Mac |
| `none` | silent: the `apps:` match is the only check |
| `block` | refused at once, with a warning; the key isn't even listed to such a program (`ssh-add -L` shows what a program may use) |

**scope: how long one approval lasts.** `use` (asks every time), `session` (once per terminal
tab, until its shell exits; for a rule matched by a tool in the tab such as Claude Code, that
run of the tool, until it exits), `app` (until the app quits). `--expire 8h` caps it. `scope` and
`expire` go only where they do something: with `login` or `dialog`, and `expire` with `session`
or `app`; anywhere else they are an error (remove them). Within its
scope an approval covers one thing: one server (by host key) or one kind of signature (git
commits and tags), so the first push elsewhere, or the first commit signature, asks once more.
`nazar status` shows what each approval covers.

Callers no rule matches get the key's own gate, `block` unless you chose otherwise.
Changes that **loosen** anything need your Touch ID. A rule or gate edit that loosens access is
made only with `--allow-loosen-access`: it is written and asks at once (exit 0 once in force, 3 if
you deny it, 4 if the prompt could not be shown; the change then stays in `config.yaml` and
`nazar config apply` asks again). Without the flag nazar refuses it, prints what it would loosen
and the command to run (exit 2), and changes nothing: an agent proposes a rule that way, and you
run the printed command. `trust --app` and `ssh-key create`/`delete` ask at once either way. Changes
that **tighten** apply at once.

## Kubernetes

nazar can stand in for a self-managed cluster's admin credential (microk8s, kubeadm). It keeps a
certificate authority for the context in the Secure Enclave and gives kubectl a fresh client
certificate, valid 15 minutes, each time your rules allow it. nazar never reads, copies or
rewrites the credential your kubeconfig has now: it adds a context of its own beside it.

```bash
nazar k8s ca create                  # asks for the context, the server and its CA; Touch ID once
nazar k8s ca show hydra-nazar --microk8s   # the node steps again, if you need them
kubectl --context hydra-nazar get pods     # Touch ID once per tab (8 hours at most); a new certificate each run
```

- At a terminal `ca create` asks three things, each with a default in [brackets] from your
  kubeconfig's current context (Enter takes it): the context name (`hydra-nazar` when the current
  context is `hydra`), the server, and the server's CA, shown as its fingerprint. On a microk8s node
  `sudo openssl x509 -in /var/snap/microk8s/current/certs/ca.crt -noout -fingerprint -sha256` prints
  the same fingerprint: compare them. You can give the path of a copy of that file instead.
- Without a terminal (scripts, agents) give both: `nazar k8s ca create hydra-nazar https://hydra.example:16443`;
  the CA is then the one of the kubeconfig cluster with exactly that server. Nothing else is read.
- One Touch ID covers it all: the CA in the Secure Enclave
  (`~/.nazar/keys/k8s-ca-<context>.crt`), the context's entry under `k8s.contexts` in
  `config.yaml` (identity `CN=<your user name>-nazar`, no groups; blocked, plus a login rule for the
  terminal app you typed it in). No program is pinned: kubectl, helm, k9s or any other program
  that runs the plugin gets the credential when your rules allow whoever ran it, so a `brew
  upgrade` changes nothing. Then nazar adds three entries to the kubeconfig: the
  context, and the cluster and user `nazar-<context>`. It changes nothing else there, keeps the old
  file once (`<kubeconfig>.nazar-backup-<time>`), and never switches your current context.
- The CA signs while the Mac is locked too, unless you add `--only-when-unlocked`
  ([While the Mac is locked](#while-the-mac-is-locked)). Run again for a context set up already, it
  needs the same choice: the CA's is fixed.
- It then prints the steps that make the cluster trust the CA (run them on the node; nazar never
  touches the cluster), and the role binding to run with your current admin access:
  `kubectl create clusterrolebinding <user>-nazar --clusterrole=cluster-admin --user=<user>-nazar`.
  A binding can be removed later; a certificate in `system:masters` could not.
- Every other caller is refused until you add a rule: `nazar k8s rule add hydra-nazar --apps <app>
  --gate login --scope session` (Touch ID), with the flags of `ssh-key rule` except `--to` (the
  program that runs the plugin receives the credential). Rules are judged on whoever ran that
  program (your terminal, Claude Code, …), never on kubectl itself, as for an SSH key; a rule
  naming kubectl is refused. A program launchd started that runs the plugin itself (a daemon:
  nothing ran it) is judged as itself, so it can have a rule of its own, such as
  `nazar k8s rule add hydra-nazar --apps path:/opt/homebrew/opt/mytool/bin/mytool --gate none
  --allow-loosen-access`.
  `rule set` and `rule remove` take the rule's number. An approval
  covers one program: one for kubectl in a tab does not cover helm there.
- kubectl runs `nazar k8s credential <context>`; you don't. It refuses a cluster other than the
  one recorded, a plugin whose output goes anywhere but straight to the program that ran it (never
  a file, a terminal or another process), a program it can't identify, and a request no rule
  allows: kubectl shows nazar's one line and `exit code 3`, and `nazar log --target
  k8s:hydra-nazar` says why.
- There is no `clients:` list any more. A context that still has a `clients:` line (from an older
  nazar) is off, and only that context: `nazar config check` and `nazar status` say
  `k8s.contexts.<context>.clients: no longer used; remove the line`. Delete the line and approve
  the change with Touch ID (`nazar config apply`); SSH keys and secrets keep working meanwhile.
- `nazar k8s list` shows the contexts and their CAs; `nazar status` names a CA this nazar-agent
  can't use (after a new signature, say) on a `vault:` line with its fix. `nazar k8s forget
  hydra-nazar` (Touch ID) deletes the CA and the entry, then removes nazar's three kubeconfig entries
  while they are exactly as it wrote them (it names any others for you to remove). Certificates
  already handed out stay valid until they end.
- Nazar UI.app's Kubernetes tab shows what `nazar k8s list` shows and each context's last 24 hours
  of `nazar log`, edits its rules (a new or looser rule asks for Touch ID, as here) and forgets
  it. It doesn't set a context up: run `nazar k8s ca create` in a terminal.

## AWS

nazar can give the AWS CLI and SDKs short-lived session credentials through IAM Roles Anywhere,
with no long-lived AWS key anywhere: not in `~/.aws`, not in nazar. It keeps a certificate
authority per entry in the Secure Enclave; each time your rules allow it, nazar-agent mints a
certificate for one `CreateSession` call to Roles Anywhere and hands the session to the client.
nazar never edits `~/.aws` and never calls AWS for setup: it prints the steps, you run them.

```bash
nazar aws ca create dev                    # the CA and the entry; Touch ID once; prints the AWS steps
aws sts get-caller-identity --profile dev  # Touch ID once per tab (8 hours at most); a new session each run
```

- One Touch ID covers it all: the CA in the Secure Enclave
  (`~/.nazar/keys/aws-ca-<name>.crt`), the entry under `aws:` in `config.yaml` (identity
  `CN=<your user name>-nazar`; blocked, plus a login rule for the terminal app you typed it in).
  No program is pinned: the AWS CLI (the v2 package or Homebrew's `awscli`), boto3, terraform or
  any other program that runs `credential_process` gets the credential when your rules allow
  whoever ran it, so a `brew upgrade` changes nothing and no `aws` is needed on `PATH`.
- The CA signs while the Mac is locked too, unless you add `--only-when-unlocked`
  ([While the Mac is locked](#while-the-mac-is-locked)); it is fixed for the CA's life.
- It then prints the AWS-side steps, filled in, to run with your current AWS admin access: a
  trust anchor holding the CA, a role whose trust policy accepts only that trust anchor and that
  identity (`aws:PrincipalTag/x509Subject/CN` and `x509Issuer/CN`), and a profile naming the role.
  The first step needs `jq` (`brew install jq`). Attach the permissions the role should have
  yourself.
- Then connect the entry: add the three ARNs to it in `config.yaml`. That loosens access, so it
  waits for `nazar config apply` and Touch ID. Until then `nazar aws list` says `aws.dev is not
  connected yet: add trustAnchorArn, profileArn and roleArn …` under the entry (with `--json`, its
  `state` is `not-connected`).

  ```yaml
  aws:
    dev:
      identity: {user: you-nazar}        # written by ca create
      trustAnchorArn: arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/<id>
      profileArn: arn:aws:rolesanywhere:us-east-1:123456789012:profile/<id>
      roleArn: arn:aws:iam::123456789012:role/dev
      duration: 1h                       # optional: the session's length, 15m to 1h
      gate: block                        # written by ca create, with one rule
  ```

- And add the profile to `~/.aws/config`, with the path `ca create` printed:

  ```ini
  [profile dev]
  credential_process = /Users/you/.local/bin/nazar aws credential dev
  ```

- Every other caller is refused until you add a rule: `nazar aws rule add dev --apps <app>
  --gate login --scope session`, with the flags of `k8s rule` (no `--to`: the program that runs
  `credential_process` receives the credential). Rules are judged on whoever ran that program
  (your terminal, Claude Code, …), never on aws itself, as for an SSH key; a rule naming aws is
  refused. A program launchd started that runs `credential_process` itself is judged as itself,
  as for k8s. An approval covers one program: one for aws in a tab does not cover terraform there.
- The AWS CLI and SDKs run `nazar aws credential <name>`; you don't. It refuses an output that
  goes anywhere but straight to the program that ran it (never a file, a terminal or another
  process), a program it can't identify, and a request no rule allows (exit 3). A failure on AWS's side (a trust policy that doesn't match, say)
  is exit 1 with AWS's error code, such as `AccessDeniedException`. `nazar log --target aws:dev`
  says why; each line names the session (`aws credential session <serial>`), which is the role
  session name CloudTrail shows (`assumed-role/dev/<serial>`).
- A session lasts `duration` (1 hour by default) and works from anywhere until then: revoking an
  approval in nazar stops new sessions at once, not one already handed out. Any program a rule
  lets run `aws` can print the session (`aws configure export-credentials`); the rules are what
  decide who gets one.
- `nazar aws list` shows the entries and their CAs; `nazar aws ca show dev` prints the CA
  certificate. `nazar aws forget dev` (Touch ID) deletes the CA and the entry; disable or delete
  the trust anchor in AWS and remove the profile's `credential_process` line yourself.
- Nazar UI.app has no AWS tab yet: use the CLI.

## Linux

nazar on Linux is a preview: tested in containers with a software TPM, not yet on real hardware,
a VM with a vTPM or a real systemd, and `nazar version` says `(Linux preview)`. nazar-agent runs
as its own system user, `nazar`. Only that user can read the vault and reach the TPM, so a program
running as you has to go through the agent. It is still weaker than macOS:

- A program running as you can pass as an allowed program, use a `gate: none` rule, ride a
  remembered approval and answer a `dialog`. Only `gate: login`, your password, holds against it.
- Whoever holds the machine can use every key from another OS booted on it: use full-disk
  encryption.

The [threat model](THREAT-MODEL.md#7-linux-preview) says where, plainly; read it before you rely on
it.

Everything in this guide applies, except what this section changes. Where the guide says the Secure
Enclave, read the TPM; Touch ID, your password; the Mac being locked, the screen.

**Install.** You need a systemd distribution (Ubuntu, Fedora, Debian, Arch), amd64 or arm64, with a
TPM 2.0 at `/dev/tpmrm0` and polkit. Your account needs a password: creating a key and loosening a
rule ask for it, whatever the gate. Cloud images often have accounts with none;
`sudo passwd <your user name>` sets one. A desktop is optional: see On a server. With one, you need
its polkit agent (desktops ship one), and zenity or kdialog for `dialog`; without them those gates
fail with an error (see Gates). Kubernetes and AWS credentials need Linux 5.14 or later.

```bash
brew install atas/tap/nazar-linux
sudo "$(command -v nazar)" install --system   # once per user, and again after every upgrade
nazar install --no-links                      # once, as yourself; Homebrew has made the links
nazar status                                  # the agent answers
```

Or the release's `install.sh`. It checks the download against `SHA256SUMS`, unpacks it into
`~/.local/lib/nazar/<version>`, links `~/.local/bin/nazar`, never runs sudo, and prints the two
commands to run next (there, plain `nazar install`, which makes the other links too):

```bash
curl -fsSL https://github.com/atas/nazar/releases/latest/download/install.sh | sh
```

You do not log out: install adds you to no group.

**What `install --system` does.** It needs root, through sudo, from your own account:

- makes the system user and group `nazar` when missing (no login shell; it refuses when `nazar` is
  a person's account);
- copies itself and the `nazar-agent` next to it to `/usr/lib/nazar`, with `nazar run`'s loaders
  and a record of both programs' hashes, and links `nazar`, `nazar-sign-git` and
  `git-credential-nazar` in `/usr/local/bin`;
- writes the agent's unit `nazar-agent@.service`, the helpers' user units
  `nazar-terminal.service` and `nazar-session.service` (with an autostart entry), the polkit action `dev.nazar.authenticate`
  (its only owner is the `nazar` user) and the udev rule that gives `/dev/tpmrm0` to the group
  `tss`; it makes that group when missing and puts nobody in it, and warns, naming them, when
  other people are in it already (any program of theirs can reach the TPM, clearing it included);
- makes your state folder `/var/lib/nazar/<uid>`;
- copies an older install's `~/.nazar` into it (see Coming from 0.1.6);
- restarts every user's agent and enables and starts yours, `nazar-agent@<uid>.service`. The agent
  starts at boot from then on.

The `sudo` line runs a file you own as root, so run it right after an install or upgrade you
checked (install.sh checks the tarball against `SHA256SUMS`; `sha256sum` the file yourself before
running a line a program prints later, or run a root-owned copy). Each person who uses nazar on the
machine runs it once from their own account. For an account that may not use sudo, an administrator
runs it: see On a server.

**What `nazar install` does.** As yourself, with no sudo: it makes `~/.nazar` (four links, see
Where the files are), the links in the bin folder (`~/.local/bin`, or none with `--no-links`),
starts the terminal helper `nazar-terminal.service` and, when there is a desktop, the session helper
`nazar-session.service`, and waits for the agent to answer. Until the sudo
line has run for this version it refuses, changes nothing and prints the line. Run it again to
repair the setup.

**Upgrade.** Upgrade the package (`brew upgrade`, or install.sh again), then run the sudo line
again. Coming from 0.1.12 or older, also run `nazar install` once (from Homebrew with `--no-links`):
it starts the new terminal helper, which otherwise starts at your next login. Until the sudo line
has run, every command says `this nazar is not the nazar that nazar install recorded (it was upgraded
or replaced); run sudo … install --system`. If you did not upgrade, find out what replaced the file
first: the line installs whatever is there now, as root. Keys, secrets and config stay, and so do
kubectl and the AWS CLI: `k8s ca create` and `aws ca create` name the `nazar` you ran them by (the
link, `~/.local/bin/nazar` or `$(brew --prefix)/bin/nazar`), which the upgrade moves to the new
version, never the file under `~/.local/lib/nazar/<version>` or the Cellar, which it removes.

**Uninstall.** `nazar uninstall` stops the two helpers and removes your links, in `~/.nazar` and
in the bin folder. Your agent keeps running and your keys stay.
`sudo "$(command -v nazar)" uninstall --system` stops every user's agent and removes the programs,
the units, the polkit action and the udev rule, for every user of the machine. It keeps
`/var/lib/nazar` (every user's keys, secrets and config), the `nazar` user and the `tss` group.

**Coming from 0.1.6**, where the agent ran as you:

```bash
systemctl --user disable --now nazar-agent.service   # stop the old agent
# upgrade the package (brew upgrade, or install.sh again), then:
sudo "$(command -v nazar)" install --system           # copies ~/.nazar, takes you out of tss
nazar install                                         # from Homebrew add --no-links
nazar config apply                                    # every key is blocked until this
rm -rf ~/.nazar.v1                                    # the old folder, once the new setup works
sudo reboot                                           # only this takes tss from what already runs
```

- The sudo line refuses while the old agent still answers.
- It copies your keys, secrets, CAs, `config.yaml` and public keys. It does not copy the approved
  config, the app pins or the log: any program of yours could have written them. So everything is
  blocked until `nazar config apply`, which shows every rule and pin and asks for your password.
  Read it.
- It takes you out of the `tss` group, and tells you to reboot. Do it. Programs that were already
  running keep the group. Logging out is not enough: your systemd user manager keeps the group
  while any session of yours is open (an ssh session, a second console) or lingering is on, and
  every user service and `systemd-run --user` program it starts gets the group too. Until the
  reboot such a program can still use the TPM.
- The migrated keys are the old keys, the same TPM blobs. A program that copied the old vault and
  still reaches the TPM uses them with no rule and no prompt. That ends at the reboot, for
  everyone but root and members of `tss`.
- `nazar install` moves the old folder to `~/.nazar.v1`. It still holds the old vault, which your
  programs can read: delete it.
- Under the old agent any program running as you could read every secret and use every key.
  Rotate the secrets that matter and make new keys for them
  ([threat model 7.20](THREAT-MODEL.md#720-migration-from-the-per-user-agent-takes-the-old-state-as-it-finds-it)).

**Where the files are.**

| Path | What | Who |
|---|---|---|
| `/usr/lib/nazar` | the programs, the loaders, the install record | root's |
| `/var/lib/nazar/<uid>/vault` | key blobs, sealed secrets, CAs, the approved config | the `nazar` user only |
| `/var/lib/nazar/<uid>/config`, `keys`, `log` | `config.yaml`, public keys and certificates, the audit log | you read; only the agent writes |
| `/run/nazar/<uid>` | the sockets | the agent's; it serves only your uid |
| `~/.nazar` | four links: `config`, `keys`, `log`, `run` | yours |

The links keep the paths of this guide working: `IdentityAgent ~/.nazar/run/agent.sock`,
`IdentityFile ~/.nazar/keys/<name>.pub`. Members of your primary group can read your config, log
and public keys; on most distributions that group is yours alone. `ssh_agent.socket` can't be set
on Linux.

**Editing the config.** `config.yaml` is the agent's file. You can read it at
`~/.nazar/config/config.yaml`, and an editor on that path cannot save. Use the nazar commands, or:

```bash
nazar config edit
```

It opens a private copy in `$VISUAL`, `$EDITOR` or `vi`, and hands it to the agent when you save
and quit. A change that tightens access applies at once. One that loosens access is staged, and the
command asks for your password and waits for it. It needs a terminal. When the agent refuses the
write (the file changed meanwhile), the message names where your edit is kept.

**On a server.** With no desktop session, over ssh for example, everything works but `dialog`. While
you are logged in to a desktop on that machine, nazar asks there, for your ssh logins too.

- Log in to the account itself (`ssh deploy@host`). After `su` or `sudo -i` the terminal is another
  user's, so nazar cannot ask for the password there, and `nazar install` may not reach the account's
  user services.
- An account that may not use sudo (`deploy`, `git`, `ci`) is set up by an administrator who has run
  `install --system` for themselves. They run the installed copy, which is root's, never one in that
  account's home, and name the account:

  ```bash
  sudo env SUDO_USER=deploy SUDO_UID="$(id -u deploy)" /usr/local/bin/nazar install --system
  ```

  Then log in as `deploy` and run `/usr/local/bin/nazar install --no-links`. After an upgrade the
  administrator's own sudo line is enough for every account.
- Your account needs a password (`sudo passwd <your user name>` sets one), also when every rule is
  `gate: none`: creating the key and loosening its rule ask for it.
- `gate: none` asks nothing and needs nobody logged in, so timers and services can use it. For an SSH
  key the rule can name any program outside `/bin`, `/sbin` and `/usr` (`/usr/local` is fine), or
  `any`. For a secret, Kubernetes or AWS entry `any` is refused, so the rule must name such a program,
  for example `path:/usr/local/bin/mytool`. A script does not count: it runs as its interpreter
  (`/usr/bin/bash`), so a rule that names the script never matches, and a timer's shell script cannot
  read a secret.
- `gate: login` asks for your password in the terminal of the program that wants the key, `ssh` and
  `git` included. A wrong password is a refusal: run the command again. After a wrong password at
  one of nazar's own commands that change what is allowed (`ssh-key create`, `secret add`,
  `rule add`, `config apply`), nazar can ask again only after 60 seconds. A program with no terminal
  (a timer, an editor's git) fails with an error, and so does one started by a full-screen program
  that is reading the keys (lazygit, vim). A job that a script starts with `&` is in the background
  and is refused too: run such jobs one after another, or use `gate: none`. In
  `ssh a cmd | ssh b cmd` the first ssh reads your keys and would send b's password to a, so the
  second one is refused: write `ssh a cmd </dev/null | ssh b cmd` (`ssh -n` is not enough). When a
  wrapper such as `timeout 20 ssh host` ends the prompt, the shell can, rarely, keep the prompt's
  settings and show nothing you type: run `stty sane`.
- `gate: dialog` fails with an error, and there are no notifications: `nazar log` has the refusals.
- A forwarded agent (`ssh -A` from the server) does not work, whatever the gate: nazar always asks
  for a request from another machine, and that ssh would send your password there.

nazar cannot tell which app an ssh login comes from. So `ssh-key create` writes no rule for the
terminal you type it in, and `scope: session` asks every time. Give the key a rule that names the
program, or one for every program:

```bash
nazar ssh-key create deploy
# then one of these two, not both:
nazar ssh-key rule add deploy --apps path:/usr/bin/ssh --gate login --allow-loosen-access   # asks each time
nazar ssh-key rule add deploy --apps any --gate none --allow-loosen-access                  # never asks
```

The first rule that matches wins, and `rule add` adds at the end. To change the key from `login` to
`none`, remove the login rule first (`nazar ssh-key rule remove deploy 1`), then add the other.

**Gates.** `login` is your password at the system's own prompt (polkit; a fingerprint where fprintd
is set up), every time nazar asks. The agent asks polkit, for your desktop session, or in the
terminal when you have none. `dialog` is a
zenity or kdialog window, shown by the session helper, a small program that runs as you in your
desktop session. It has none of the macOS dialog's protections, and a program running as you can
answer it
([threat model 7.4](THREAT-MODEL.md#74-dialog-is-the-desktops-window-shown-by-a-helper-that-runs-as-you)),
so use `login` for what matters. A gate that cannot be shown fails at once with an error, never an
Allow:

- `no polkit authentication agent for this session`
- `no session helper is connected, so the dialog can't be shown (it starts with your desktop
  session: nazar-session.service)`: start it with `systemctl --user start nazar-session.service`
- `no terminal helper is connected`: start it with `systemctl --user start nazar-terminal.service`
- `the program that asked has no terminal`, `… runs in the background of its terminal`, `… runs in a
  container or another sandbox`, `another program is reading the keys typed in its terminal`: there
  is no desktop, and nowhere safe to ask
- `the terminal belongs to another user (after su or sudo): log in to this account directly`
- `nazar's helper went away before it answered`, `nazar's helper did not answer in time`
- `no dialog program: install zenity or kdialog`, `no graphical session for the dialog`

The warning for a blocked caller is a desktop notification, with the suggested rule in its text.
The helper shows it too; without the helper there is no warning, and the request is still blocked
and logged.

**The session helper at login.** GNOME and KDE activate systemd's `graphical-session.target`, which
starts `nazar-session.service`. Desktops that run XDG autostart entries (Xfce, MATE, Cinnamon,
LXQt, and i3 with `dex`, which its default config runs) start it from
`/etc/xdg/autostart/nazar-session.desktop`. sway, Hyprland and other window managers run neither
without extra setup, and there `nazar install` warns: add
`sh -c 'dbus-update-activation-environment --systemd WAYLAND_DISPLAY && systemctl --user start nazar-session.service'`
to their startup commands (`exec` in sway's config, `exec-once` in Hyprland's). Keep it one
command. sway and Hyprland start each command without waiting for the one before, so on two lines
the helper can start before systemd has `WAYLAND_DISPLAY`. It keeps the environment it started
with, and `dialog` then has no screen to draw on until you restart it
(`systemctl --user restart nazar-session.service`).

**The agent's log** is `journalctl -u nazar-agent@<uid>.service` (your uid: `id -u`). The helpers'
are `journalctl --user -u nazar-session.service` and `-u nazar-terminal.service`.

**Who asks: `app:` and `path:`.** `signed:` and `app:` with `team:` are macOS only: `nazar config
check` refuses them.

| Matcher | On Linux |
|---|---|
| `app:<app-id>` | a desktop app: the file name of its `.desktop` entry without the extension, such as `app:org.gnome.Terminal` or `app:org.kde.konsole`; the executable's hash is pinned on approval |
| `path:<absolute path>` | any process in the chain running that exact file, as on macOS |

Entries come from `/usr/local/share/applications` and `/usr/share/applications`, the first folder
winning. Your own entries in `~/.local/share/applications` do not count: a program running as you
could write one. A system entry counts only while root owns its file and every folder above it and
nobody else can write them, so an entry under a `/usr/local` that you own, or that a group can
write, is no app. A process is the app when the file it was started from is the file the entry
runs.

- **After an app update** the file is new and the pin is the old hash, so the rule matches nothing:
  `nazar apps list` says so and names the fix, `nazar trust --app <app-id>`. Find out why the file
  changed first. An instance of the app that was already running when its file was replaced is not
  the app until it is started again: it is unknown, or the app above it in the chain, as any non-app
  process is.
- **A Flatpak, Snap or script-wrapped app, an app installed only in your home and a
  `Terminal=true` entry have no `app:` identity.**
  `nazar trust --app` says why, and `nazar config check` reports the rule with no fix. A `path:` rule
  names a program's file where there is one to name; `nazar config check` warns when you can write
  that file.
- **A terminal with no `app:` identity** gets no rule from `ssh-key create` or `secret add`: the new
  entry is blocked for every caller until you add a rule.
- `gate: none` refuses a path under `/bin`, `/sbin` or `/usr`, outside `/usr/local`, as on macOS:
  those programs sit in almost every chain. The message says "Apple's programs" on Linux too.

**git over HTTPS.** The receiver is a file, not a signature: `git-remote-http` in the folder
`git --exec-path` prints, such as `--to path:/usr/lib/git-core/git-remote-http` on Debian. Use that
where the guide shows `signed:apple:com.apple.git-remote-http`. git runs the helper through
`/bin/sh -c`, which on Debian and Ubuntu (dash) stays between the transport and the helper; nazar
steps over that shell and the `git credential-nazar` dispatcher, when they are the system's and run
nothing but the helper, so the transport is the receiver as on macOS.

**AWS.** `credential_process` works run directly (the AWS CLI) and through `sh -c` with its output
a pipe (the Go SDK, Terraform), where Debian's and Ubuntu's `/bin/sh` stays as the parent: nazar
accepts that one shell when it holds only the write end it passed on and can't read the output
([threat model 7.13](THREAT-MODEL.md#713-the-stdout-pipe-check-is-best-effort)). A wrapper that
copies the output (`| tee`) is refused, as on macOS.

**Signed commits.** `gpg.ssh.program` is the link's absolute path:
`$(brew --prefix)/bin/nazar-sign-git` from Homebrew, and `$HOME/.local/bin/nazar-sign-git` from
`install.sh`.

**`--always-ask` and `--only-when-unlocked`** are enforced by nazar, not by a chip: `ssh-key list`
says `asks every time (nazar)`, a looser rule is refused with `asks on every use (enforced by
nazar)`, and a key used while locked fails with `the screen is locked; github signs only while it's
unlocked`. The lock state is what your lock screen tells logind. GNOME and KDE tell it; many
standalone lockers (swaylock, i3lock, slock) do not, and with those a locked screen counts as
unlocked. No graphical session counts as locked, so on a server an `--only-when-unlocked` key never
signs; an `--always-ask` key does, since it asks for your password anyway.

**The hidden prompt** of `secret add` works as on macOS: one line with echo off, at most about
1000 bytes, and the terminal restored when it ends, Ctrl-C included. nazar 0.1.5 had none and
refused at a terminal.

**`nazar log`** reads `~/.nazar/log/audit.log` (and `audit.log.1`, the older lines; it rotates at
10 MB), with the same flags and output. It needs no admin account. Only nazar-agent writes that
file: you and your programs can read it and not change it.

**`nazar run`** works as on macOS: the program gets the value in its environment, and it is never
on disk, on a command line or in a startup environment (`/proc/<pid>/environ`). What differs:

- Add the folders of your `node`, `npx` and `python3` to `defaults.trustedPath` when they are not in
  `/usr/bin`, `/bin` or `/usr/local/bin` (the real folder, never a mise or asdf shim).
- The loaders are in `/usr/lib/nazar/loaders`. They are root's, written by `install --system`, and
  nazar-agent checks them at every run.
- nazar-agent reads the program's files as the `nazar` user. A program, a script or an npm cache
  under a folder that user cannot enter, such as a home with mode 0700 (nvm, mise, `~/.npm`), is
  refused: `… nazar-agent can't read it (it runs as its own user, not as you)`. Let it pass through
  your home with `setfacl -m u:nazar:x ~`, or use programs outside your home. That line lets the
  `nazar` user enter the folder; it can then read there only what others may already read.
- With `kernel.yama.ptrace_scope=3` every run is refused: the agent cannot read the program's
  environment. Not run.
- A program on a FUSE volume (sshfs, gvfs, an encrypted home that runs in user space, ntfs-3g) is
  refused: `… is on a volume you mounted`. Linux does not record who mounted a volume, so every FUSE
  volume counts.
- From inside a container, a Snap, a Flatpak or another sandbox it does not work. An unprivileged
  sandbox stops with `the process listening on … is not nazar-agent` and runs nothing. A program
  that runs in another mount namespace gets no value, and the log says `receiver changed at exec:
  another process`. Run `nazar run` from a program that is not sandboxed.
- A mount or unmount anywhere on the machine during a run refuses that run, as on macOS. A machine
  that mounts often (an automounter, containers starting) refuses more runs.
- Linux gives no exec event to a program without root, so nazar-agent watches the process's memory
  image instead. The [threat model](THREAT-MODEL.md#75-nazar-run-watches-the-exec-without-root) says
  how, and what it does not protect: above all, a program running as you can read the value from
  the receiver's memory.

**Not on Linux.** `nazar ui` exits 1 (`Nazar UI is macOS only`); everything it does is a nazar
command.

## Help and shell completion

`nazar --help` lists every command. `nazar <command> --help` (or `-h`, or `nazar help <command>`)
shows one command's usage, its flags with the values each takes, and examples, at every level:
`nazar ssh-key --help` lists the ssh-key commands, `nazar ssh-key rule add --help` shows that
one. Help goes to stdout and exits 0. Two commands never show it, because their arguments
belong to another program: `sign-git` (ssh-keygen's), `k8s credential` (kubectl's) and
`aws credential` (the AWS CLI's); and
after `run`'s `--`, `-h` and `--help` are the program's. A mistyped command is still a usage
error (exit 2), with a suggestion (`Did you mean this?`).

Shell completion covers commands, flags, the values `--gate`, `--scope`, `--decision` and the
others take, and the names of your keys, secrets, contexts, aws entries, rules and apps. Add the line for
your shell to its startup file ([Setup](#setup), step 6); nazar never edits it.

Names come from nazar-agent through the read-only list calls of `nazar ssh-key list`,
`secret list`, `k8s list`, `aws list` and `apps list`, half a second at most each. Completing never asks for
Touch ID, shows no dialog, writes nothing and changes nothing; with nazar-agent not running it
offers no names.

## Commands

```
nazar [--json] [--yes] <command>

ssh-key create <name> [--always-ask] [--only-when-unlocked]
                                  (the terminal it is typed in gets a login rule; --always-ask: the chip asks on every use;
                                   --only-when-unlocked: the chip refuses it while the Mac is locked)
ssh-key list | pubkey <name> | delete <name> | rules <name>
ssh-key rule add <key> --apps M[,M] [--to M[,M]] --gate G [--scope S] [--expire D] [--at N]
ssh-key rule set <key> <n> [--apps ...] [--to ... | --no-to] [--scope S] [--gate G] [--expire D | --no-expire]
ssh-key rule remove <key> <n>
ssh-key set <key> [--scope S] [--gate G] [--expire D | --no-expire]
secret add <name> [--only-when-unlocked]   (the value on stdin or at a hidden prompt; never an argument)
secret list | rm <name>
secret rule add|set|remove <name> …   (the flags of ssh-key rule; a secret's own gate stays block)
get <name>                        (the value on stdout; git uses git-credential-nazar instead)
run --secret <name> -- <command>  (the program gets the value in its environment; nothing on disk or argv)
k8s ca create [<context> [<server>]] [--only-when-unlocked]   (asks at a terminal; one Touch ID; adds its kubeconfig entries)
k8s ca show <context> [--microk8s] | list | forget <context>
k8s rule add|set|remove <context> …   (the flags of ssh-key rule, without --to or --no-to; the context's own gate stays block)
k8s credential <context>          (kubectl's exec plugin; run by kubectl, not by people)
aws ca create <name> [--only-when-unlocked]   (one Touch ID; prints the AWS steps and the ~/.aws/config lines)
aws ca show <name> | list | forget <name>
aws rule add|set|remove <name> …   (the flags of k8s rule; the entry's own gate stays block)
aws credential <name>             (credential_process; run by the AWS CLI and SDKs, not by people)
apps list
status [--follow]
revoke --all | --key <name> | --session <id> | --app <bundle-id>
config check | config apply       (Linux: also config edit, your editor on config.yaml)
trust --app <bundle-id>
log [--follow] [--since 24h] [--target T] [--caller C] [--decision D] | log summary [--since 7d]
sign-git <ssh-keygen args>        (git's gpg.ssh.program, through ~/.local/bin/nazar-sign-git)
install [--bin-dir DIR] | uninstall [--bin-dir DIR]   (Linux: also --no-links, and --system with sudo)
ui | version                      (ui: macOS only)
completion bash|zsh|fish          (the shell completion script)
help [<command>]                  (also <command> --help: a command's flags, values and examples)
```

`--json` prints machine-readable output for scripts and agents. `--to` limits who receives the
result (for SSH keys, the process on the agent socket, normally `/usr/bin/ssh`).

## Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | ok | |
| 1 | error | read the message |
| 2 | usage | check the command; a change that loosens access, refused because `--allow-loosen-access` was not given, prints what it would loosen and the command to run |
| 3 | refused | a rule or a person said no; don't retry |
| 4 | staged | the change is in config.yaml but its prompt could not be shown (another prompt open, the cooldown after a denied one, no polkit agent on the desktop, or on a server no terminal to ask in; the message says which): run `nazar config apply` |
| 5 | nazar-agent not running | `nazar install` (on Linux, see the agent's log: `journalctl -u nazar-agent@<uid>.service`) |
