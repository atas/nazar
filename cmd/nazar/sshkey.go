package main

import (
	"flag"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/layout"
)

func (a *app) sshKey(args []string) int {
	if len(args) == 0 {
		return a.usageError("ssh-key needs a subcommand: create, list, pubkey, delete, rules, rule, set")
	}
	sub, args := args[0], args[1:]
	switch sub {
	case "create":
		return a.sshKeyCreate(args)
	case "rules":
		return a.sshKeyRules(args)
	case "rule":
		return a.ruleEdit(keyTarget, args)
	case "set":
		return a.sshKeySet(args)
	case "list":
		return listCommand(a, "ssh-key list", control.CmdSSHKeyList, control.KindSSHKeyList, args, a.printKeyList)
	case "pubkey":
		pos, err := a.parse(a.flags("ssh-key pubkey"), args, 1)
		if err != nil {
			return a.fail(err)
		}
		// An OpenSSH public key line is printable ASCII, so term leaves a
		// real one untouched and only a malformed reply is shown quoted.
		return request(a, control.CmdSSHKeyPubkey, control.KindSSHKey, map[string]string{"name": pos[0]},
			func(k control.SSHKey) { fmt.Fprintln(a.stdout, term(k.PublicKey)) })
	case "delete":
		pos, err := a.parse(a.flags("ssh-key delete"), args, 1)
		if err != nil {
			return a.fail(err)
		}
		return request(a, control.CmdSSHKeyDelete, control.KindSSHKey, map[string]string{"name": pos[0]},
			func(k control.SSHKey) { fmt.Fprintf(a.stdout, "deleted SSH key %s\n", term(k.Name)) })
	}
	return a.usageError("unknown ssh-key subcommand %q", sub)
}

// onlyWhenUnlockedMark is how the human views mark a key, secret or CA
// the chip refuses while the Mac is locked (whileLocked false): made with
// --only-when-unlocked or --always-ask, or before nazar knew the difference.
// alwaysAskMark, lockedLine and wrongAccess (linuxmode.go) name the
// platform's words.
const onlyWhenUnlockedMark = "only when unlocked"

// onlyWhenUnlockedFlag is the --only-when-unlocked flag of ssh-key create,
// secret add and k8s ca create.
func onlyWhenUnlockedFlag(fs *flag.FlagSet) *bool { return fs.Bool("only-when-unlocked", false, "") }

// withOnlyWhenUnlocked adds the request argument onlyWhenUnlocked=true
// when the flag was given.
func withOnlyWhenUnlocked(req map[string]string, on bool) map[string]string {
	if on {
		req["onlyWhenUnlocked"] = "true"
	}
	return req
}

// sshKeyCreate sends the name and nothing else: nazar-agent writes
// the entry (the key's own gate block, plus a login rule for the terminal
// app the command was typed in, when there is one), shows the change on
// the login gate, and decides the key's Secure Enclave protection from the
// entry. For a name config.yaml already has an entry for, the key is
// created under that entry. --always-ask adds the request argument
// alwaysAsk=true: the agent then writes an entry that calls for Secure
// Enclave user presence, or refuses. The reply is checked: a key that came
// back without it (an older nazar-agent ignores the argument) is an error.
// --only-when-unlocked adds onlyWhenUnlocked=true, checked the same way.
func (a *app) sshKeyCreate(args []string) int {
	fs := a.flags("ssh-key create")
	alwaysAsk := fs.Bool("always-ask", false, "")
	onlyWhenUnlocked := onlyWhenUnlockedFlag(fs)
	pos, err := a.parse(fs, args, 1)
	if err != nil {
		return a.fail(err)
	}
	name := pos[0]
	if !config.ValidKeyName(name) {
		return a.usageError("ssh-key create: invalid key name %q (letters, digits, '.', '_' and '-'; it becomes keys/<name>.pub)", name)
	}
	req := map[string]string{"name": name}
	if *alwaysAsk {
		req["alwaysAsk"] = "true"
	}
	withOnlyWhenUnlocked(req, *onlyWhenUnlocked)
	var k control.SSHKey
	if err := a.call(control.CmdSSHKeyCreate, req, control.KindSSHKey, &k); err != nil {
		return a.fail(err)
	}
	if *alwaysAsk && !k.UserPresence {
		protection := "chip protection"
		if a.linux {
			protection = "a prompt on every use"
		}
		return a.errorf("SSH key %s was created without %s, though --always-ask asked for it (is nazar-agent older than this nazar?); "+
			"don't use it: nazar ssh-key delete %s", name, protection, name)
	}
	if *onlyWhenUnlocked && k.WhileLocked {
		return a.fail(a.wrongAccess("SSH key "+name, "nazar ssh-key delete "+name))
	}
	return a.emit(k, func() {
		fmt.Fprintf(a.stdout, "created SSH key %s (%s)\n", term(k.Name), term(k.Fingerprint))
		if k.UserPresence {
			tr := a.traits()
			fmt.Fprintf(a.stdout, "%s: %s on every use, enforced by %s\n", a.alwaysAskMark(), tr.LoginGate, tr.Enforcer)
		}
		fmt.Fprintln(a.stdout, a.lockedLine(k.WhileLocked))
		fmt.Fprintf(a.stdout, "public key: %s\n", term(filepath.Join(layout.KeysDir(a.home()), k.Name+".pub")))
		fmt.Fprintf(a.stdout, "its rules (nazar ssh-key rules %s):\n", term(k.Name))
		for _, r := range k.Rules {
			fmt.Fprintf(a.stdout, "  %s\n", term(r))
		}
	})
}

func (a *app) printKeyList(l control.SSHKeyList) {
	tw := tabwriter.NewWriter(a.stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tTYPE\tFINGERPRINT\tRULES")
	var unusable []control.SSHKey
	for _, k := range l.Items {
		state := k.Type
		if k.Broken {
			state = "broken" // spec 9
			if k.UnusableReason != "" {
				unusable = append(unusable, k)
			}
		}
		rules := ruleCount(k.Configured, k.Rules)
		if k.UserPresence {
			rules += ", " + a.alwaysAskMark()
		}
		if !k.WhileLocked && !k.Broken {
			rules += ", " + onlyWhenUnlockedMark
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", term(k.Name), term(state), term(k.Fingerprint), rules)
	}
	tw.Flush()
	for _, k := range unusable {
		a.printUnusable(k.Name, k.UnusableReason, k.Remedy)
	}
}

// ruleCount is the RULES column of `ssh-key list` and `secret list`: how
// many rules the entry has, or that config.yaml has no entry for it.
func ruleCount(configured bool, rules []string) string {
	if !configured {
		return "not configured (blocked)"
	}
	n := 0
	for _, r := range rules {
		if !strings.HasPrefix(r, "fallback:") {
			n++
		}
	}
	return strconv.Itoa(n)
}

// printUnusable is the line under a list for an item nazar-agent can't
// read: why, and the fix.
func (a *app) printUnusable(name, reason, remedy string) {
	fmt.Fprintf(a.stdout, "%s: %s\n  fix: %s\n", term(name), term(reason), term(remedy))
}
