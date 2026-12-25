package daemon

import (
	"errors"
	"fmt"
	"time"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/keys"
	"github.com/atas/nazar/core/platform"
)

func (d *Daemon) sshKey(info keys.Info) control.SSHKey {
	c := d.stager.Active()
	k := control.SSHKey{
		TypeMeta: control.Meta(control.KindSSHKey), Name: info.Name, Type: info.Type,
		Fingerprint: info.Fingerprint, PublicKey: info.AuthorizedKey, Broken: info.Broken,
		UserPresence: info.Auth == platform.AuthUserPresence, WhileLocked: !info.Broken && info.Access == platform.AccessAfterFirstUnlock,
		Created: info.Created, Rules: []string{}, Usable: !info.Broken,
	}
	if info.Broken {
		k.UnusableReason, k.Remedy = d.vault.reason(keyItem, info.Name, info.Unreadable, info.Problem), d.vault.remedy(keyItem, info.Name)
	}
	shown, staged := d.shownConfig()
	policy := entryRules(config.KeyEntry(info.Name), shown, staged)
	k.Policy, k.Warnings, k.LastUsed = &policy, d.keyWarnings(info, shown), d.uses.last(info.Name)
	_, k.Configured = c.SSHAgent.Keys[info.Name]
	k.Rules = c.EntryPolicy(config.KeyEntry(info.Name)).Lines()
	return k
}

func (d *Daemon) sshKeyList(out control.Emitter) error {
	list, err := d.keys.List()
	if err != nil {
		return err
	}
	res := control.SSHKeyList{TypeMeta: control.Meta(control.KindSSHKeyList), Items: []control.SSHKey{}, Since: d.started}
	for _, k := range list {
		res.Items = append(res.Items, d.sshKey(k))
	}
	return out.Emit(res)
}

func (d *Daemon) sshKeyPubkey(name string, out control.Emitter) error {
	info, err := d.keys.Get(name)
	if errors.Is(err, keys.ErrNotFound) || errors.Is(err, keys.ErrInvalidName) {
		return control.NewProblem(control.CodeError, "no SSH key named %q", name)
	}
	if err != nil {
		return err
	}
	return out.Emit(d.sshKey(info))
}

// defaultRule is the one rule `nazar ssh-key create` writes for the
// terminal app the command was typed in: the app's own identity
// (an app: matcher, team pinned by the same approval), login once per tab,
// for at most 8 hours. It is the README's own posture for a terminal.
var defaultRule = config.RuleSpec{Scope: config.ScopeSession, Gate: config.GateLogin, Expire: 8 * time.Hour}

// alwaysAskRule is the one rule `ssh-key create --always-ask` writes for
// the terminal app instead: login on every use, no expiry. With the key's
// own gate block, every policy that can reach the key fits the chip, so
// the key is created with Secure Enclave user presence (spec 4.5). With no
// terminal the entry is the key's own gate block alone, as without the
// flag: the flag never widens who may ask for the key.
var alwaysAskRule = config.RuleSpec{Scope: config.ScopeUse, Gate: config.GateLogin}

// createAuth is the Secure Enclave protection a key created under c gets
// (spec 4.5). Without alwaysAsk: user presence when the entry calls for it
// (config.NeedsUserPresence; a block-only entry does not). With
// alwaysAsk (`ssh-key create --always-ask`): user presence whenever every
// policy that can reach the key fits the chip (config.PresenceFits), a
// block-only entry included, and ok is false otherwise: such a key is
// never created without it.
func createAuth(c *config.Config, name string, alwaysAsk bool) (auth platform.AuthPolicy, ok bool) {
	switch {
	case alwaysAsk && c.PresenceFits(name):
		return platform.AuthUserPresence, true
	case alwaysAsk:
		return platform.AuthNone, false
	case c.NeedsUserPresence(name):
		return platform.AuthUserPresence, true
	}
	return platform.AuthNone, true
}

// createAccess is when the chip lets a new key work, fixed for its life:
// only while the Mac is unlocked when onlyWhenUnlocked asks for it or the
// key gets user presence (it asks for Touch ID on every use, which a
// locked Mac can't give, and so keeps the locked screen's protection);
// otherwise also while the Mac is locked, once the user has logged in.
func createAccess(auth platform.AuthPolicy, onlyWhenUnlocked bool) platform.Access {
	if onlyWhenUnlocked || auth == platform.AuthUserPresence {
		return platform.AccessWhenUnlocked
	}
	return platform.AccessAfterFirstUnlock
}

// linuxAccessBy is the parenthesis of accessLine off macOS, where macOS
// says "fixed for the key's life": the choice is two plain bytes of the
// key's record that nazar reads on every use (THREAT-MODEL 7.3, 7.11), so
// the line says who enforces it and never that it is fixed.
const linuxAccessBy = "enforced by %s from the key's record"

// accessLine is the create prompt's line on when the new key works: the
// one place a person learns it at creation.
func accessLine(a platform.Access, tr platform.Traits) string {
	if !tr.Mac() {
		// Off macOS no chip keeps a key from working before the first
		// login: only nazar's check of the screen lock is promised.
		by := fmt.Sprintf(linuxAccessBy, tr.Enforcer)
		if a == platform.AccessWhenUnlocked {
			return fmt.Sprintf("works only while %s is unlocked (%s)", tr.Machine, by)
		}
		return fmt.Sprintf("works while %s is locked too (%s)", tr.Machine, by)
	}
	if a == platform.AccessWhenUnlocked {
		return "works only while the Mac is unlocked; fixed for the key's life"
	}
	return "works while the Mac is locked too, once you have logged in since it started; fixed for the key's life"
}

// presenceLine is the prompt line that says whether the chip itself guards
// the key (spec 4.5): the one place a person learns it at creation.
func presenceLine(auth platform.AuthPolicy, tr platform.Traits) string {
	if auth == platform.AuthUserPresence {
		return fmt.Sprintf("%s on every use, enforced by %s: this key can never get a session, dialog or no-prompt rule", tr.LoginGate, tr.Enforcer)
	}
	return tr.Presence() + ": off (a rule remembers approvals or allows a dialog, or no rule allows the key yet; nazar's gates are the check)"
}

// sshKeyCreate creates a key and, for a name config.yaml has no entry for,
// writes its entry: the key's own gate block, plus one rule for the
// terminal app the command was typed in (defaultRule) when there is one.
// With alwaysAsk ("true", the CLI's --always-ask; any other value is a
// usage error) the rule is alwaysAskRule, and the key gets user presence
// (createAuth, checked before anything is shown).
// The change is previewed as config apply would show it (the diff and the
// team pin, configstage.Preview), approved on the login gate, and written
// only then: the file is re-read after the gate and the edit is refused
// if it changed while the prompt was open. The key's Secure Enclave
// protection follows the entry (config.NeedsUserPresence), and it works
// while the Mac is locked unless onlyWhenUnlocked is "true" or it gets user
// presence (createAccess).
//
// A name config.yaml already has an entry for, but no key (a hand-written
// entry; or the last step of the fix for a key whose vault item another
// signature made: its item removed by hand, then `ssh-key create`), gets
// its key under that entry, which is kept as it is.
func (d *Daemon) sshKeyCreate(args map[string]string, peer *caller.Chain, out control.Emitter) error {
	a, err := d.keyCreateArgs(args)
	if err != nil {
		return err
	}
	name := a.name
	data, active, err := d.approvedFile(func(staged *config.Config) error {
		if _, ok := staged.SSHAgent.Keys[name]; ok {
			return control.NewProblem(control.CodeStaged, "config.yaml has an entry for %q that isn't approved yet; run `nazar config apply`, then `nazar ssh-key create %s` again", name, name)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if _, ok := active.SSHAgent.Keys[name]; ok {
		return d.sshKeyRecreate(name, a.alwaysAsk, a.onlyWhenUnlocked, peer, out)
	}
	if _, err := d.keys.Get(name); err == nil {
		return control.NewProblem(control.CodeError, "an SSH key named %q already exists", name)
	}
	n, err := d.newKeyEntry(a, data, peer)
	if err != nil {
		return err
	}
	target := config.KeyEntry(name).Target()
	cl, reason, err := d.askLogin("create key", "not created", target, platform.Prompt{
		Title:  fmt.Sprintf("Create SSH key %q?", name),
		Lines:  n.lines,
		Reason: fmt.Sprintf("create SSH key %q", name),
	}, peer)
	if err != nil {
		return err
	}
	defer cl.close() // any return before cl.end(true) is an approval that applied nothing

	// From here on the poller must not observe the file: the edit below is
	// approved already, and the poller would otherwise stage it and ask
	// again. The file must also still be what the user approved an edit of.
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()
	if err := d.recheckApproved(cl, data, "create key", "created", target, "run `nazar ssh-key create` again", reason, peer); err != nil {
		return err
	}
	info, err := d.keys.Create(name, n.auth, n.access)
	if err != nil {
		d.logOp(target, audit.Error, "create key: approved, but the key could not be created: "+err.Error(), peer)
		return err
	}
	if err := d.commitCreated(n.configPreview, "create key", "key created", "key", "created", target, peer); err != nil {
		return err
	}
	cl.end(true)
	return out.Emit(d.sshKey(info))
}

// keyCreateReq is ssh-key create's request.
type keyCreateReq struct {
	name                        string
	alwaysAsk, onlyWhenUnlocked bool
}

// keyCreateArgs reads ssh-key create's arguments; scope and gate, which it
// no longer takes, are a usage error.
func (d *Daemon) keyCreateArgs(args map[string]string) (a keyCreateReq, err error) {
	a.name = args["name"]
	if !config.ValidKeyName(a.name) {
		return a, control.NewProblem(control.CodeUsage, "invalid key name %q", a.name)
	}
	if args["scope"] != "" || args["gate"] != "" {
		if !d.traits.Mac() {
			return a, control.NewProblem(control.CodeUsage, "ssh-key create takes no --scope or --gate: the key's rules decide its protection (for a key that asks on every use: `nazar ssh-key create %s --always-ask`)", a.name)
		}
		return a, control.NewProblem(control.CodeUsage, "ssh-key create takes no --scope or --gate: the key's rules decide its protection (for a key the chip itself guards: `nazar ssh-key create %s --always-ask`)", a.name)
	}
	if a.alwaysAsk, err = boolArg("ssh-key create", "alwaysAsk", args); err != nil {
		return a, err
	}
	a.onlyWhenUnlocked, err = boolArg("ssh-key create", "onlyWhenUnlocked", args)
	return a, err
}

// newKey is the entry ssh-key create writes for a new key, and the key's
// protection under it.
type newKey struct {
	configPreview          // config.yaml with the entry, and how it classifies
	lines         []string // the prompt's
	auth          platform.AuthPolicy
	access        platform.Access
}

// newKeyEntry adds a's entry to data (the approved config.yaml): the key's
// own gate block, plus the rule for the terminal app of peer when there is
// one.
func (d *Daemon) newKeyEntry(a keyCreateReq, data []byte, peer *caller.Chain) (n newKey, err error) {
	name := a.name
	if n.data, err = config.AddSSHKey(data, name, config.Policy{Gate: config.GateBlock}); err != nil {
		return n, err
	}
	base := defaultRule
	if a.alwaysAsk {
		base = alwaysAskRule
	}
	if r := ruleForPeer(peer, base); r != nil {
		if n.data, err = config.AddRule(n.data, config.KeyEntry(name), *r, 0); err != nil {
			return n, err
		}
	} else if a.alwaysAsk {
		n.lines = append(n.lines, "no rule yet: every caller is blocked until one is added, and only a rule that asks on every use can be (nazar ssh-key rule add "+name+" --apps … --gate login --scope use)")
	} else {
		n.lines = append(n.lines, noRuleLine("ssh-key", name))
	}
	if n.pending, err = d.stager.Preview(n.data); err != nil {
		return n, err
	}
	n.lines = append(n.lines, n.pending.Diff.PromptLines()...)
	// Spec 4.5: chip-level user presence only when the entry's policies say
	// so, or --always-ask asks for it (the same test as under an existing
	// entry).
	auth, ok := createAuth(n.pending.Config, name, a.alwaysAsk)
	if !ok {
		// The entry above always fits; never create a key that was asked
		// to be always-ask without it.
		return n, control.NewProblem(control.CodeError, "ssh-key create --always-ask: the new entry for %q would not fit a key %s asks for on every use; nothing was changed", name, d.traits.Enforcer)
	}
	n.auth, n.access = auth, createAccess(auth, a.onlyWhenUnlocked)
	n.lines = append(n.lines, accessLine(n.access, d.traits), presenceLine(auth, d.traits))
	return n, nil
}

// sshKeyRecreate creates the key for an existing config entry, behind the
// login gate, without touching config.yaml. The entry must be in force
// (nothing staged) and no key of that name may exist. With alwaysAsk every
// policy of the entry must already fit the chip (createAuth): --always-ask
// never rewrites an entry, so any other is refused before the prompt. It
// is checked here, on the config this function read, not by the caller.
func (d *Daemon) sshKeyRecreate(name string, alwaysAsk, onlyWhenUnlocked bool, peer *caller.Chain, out control.Emitter) error {
	_, active, err := d.approvedFile(nil)
	if err != nil {
		return err
	}
	if _, ok := active.SSHAgent.Keys[name]; !ok {
		return control.NewProblem(control.CodeError, "config.yaml no longer has an entry for %q", name)
	}
	auth, ok := createAuth(active, name, alwaysAsk)
	if !ok {
		return control.NewProblem(control.CodeUsage, "ssh-key create --always-ask: config.yaml already has an entry for %q that allows more than a prompt on every use, and --always-ask never rewrites an entry; nothing was changed. Use a new name, or make every policy of that entry login with scope use, or block, first", name)
	}
	if _, err := d.keys.Get(name); err == nil {
		return control.NewProblem(control.CodeError, "an SSH key named %q already exists; delete it first (`nazar ssh-key delete %s`)", name, name)
	}
	access := createAccess(auth, onlyWhenUnlocked)
	target := config.KeyEntry(name).Target()
	cl, err := d.claimLogin(target, "create key", "not created", peer)
	if err != nil {
		return err
	}
	defer cl.close() // any return before cl.end(true) is an approval that applied nothing
	reason, err := d.showLogin(cl, "create key again", "not created", target, platform.Prompt{
		Title: fmt.Sprintf("Create SSH key %q?", name),
		Lines: []string{"for its entry in config.yaml (ssh_agent.keys." + name + "; its rules are kept)",
			"a previous key of this name stops working", accessLine(access, d.traits), presenceLine(auth, d.traits)},
		Reason: fmt.Sprintf("create SSH key %q", name),
	}, peer)
	if err != nil {
		return err
	}
	d.logOp(target, audit.Approved, "create key again: "+reason, peer)
	// Approvals remembered for the old key never sign with the new one:
	// they go before the key exists, and again once it does, so none made
	// for the old key's name in between survives either.
	d.cache.RevokeTarget(target, "key created again")
	info, err := d.keys.Create(name, auth, access)
	if err != nil {
		d.logOp(target, audit.Error, "create key again: approved, but the key could not be created: "+err.Error(), peer)
		return err
	}
	d.cache.RevokeTarget(target, "key created again")
	cl.end(true)
	return out.Emit(d.sshKey(info))
}

// sshKeyDelete destroys a key behind the login gate. Two cases show no
// prompt and change nothing: no key of that name (when the config in
// force keeps an entry for it, the reply names `nazar ssh-key create`,
// the step left once its item was removed by hand), and a key whose item
// the Keychain won't give this agent (Info.Unreadable: securityd refuses
// the agent's delete of another signature's item as it refuses its read,
// so a prompt would be a Touch ID for nothing; the reply is the fix,
// vaultWords.remedy). A name that reaches ErrNotFound passed
// config.ValidKeyName (Registry.load checks it first), so it is a plain
// word.
func (d *Daemon) sshKeyDelete(name string, peer *caller.Chain, out control.Emitter) error {
	var info keys.Info
	return d.deleteItem(deleteSpec{
		kind: keyItem, entry: config.KeyEntry(name),
		notFound: keys.ErrNotFound, invalidName: keys.ErrInvalidName,
		makes: "nazar ssh-key create " + name + " makes a key for it",
		get: func() (unreadable bool, err error) {
			info, err = d.keys.Get(name)
			return info.Unreadable, err
		},
		lines: func() []string {
			return []string{info.Fingerprint, d.deleted(fmt.Sprintf("The key is destroyed in %s. This can't be undone.", d.traits.Chip), "key")}
		},
		delete: func() error { return d.keys.Delete(name) },
		obj:    func() any { return d.sshKey(info) },
	}, name, peer, out)
}
