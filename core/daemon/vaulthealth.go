package daemon

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/certs"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/configstage"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/keys"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/secrets"
	"github.com/atas/nazar/core/trust"
)

// VaultService is the Keychain service of the agent's vault items (the
// Swift KeychainVault's productionService). The remedies below name it.
const VaultService = "dev.nazar"

// vaultWords words the vault's reasons and remedies for where the vault
// is: the login Keychain on macOS (files false), one file per item in dir
// elsewhere (Linux's file vault: <hex of the item name>.item, mode 0600, in
// a 0700 folder). On Linux that folder is the nazar system user's,
// /var/lib/nazar/<uid>/vault (design 15.2): the person can't enter it, so
// a remedy that removes a file is a sudo command.
type vaultWords struct {
	files bool
	// dir is the file vault's folder, as a pasteable path; "" on macOS.
	dir string
}

// vaultWordsOf is the words for a platform with traits tr: only macOS
// keeps the vault in the Keychain. dir is the file vault's folder
// elsewhere.
func vaultWordsOf(tr platform.Traits, dir string) vaultWords {
	if tr.Chip == platform.MacTraits.Chip {
		return vaultWords{}
	}
	return vaultWords{files: true, dir: dir}
}

// maxHexItemName is the longest item name the file vault files as its hex
// (core/platform/linux/vault, maxHexName); a longer one is filed as its
// sha256.
const maxHexItemName = 116

// itemFile is the file of a file-vault item, as the vault names it: the
// name in hex, or its sha256 in hex when the name is too long for a file
// name. Either way the path is a plain word whatever the item is called.
func (w vaultWords) itemFile(item string) string {
	if len(item) > maxHexItemName {
		return fmt.Sprintf("%s/%x.item", w.dir, sha256.Sum256([]byte(item)))
	}
	return fmt.Sprintf("%s/%x.item", w.dir, item)
}

// deleted is a delete prompt's line about what is lost. mac is the macOS
// line: the Secure Enclave key is destroyed. In the file vault nothing is
// destroyed: nazar deletes its file, and a copy of the folder made earlier
// still works on the same TPM, so the prompt must not promise otherwise.
func (d *Daemon) deleted(mac, thing string) string {
	if d.traits.Enforcer == platform.MacTraits.Enforcer {
		return mac
	}
	return "nazar deletes its copy of the " + thing + ". A copy of " + d.vault.dir + " made earlier, such as a backup, still works on this TPM."
}

// unreadable is how a refusal says a key's or secret's item can't be read.
func (w vaultWords) unreadable() string {
	if w.files {
		return "its vault item can't be read"
	}
	return "its Keychain item belongs to another signature of the agent, or the login keychain is locked"
}

// caUnreadable is unreadable for a CA's item, which may also be a planted
// one.
func (w vaultWords) caUnreadable() string {
	if w.files {
		return "its vault item can't be read, or the item is not one nazar made"
	}
	return "its Keychain item belongs to another signature of the agent, " +
		"the login keychain is locked, or the item is not one nazar made"
}

// cantRecord is the parenthesis of a vault write that failed: the likely
// cause.
func (w vaultWords) cantRecord() string {
	if w.files {
		return "(can nazar-agent write " + w.dir + "?)"
	}
	return "(is the login keychain locked?)"
}

// unreadableReason words why a vault item can't be used. With ad-hoc
// signing every rebuild of the agent is a new program to the Keychain, which
// then refuses the items the previous build made, and so is a build
// signed by another certificate (the old Nazar.app, dev.nazar, after the
// Milestone 6 migration); a locked login keychain looks the same from here.
// In the file vault no signature is involved: the file is not a regular
// file of the agent's user, or reading it failed.
func (w vaultWords) unreadableReason(item, err string) string {
	if w.files {
		return fmt.Sprintf("vault item %s can't be read by this nazar-agent: its file %s is not a regular file of the nazar user that it may read "+
			"(a symlink, another owner or a changed mode), or reading it failed (%s)", strconv.QuoteToASCII(item), w.itemFile(item), err)
	}
	return fmt.Sprintf("Keychain item %s can't be read by this nazar-agent: it belongs to another signature of the agent "+
		"(every ad-hoc rebuild, and the old Nazar.app, is a new program to the Keychain), to another program, or the login keychain is locked (%s)", item, err)
}

// deleteItem is the command that removes a vault item by hand, typed by
// the user: nazar-agent itself can't delete an item of another signature
// (securityd refuses its delete as it refuses its read). item must be a
// plain word (pasteable); every caller checks it or passes a constant. In
// the file vault it removes the item's file, whose name is always a plain
// word; the folder is the nazar user's, so the person removes it with sudo.
func (w vaultWords) deleteItem(item string) string {
	if w.files {
		return "sudo rm " + w.itemFile(item)
	}
	return fmt.Sprintf("security delete-generic-password -s %s -a %s", VaultService, item)
}

// plainWordRE is the only alphabet a name may have to go into a pasteable
// command: the bytes of a valid key name (config.ValidKeyName) plus the
// "/" of the vault prefix. A shell reads such a word as itself in every
// macOS shell (sh, bash, zsh, tcsh/csh, fish), so no quoting is ever
// needed. Quoting can't be made safe for all of them: tcsh and csh expand
// ! even inside single quotes, so a quoted attacker-chosen account could
// still run a command when pasted.
var plainWordRE = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

// plainWord reports whether s may go into a pasteable command unquoted.
func plainWord(s string) bool { return plainWordRE.MatchString(s) }

// itemKind is a kind of vault item nazar keeps one of per name (an SSH
// key, a secret, a CA): what its problems and remedies say.
type itemKind struct {
	prefix string // the item is prefix+name
	noun   string // what one is: "key", "secret", "CA"
	title  string // how a reason names one: "SSH key", "secret"
	valid  func(name string) bool
	quote  func(item string) string // an item of a name nazar can't make, for reading
	// list is the items of the kind in d's vault; logAs names the kind in
	// the log when they can't be listed.
	list  func(d *Daemon) ([]vaultItem, error)
	logAs string
	// ownReason: the reason is the store's own text for the record (a CA).
	ownReason bool
	// checkRest closes the check that opens the remedy (checkFirst): the
	// check that loses nothing comes first.
	checkRest string
	// steps is the remedy after the item was removed by hand: ", then …".
	steps func(name string) string
	// brokenFix, when set, is the fix for a record that reads but can't be
	// used: such a record is nazar's to delete, so a command of nazar's
	// removes it (a CA: forget).
	brokenFix func(name string) string
	// effect is what does not work while the item can't be used.
	effect func(name string) string
}

// vaultItem is one item of a kind, as its store lists it.
type vaultItem struct {
	name               string
	broken, unreadable bool
	problem            string // the store's reason
}

// keyItem is the ssh-key/<name> items. The remedy ends by creating the key
// again under the same name, which keeps its config entry and rules, and
// putting the new public key where the old one was.
var keyItem = &itemKind{prefix: keys.VaultPrefix, noun: "key", title: "SSH key", valid: config.ValidKeyName, quote: strconv.QuoteToASCII,
	logAs: "keys", list: func(d *Daemon) ([]vaultItem, error) {
		list, err := d.keys.List()
		items := make([]vaultItem, len(list))
		for i, k := range list {
			items[i] = vaultItem{k.Name, k.Broken, k.Unreadable, k.Problem}
		}
		return items, err
	},
	checkRest: keyCheckRest,
	steps: func(name string) string {
		return fmt.Sprintf(", then nazar ssh-key create %s, then add the new public key ("+layout.KeysDirTilde+"/%s.pub) where the old one was", name, name)
	},
	effect: func(name string) string { return fmt.Sprintf("SSH key %s can't sign", name) },
}

// secretItem is the secret/<name> items (spec 9). The remedy ends by
// adding the secret again, from wherever its value is kept.
var secretItem = &itemKind{prefix: secrets.VaultPrefix, noun: "secret", title: "secret", valid: config.ValidSecretName, quote: strconv.QuoteToASCII,
	logAs: "secrets", list: func(d *Daemon) ([]vaultItem, error) {
		list, err := d.secrets.List()
		items := make([]vaultItem, len(list))
		for i, s := range list {
			items[i] = vaultItem{s.Name, s.Broken, s.Unreadable, s.Problem}
		}
		return items, err
	},
	checkRest: secretCheckRest,
	steps:     func(name string) string { return ", then nazar secret add " + name },
	effect:    func(name string) string { return fmt.Sprintf("secret %s can't be delivered", name) },
}

// caItems is a CA store's listing as vault items.
func caItems(list []certs.CAInfo, err error) ([]vaultItem, error) {
	items := make([]vaultItem, len(list))
	for i, c := range list {
		items[i] = vaultItem{c.Name, c.Broken, c.Unreadable, c.Problem}
	}
	return items, err
}

// remedy is what fixes an item of kind k whose record can't be used, as
// steps that each work after the one before: the check that loses nothing
// (checkFirst), the item removed by hand (nazar-agent can't delete an item
// of another signature, and an unreadable record has no handle nazar could
// free), then k's own steps. The steps are joined with ", then ", never &&:
// once the item is gone a step may find nothing to do, and that must not
// stop the next.
//
// A name that is not valid for k is an item nazar did not make: any
// same-user process (a sandboxed one too) can add one under nazar's
// Keychain service, with any account. Such a name never goes into a nazar
// command (nazar can't delete or create it): the only remedy is deleting
// that one item. A command is printed only when its account is a plain
// word (plainWord); any other account (a quote, !, $, a backtick, a
// newline, a NUL, a bidi override, any non-ASCII byte) gets no command at
// all, only the way to remove it by hand, the account shown Go-quoted.
func (w vaultWords) remedy(k *itemKind, name string) string {
	account := k.prefix + name
	if !plainWord(account) {
		return w.removeItemByHand(account)
	}
	if !k.valid(name) {
		return w.deleteItem(account)
	}
	return w.checkFirst(k.checkRest, account) + w.deleteItem(account) + k.steps(name)
}

// fix is the fix for an item of kind k that can't be used: for a record
// that reads (broken) of a kind that has one, the command of nazar's that
// removes it; otherwise the remedy.
func (w vaultWords) fix(k *itemKind, name string, broken bool) string {
	if broken && k.brokenFix != nil && k.valid(name) {
		return k.brokenFix(name)
	}
	return w.remedy(k, name)
}

// reason says why the item of kind k for name is unusable: it is not one
// nazar made, the vault won't return it (unreadable), or its record can't
// be used, with problem, the store's own reason.
func (w vaultWords) reason(k *itemKind, name string, unreadable bool, problem string) string {
	item := k.prefix + name
	switch {
	case k.ownReason:
		return problem
	case !k.valid(name) && w.files:
		return fmt.Sprintf("vault item %s is an item in nazar's vault (%s) that is not a %s nazar made: "+
			"its name is not one nazar accepts for a %s, so nazar never made it and never uses it", k.quote(item), w.dir, k.noun, k.noun)
	case !k.valid(name):
		return fmt.Sprintf("Keychain item %s is an item under nazar's Keychain service (%s) that is not a %s nazar made: "+
			"its name is not one nazar accepts for a %s, so nazar never made it and never uses it", k.quote(item), VaultService, k.noun, k.noun)
	case unreadable:
		return w.unreadableReason(item, problem)
	}
	return fmt.Sprintf("the record of %s %s can't be used: %s", k.title, name, problem)
}

// checkFirst is the check that loses nothing, before a remedy deletes the
// item: rest is what follows the platform's own step. On macOS a locked
// keychain or the wrong nazar-agent (either reads as the same unreadable
// item as one of an old signature, but the item is still good, and
// deleting it would destroy it for good); with the file vault, a file that
// is a symlink, not the nazar user's or of a changed mode.
func (w vaultWords) checkFirst(rest, item string) string {
	if w.files {
		return "first, if " + w.itemFile(item) + " is not a regular file of the nazar user with mode 0600 (a symlink, another owner, a changed mode; look with sudo), fix that, " + rest
	}
	return keychainCheck + rest
}

// keychainCheck opens every macOS check that comes first.
const keychainCheck = "first, if the login keychain is locked, unlock it, and if this nazar-agent is not the one you installed, reinstall that one, "

const keyCheckRest = "and run nazar status again (deleting the item destroys the key for good); if the key is still unreadable: "

const secretCheckRest = "and run nazar status again (deleting the item destroys the secret for good); if the secret is still unreadable: "

// removeItemByHand is the remedy for a planted item whose account can't go
// into a pasteable command: no command, only where to find it. In the file
// vault it is still a command: the file's name is hex, a plain word,
// whatever the item is called.
func (w vaultWords) removeItemByHand(item string) string {
	if w.files {
		return fmt.Sprintf("remove its file by hand: %s (item %s)", w.deleteItem(item), strconv.QuoteToASCII(item))
	}
	return fmt.Sprintf("remove it by hand in Keychain Access: service %s, account shown as %s", VaultService, strconv.QuoteToASCII(item))
}

// retrust is the step that pins the config's app: matchers again once the
// trust store is new: `nazar apps list` names, for every app: matcher that
// matches nothing, the command that fixes it.
const retrust = "run the fix nazar apps list names for each app: matcher it shows as not trusted " +
	"(nazar trust --app <bundle-id>)"

// retrust is the step worded for the platform: an app id, not a bundle id,
// off macOS.
func (w vaultWords) retrust() string {
	if w.files {
		return strings.Replace(retrust, "<bundle-id>", "<app-id>", 1)
	}
	return retrust
}

// vaultProblems lists the vault items Nazar.app runs without in the order
// that fixes them when followed top to bottom (every item of another
// build, after an ad-hoc rebuild):
//
//  1. config/prompts: every login prompt writes it first (claimLogin), so
//     until it is deleted no gated command (config apply, trust, key
//     delete or create) can run.
//  2. state/trust, deleted only: approving a config records the pins of
//     its app: matchers in the trust store (configstage recordPins), which
//     refuses every write while its item is unreadable, so a config apply
//     before this step fails after the user approved it.
//  3. config/approved: deleted, then `nazar config apply` (which pins the
//     installed apps' teams again), then the matchers are trusted again
//     (`nazar trust --app` needs no config, but only now does `nazar apps list`
//     show what is left). When only state/trust is unreadable, its own
//     remedy carries the re-trust step.
//  4. the keys: `nazar ssh-key create` of an existing entry needs the
//     config in force, nothing staged (sshKeyRecreate), so after step 3.
//     Planted items are listed with the keys; deleting one depends on
//     nothing.
//  5. the secrets: `nazar secret add` needs the config in force
//     too; planted secret/ items as for keys.
//  6. the k8s CAs, then the aws ones, with the remedy `nazar k8s list`
//     and `nazar aws list` give: forget needs the config in force too.
//  7. state/helpers (THREAT-MODEL 5.14): deleted only; removing it depends
//     on nothing, and the agent writes it again by itself.
func (d *Daemon) vaultProblems() []control.VaultProblem {
	var out []control.VaultProblem
	w := d.vault
	if why := d.prompts.unreadableReason(); why != "" {
		out = append(out, control.VaultProblem{Item: PromptsVaultItem, Reason: w.unreadableReason(PromptsVaultItem, why),
			Effect: "no approval prompt can open (config changes, key creation and deletion, trust are refused) until it is fixed",
			Remedy: w.deleteItem(PromptsVaultItem)})
	}
	approvedWhy, trustWhy := d.stager.Unreadable(), d.trust.Unreadable()
	if trustWhy != "" {
		remedy := w.deleteItem(trust.VaultItem)
		if approvedWhy == "" {
			remedy += ", then " + w.retrust()
		}
		out = append(out, control.VaultProblem{Item: trust.VaultItem, Reason: w.unreadableReason(trust.VaultItem, trustWhy),
			Effect: "app: matchers match nothing, and no app can be trusted (nor can a config that pins an app be applied)",
			Remedy: remedy})
	}
	if approvedWhy != "" {
		remedy := w.deleteItem(configstage.ApprovedVaultItem) + ", then nazar config apply"
		if trustWhy != "" {
			remedy += ", then " + w.retrust()
		}
		out = append(out, control.VaultProblem{Item: configstage.ApprovedVaultItem, Reason: w.unreadableReason(configstage.ApprovedVaultItem, approvedWhy),
			Effect: "nazar runs on the built-in default config (every key blocked) and config.yaml waits for approval",
			Remedy: remedy})
	}
	for _, k := range []*itemKind{keyItem, secretItem, &k8sKind.item, &awsKind.item} {
		out = append(out, d.itemProblems(k)...)
	}
	if why := d.resolver.HelpersUnreadable(); why != "" {
		effect := "tabs that outlive their app's restart (iTerm2's, under its old iTermServer) are unknown after nazar-agent restarts, until they are reopened"
		if w.files {
			effect = "programs that outlive their app's restart are unknown after nazar-agent restarts, until they are started again"
		}
		out = append(out, control.VaultProblem{Item: caller.HelpersVaultItem, Reason: w.unreadableReason(caller.HelpersVaultItem, why),
			Effect: effect, Remedy: w.deleteItem(caller.HelpersVaultItem)})
	}
	return out
}

// itemProblems lists the unusable items of kind k, each with its reason,
// what it stops and its fix. An item under a name nazar can't make is
// listed, quoted for reading, so that it can be removed; nazar never uses
// it. A kind that can't be listed is logged and gives none.
func (d *Daemon) itemProblems(k *itemKind) []control.VaultProblem {
	items, err := k.list(d)
	if err != nil {
		d.o.Logf("%s: %v", k.logAs, err)
		return nil
	}
	var out []control.VaultProblem
	for _, i := range items {
		if !i.broken {
			continue
		}
		p := control.VaultProblem{Item: k.prefix + i.name, Reason: d.vault.reason(k, i.name, i.unreadable, i.problem),
			Effect: k.effect(i.name), Remedy: d.vault.fix(k, i.name, !i.unreadable)}
		if !k.valid(i.name) {
			p.Item, p.Effect = k.quote(p.Item), "none: nazar never uses it as a "+k.noun+"; it is listed so that it can be removed"
		}
		out = append(out, p)
	}
	return out
}
