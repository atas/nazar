package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/atas/nazar/core/atomicfile"
	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/aws"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/certs"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/display"
	"github.com/atas/nazar/core/k8s"
	"github.com/atas/nazar/core/platform"
)

// What the k8s contexts and the aws entries share (k8s design 7, aws design
// 8): each has a CA in the vault and an entry in config.yaml, set up on one
// login prompt by ca create and removed on one by forget. caKind says what
// differs between the two; k8sadmin.go and awsadmin.go keep the rest.

// caKind describes one kind of entry that has a CA.
type caKind struct {
	item  itemKind // its CA records in the vault
	cli   string   // "k8s", "aws": the command noun and the certificate file's prefix
	store func(*Daemon) *certs.Store
	// The store's sentinel errors.
	errNotFound, errBroken, errUnreadable error
	objKind                               string                         // the kind of its control.K8sCA
	entry                                 func(name string) config.Entry // its entry in config.yaml
	names                                 func(*config.Config) []string  // the configured entries
	remove                                func(data []byte, name string) ([]byte, error)

	noun    string // "context", "entry"
	called  string // how messages name one: "context", "aws entry"
	aCalled string // called with its article
	title   string // on the prompts: "Kubernetes context", "AWS entry"
	// Message fragments that differ.
	finish  string // after "run this again with --only-when-unlocked"
	outlive string // what a destroyed CA leaves valid
	noCA    string // what a missing CA means
	credOp  string // the audit operation of a credential request
	stdout  stdoutWords
}

var k8sKind = &caKind{
	item: itemKind{prefix: k8s.VaultPrefix, noun: "CA", valid: config.ValidK8sContextName, quote: strconv.QuoteToASCII,
		logAs: "k8s", list: func(d *Daemon) ([]vaultItem, error) { return caItems(d.k8sCA.List()) }, ownReason: true,
		checkRest: k8sCACheckRest,
		// ca create refuses a context set up already, so forget comes first; it
		// also drops the context's rules, which the user adds again.
		steps: func(name string) string {
			return fmt.Sprintf(", then nazar k8s forget %s (it removes the context's config entry, its rules and nazar's kubeconfig entries), then nazar k8s ca create %s, then add its certificate to the cluster's client CA bundle (nazar k8s ca show %s --microk8s), then add the context's rules again", name, name, name)
		},
		brokenFix: func(name string) string {
			return fmt.Sprintf("nazar k8s forget %s deletes it (and the context's config entry), then nazar k8s ca create %s; the cluster must then trust the new CA", name, name)
		},
		effect: func(name string) string { return "kubectl gets no credential for context " + name },
	},
	cli: "k8s", store: func(d *Daemon) *certs.Store { return d.k8sCA },
	errNotFound: k8s.ErrNotFound, errBroken: k8s.ErrBroken, errUnreadable: k8s.ErrUnreadable,
	objKind: control.KindK8sCA, entry: config.K8sEntry, names: (*config.Config).K8sNames, remove: config.RemoveK8sContext,
	noun: "context", called: "context", aCalled: "a context", title: "Kubernetes context",
	finish:  " to finish its setup",
	outlive: "Certificates it minted", noCA: "so kubectl gets nothing for it",
	credOp: opK8sCredential,
	stdout: stdoutWords{refused: errStdout, cantCheck: "this system can't check where the plugin's output goes",
		logf: "k8s credential: the plugin's output can't be checked: %v", unknown: "can't tell who reads the plugin's output; try again"},
}

var awsKind = &caKind{
	item: itemKind{prefix: aws.VaultPrefix, noun: "CA", valid: config.ValidAWSName, quote: display.Quote,
		logAs: "aws", list: func(d *Daemon) ([]vaultItem, error) { return caItems(d.awsCA.List()) }, ownReason: true,
		checkRest: awsCACheckRest,
		steps: func(name string) string {
			return fmt.Sprintf(", then nazar aws forget %s, then nazar aws ca create %s, then give the trust anchor its certificate (nazar aws ca show %s)", name, name, name)
		},
		brokenFix: func(name string) string {
			return fmt.Sprintf("nazar aws forget %s deletes it (and the entry's config), then nazar aws ca create %s; the trust anchor must then hold the new CA", name, name)
		},
		effect: func(name string) string { return "the AWS CLI and SDKs get no credential for aws entry " + name },
	},
	cli: "aws", store: func(d *Daemon) *certs.Store { return d.awsCA },
	errNotFound: aws.ErrNotFound, errBroken: aws.ErrBroken, errUnreadable: aws.ErrUnreadable,
	objKind: control.KindAWSCA, entry: config.AWSRef, names: (*config.Config).AWSNames, remove: config.RemoveAWSEntry,
	noun: "entry", called: "aws entry", aCalled: "an aws entry", title: "AWS entry",
	outlive: "Sessions it gave", noCA: "so it gets no credential",
	credOp: opAWSCredential,
	stdout: stdoutWords{refused: errAWSStdout, cantCheck: "this system can't check where the credential's output goes",
		logf: "aws credential: the output can't be checked: %v", unknown: "can't tell who reads the credential's output; try again", through: true},
}

// caFile is where an entry's CA certificate is written for the steps on
// the other side (the cluster, AWS); nazar never reads it back.
func (d *Daemon) caFile(k *caKind, name string) string {
	return filepath.Join(d.o.PubKeyDir, k.cli+"-ca-"+name+".crt")
}

func (d *Daemon) caObj(k *caKind, ca *certs.CA) control.K8sCA {
	i := ca.Info()
	return control.K8sCA{TypeMeta: control.Meta(k.objKind), Name: ca.Name, Fingerprint: i.Fingerprint,
		Created: i.Created, NotAfter: i.NotAfter, CertFile: d.caFile(k, ca.Name), WhileLocked: ca.Access == platform.AccessAfterFirstUnlock}
}

// writePublic writes a public file: a fresh temp file renamed over path, so
// a link planted at path is replaced, never written through.
func writePublic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, data, 0o644)
}

// caProblem turns a CA store error into a refusal with the spec 9 remedy.
func (d *Daemon) caProblem(k *caKind, name string, err error) error {
	switch {
	case errors.Is(err, k.errNotFound):
		return control.NewProblem(control.CodeError, "%s has no CA; nazar %s ca create %s makes one", name, k.cli, name)
	case errors.Is(err, k.errBroken):
		return control.NewProblem(control.CodeError, "the CA record of %s reads but can't be used; nothing was changed. To fix it: %s", name, d.vault.fix(&k.item, name, true))
	case errors.Is(err, k.errUnreadable):
		return control.NewProblem(control.CodeError, "the CA of %s can't be used by this nazar-agent: %s; nothing was changed. To fix it: %s", name, d.vault.caUnreadable(), d.vault.remedy(&k.item, name))
	}
	return err
}

// listedError is the store error a listed record stands for.
func (k *caKind) listedError(i certs.CAInfo) error {
	if i.Unreadable {
		return k.errUnreadable
	}
	return k.errBroken
}

// findCA looks for a CA of name among the records, ignoring letter case as
// the store does: a record that can't be used, or one whose name differs
// only in case, is a refusal. access is the found CA's.
func (d *Daemon) findCA(k *caKind, name string) (found bool, access platform.Access, err error) {
	list, err := k.store(d).List()
	if err != nil {
		return false, 0, err
	}
	access = platform.AccessWhenUnlocked
	for _, i := range list {
		if !strings.EqualFold(i.Name, name) {
			continue
		}
		if i.Broken {
			return false, 0, d.caProblem(k, i.Name, k.listedError(i))
		}
		if i.Name != name {
			return false, 0, control.NewProblem(control.CodeError, "%s already has a CA, and names must differ in more than letter case", i.Name)
		}
		found, access = true, i.Access
	}
	return found, access, nil
}

// caSetup is what ca create asks createCA to make.
type caSetup struct {
	name   string
	access platform.Access
	// same reports whether c already configures the entry as asked (a run
	// whose later step failed).
	same func(c *config.Config) bool
	// add writes the entry into config.yaml, with rule when there is one.
	add func(data []byte, rule *config.RuleSpec) ([]byte, error)
	// lines is the prompt: its own lines around diff, the change's.
	lines func(rule *config.RuleSpec, diff []string) []string
	// reply is the object ca create answers with.
	reply func() any
}

// createCA sets an entry up: its CA in the vault and its certificate
// file, and its config entry (its own gate block and one login rule for
// the terminal app it was typed in, as for a key), all on one login prompt
// that shows each. Refused before any prompt: a CA or a config entry of
// that name already (one set up as asked, with a CA of the access asked
// for, is answered at once instead: the access is fixed for the CA's life,
// so another is refused, never ignored), unapproved changes. After the
// prompt config.yaml is re-read and nothing is made if it changed; a step
// that fails undoes the ones before it.
func (d *Daemon) createCA(k *caKind, s caSetup, peer *caller.Chain, out control.Emitter) error {
	name, target := s.name, k.entry(s.name).Target()
	g := gatedOp{d: d, op: "set up " + k.called, refusal: "not set up", target: target, peer: peer}
	data, active, err := d.currentFile()
	if err != nil {
		return err
	}
	switch done, err := d.caSetUp(k, s, data, active); {
	case err != nil:
		return err
	case done:
		return out.Emit(s.reply())
	}
	rule := ruleForPeer(peer, defaultRule)
	newData, err := s.add(data, rule)
	if err != nil {
		return err
	}
	pv, err := d.stager.Preview(newData)
	if err != nil {
		return err
	}
	cl, reason, err := g.ask(platform.Prompt{
		Title:  fmt.Sprintf("Set up %s %q?", k.title, name),
		Lines:  s.lines(rule, pv.Diff.PromptLines()),
		Reason: fmt.Sprintf("set up the %s %q", k.title, name),
	})
	if err != nil {
		return err
	}
	defer cl.close() // any return before cl.end(true) is an approval that applied nothing
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()
	if err := g.recheck(cl, data, "made", "nothing was made; run `nazar "+k.cli+" ca create` again", reason); err != nil {
		return err
	}
	d.cache.RevokeTarget(target, k.called+" set up")
	if err := d.makeCA(g, k, s, configPreview{data: newData, pending: pv}, data); err != nil {
		return err
	}
	cl.end(true)
	return out.Emit(s.reply())
}

// caSetUp is createCA's refusals before any prompt, for the approved
// config.yaml data that parses to active: a CA or a config entry of that
// name already, a name that differs from an entry's only in letter case,
// unapproved changes. done says the entry is set up already as asked (a
// run whose later step failed): nothing is loosened, nothing asked.
func (d *Daemon) caSetUp(k *caKind, s caSetup, data []byte, active *config.Config) (done bool, err error) {
	name := s.name
	hasCA, caAccess, err := d.findCA(k, name)
	if err != nil {
		return false, err
	}
	configured := slices.Contains(k.names(active), name)
	switch {
	case hasCA && configured && s.same(active) && caAccess == s.access:
		return true, nil
	case hasCA && configured && s.same(active):
		// Set up already, but its CA has the other access, which is fixed
		// for the CA's life: refused, never answered with a CA that is
		// not what was asked for.
		if caAccess == platform.AccessWhenUnlocked {
			return false, control.NewProblem(control.CodeError, "%s is set up already, and its CA signs only while %s is unlocked, for the CA's life: run this again with --only-when-unlocked%s, or nazar %s forget %s, then nazar %s ca create %s, for a new CA", name, d.traits.Machine, k.finish, k.cli, name, k.cli, name)
		}
		return false, control.NewProblem(control.CodeError, "%s is set up already, and its CA signs while %s is locked too, for the CA's life: run this again without --only-when-unlocked%s, or nazar %s forget %s, then nazar %s ca create %s --only-when-unlocked, for a new CA", name, d.traits.Machine, k.finish, k.cli, name, k.cli, name)
	case hasCA || configured:
		return false, control.NewProblem(control.CodeError, "%s is set up already (a CA or %s in config.yaml); nazar %s list shows it, nazar %s forget %s removes it", name, k.entry(name), k.cli, k.cli, name)
	}
	for _, n := range k.names(active) {
		if strings.EqualFold(n, name) {
			return false, control.NewProblem(control.CodeError, "config.yaml has %s %s, and names must differ in more than letter case", k.aCalled, n)
		}
	}
	return false, d.unapproved(data, active, nil)
}

// makeCA makes the approved entry: its CA in the vault, its certificate
// file and its config entry p (config.yaml held data before). Each step
// that fails undoes the ones before it, and is logged as g's. The caller
// holds reloadMu.
func (d *Daemon) makeCA(g gatedOp, k *caKind, s caSetup, p configPreview, data []byte) error {
	name, store := s.name, k.store(d)
	var undo []func()
	failed := func(what string, err error) error {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
		g.failed(what+"; nothing kept", err)
		return fmt.Errorf("%s; nothing was kept: %w", what, err)
	}
	ca, err := store.Create(name, s.access)
	if err != nil {
		g.failed("the CA could not be made", err)
		return d.caProblem(k, name, err)
	}
	undo = append(undo, func() {
		if err := store.Delete(name); err != nil {
			d.o.Logf("%s: undoing the CA of %s: %v", k.cli, name, err)
		}
		_ = os.Remove(d.caFile(k, name))
	})
	if err := writePublic(d.caFile(k, name), ca.CertPEM()); err != nil {
		return failed("the certificate file could not be written", err)
	}
	switch written, err := d.commitConfig(p.data, p.pending); {
	case err != nil && !written:
		return failed("config.yaml could not be updated", err)
	case err != nil:
		if werr := d.writeConfig(data); werr != nil {
			d.o.Logf("%s: restoring config.yaml: %v", k.cli, werr)
		}
		return failed("the new config.yaml could not be applied", err)
	}
	return nil
}

// showCA returns a CA with its certificate, read from the Vault record,
// never from the file.
func (d *Daemon) showCA(k *caKind, name string, out control.Emitter) error {
	ca, err := k.store(d).Get(name)
	if err != nil {
		return d.caProblem(k, name, err)
	}
	o := d.caObj(k, ca)
	o.CertPEM = string(ca.CertPEM())
	return out.Emit(o)
}

// caStatus is an entry's CA as stored, for a listing: the CA when it
// reads (and its certificate), the state of the entry, and what fixes a
// state that is not ok.
type caStatus struct {
	ca     *control.K8sCA
	pem    string
	state  string
	broken bool
	reason string
	remedy string
}

// caStatus describes the CA of entry name, configured or not.
func (d *Daemon) caStatus(k *caKind, name string, configured bool) caStatus {
	again := fmt.Sprintf("nazar %s forget %s, then nazar %s ca create %s", k.cli, name, k.cli, name)
	ca, err := k.store(d).Get(name)
	switch {
	case err == nil && configured:
		co := d.caObj(k, ca)
		return caStatus{ca: &co, pem: string(ca.CertPEM()), state: control.CAStateOK}
	case err == nil:
		co := d.caObj(k, ca)
		return caStatus{ca: &co, pem: string(ca.CertPEM()), state: control.CAStateNoEntry, remedy: again}
	case errors.Is(err, k.errNotFound) && configured:
		return caStatus{state: control.CAStateNoCA, remedy: again}
	case errors.Is(err, k.errNotFound):
		return caStatus{state: control.CAStateAbsent}
	}
	return caStatus{state: control.CAStateCAUnusable, broken: true, reason: err.Error(), remedy: d.vault.fix(&k.item, name, errors.Is(err, k.errBroken))}
}

// reply is the CA for a reply; ca create's (setup) carries the certificate,
// which the CLI prints the steps on the other side with.
func (st caStatus) reply(setup bool) *control.K8sCA {
	if setup && st.ca != nil {
		st.ca.CertPEM = st.pem
	}
	return st.ca
}

// caNames lists every entry c configures and every CA record, sorted.
func (d *Daemon) caNames(k *caKind, c *config.Config) ([]string, error) {
	list, err := k.store(d).List()
	if err != nil {
		return nil, err
	}
	names := k.names(c)
	for _, i := range list {
		if !slices.Contains(names, i.Name) {
			names = append(names, i.Name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// forgetCA deletes an entry's CA (its key and Vault item), its .crt file
// and its config entry, and drops its remembered approvals, behind one
// login prompt. An unknown name, an unreadable CA (spec 9: never deleted by
// the agent) and unapproved changes in config.yaml are refused before any
// prompt; a config.yaml changed while the prompt was open changes nothing.
// Removing the entry tightens. last is the prompt's line about the files
// nazar-agent does not touch; reply is the answer once all is gone.
func (d *Daemon) forgetCA(k *caKind, name, last string, reply func() any, peer *caller.Chain, out control.Emitter) error {
	target := k.entry(name).Target()
	g := gatedOp{d: d, op: "forget " + k.called, refusal: "not forgotten", target: target, peer: peer}
	data, newData, configured, hasCA, err := d.forgetPlan(k, name)
	if err != nil {
		return err
	}
	cl, reason, err := g.ask(platform.Prompt{
		Title:  fmt.Sprintf("Forget %s %q?", k.title, name),
		Lines:  append(d.forgetLines(k, name, configured, hasCA), last),
		Reason: fmt.Sprintf("forget the %s %q", k.title, name),
	})
	if err != nil {
		return err
	}
	defer cl.close() // any return before cl.end(true) is an approval that applied nothing
	g.approved(reason)
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()
	if configured {
		if same, err := d.unchangedSince(data); err != nil || !same {
			cl.end(false)
			g.log(audit.Error, "approved, but config.yaml changed while the prompt was open; nothing changed")
			return control.NewProblem(control.CodeStaged, "config.yaml changed while the prompt was open; run `nazar %s forget %s` again", k.cli, name)
		}
	}
	d.cache.RevokeTarget(target, k.called+" forgotten")
	if hasCA {
		if err := d.deleteCA(g, k, name); err != nil {
			return err
		}
	}
	if configured {
		if err := d.dropEntry(g, newData); err != nil {
			return err
		}
	}
	cl.end(true)
	return out.Emit(reply())
}

// forgetPlan is forgetCA's refusals before any prompt and what there is to
// forget: configured says config.yaml (data) has the entry, and newData is
// the file without it; hasCA says the vault has its CA, a broken one too.
func (d *Daemon) forgetPlan(k *caKind, name string) (data, newData []byte, configured, hasCA bool, err error) {
	data, active, err := d.currentFile()
	if err != nil {
		return nil, nil, false, false, err
	}
	configured = slices.Contains(k.names(active), name)
	_, caErr := k.store(d).Get(name)
	hasCA = caErr == nil || errors.Is(caErr, k.errBroken)
	switch {
	case errors.Is(caErr, k.errUnreadable):
		return nil, nil, false, false, d.caProblem(k, name, caErr)
	case !configured && !hasCA:
		return nil, nil, false, false, control.NewProblem(control.CodeError, "no %s %s or CA named %s", k.cli, k.noun, name)
	}
	if configured {
		if err := d.unapproved(data, active, nil); err != nil {
			return nil, nil, false, false, err
		}
		if newData, err = k.remove(data, name); err != nil {
			return nil, nil, false, false, err
		}
	}
	return data, newData, configured, hasCA, nil
}

// forgetLines are the forget prompt's lines for what goes: the CA, the
// config entry, or both.
func (d *Daemon) forgetLines(k *caKind, name string, configured, hasCA bool) []string {
	var lines []string
	if hasCA {
		lines = append(lines, d.deleted("The CA is destroyed in "+d.traits.Chip+"; this can't be undone.", "CA")+" "+k.outlive+" stay valid until they end.")
	}
	if configured {
		lines = append(lines, "config.yaml loses "+k.entry(name).String()+".")
	}
	return lines
}

// deleteCA deletes the CA of name from the vault, and then its certificate
// file. A CA that could not be deleted is audited as g's.
func (d *Daemon) deleteCA(g gatedOp, k *caKind, name string) error {
	if err := k.store(d).Delete(name); err != nil {
		g.failed("the CA could not be deleted", err)
		return d.caProblem(k, name, err)
	}
	if err := os.Remove(d.caFile(k, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		d.o.Logf("%s: removing %s: %v", k.cli, d.caFile(k, name), err)
	}
	return nil
}

// dropEntry writes newData, config.yaml without the forgotten entry, and
// puts it in force. The preview is made after the write. Either failure is
// audited as g's. The caller holds reloadMu.
func (d *Daemon) dropEntry(g gatedOp, newData []byte) error {
	if err := d.writeConfig(newData); err != nil {
		g.log(audit.Error, "the CA is gone, but config.yaml could not be updated: "+err.Error())
		return err
	}
	pv, err := d.stager.Preview(newData)
	if err == nil {
		err = d.applyWritten(newData, pv)
	}
	if err != nil {
		g.log(audit.Error, "the CA is gone, but the new config.yaml could not be applied: "+err.Error())
		return err
	}
	return nil
}

// caAdvice warns about every entry c configures that has no CA.
func (d *Daemon) caAdvice(k *caKind, c *config.Config) []control.ConfigProblem {
	if c == nil {
		return nil
	}
	var out []control.ConfigProblem
	for _, name := range k.names(c) {
		if _, err := k.store(d).Get(name); errors.Is(err, k.errNotFound) {
			out = append(out, warning(k.entry(name).String(),
				fmt.Sprintf("%s %s has no CA, %s; run `nazar %s forget %s`, then `nazar %s ca create %s`", k.called, name, k.noCA, k.cli, name, k.cli, name)))
		}
	}
	return out
}
