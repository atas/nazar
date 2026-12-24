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
	"github.com/atas/nazar/core/k8s"
	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/platform"
)

// What the k8s contexts and the aws entries share (k8s design 7, aws design
// 8): each has a CA in the vault and an entry in config.yaml, set up on one
// login prompt by ca create and removed on one by forget. caKind says what
// differs between the two; k8sadmin.go and awsadmin.go keep the rest.

// caKind describes one kind of entry that has a CA.
type caKind struct {
	item  itemKind // its CA records in the vault
	cli   string   // "k8s", "aws": the command noun, the audit target's prefix and the certificate file's
	store func(*Daemon) *certs.Store
	// The store's sentinel errors.
	errNotFound, errBroken, errUnreadable error
	objKind                               string                         // the kind of its control.K8sCA
	entry                                 func(name string) config.Entry // its entry in config.yaml
	names                                 func(*config.Config) []string  // the configured entries
	remove                                func(data []byte, name string) ([]byte, error)
	display                               func(string) string // a name from a request, for a message

	noun    string // "context", "entry"
	called  string // how messages name one: "context", "aws entry"
	aCalled string // called with its article
	title   string // on the prompts: "Kubernetes context", "AWS entry"
	// Message fragments that differ.
	finish  string // after "run this again with --only-when-unlocked"
	fixAlso string // what forget deletes with a broken record
	fixThen string // what must follow a new CA
	outlive string // what a destroyed CA leaves valid
	noCA    string // what a missing CA means
	credOp  string // the audit operation of a credential request
	stdout  stdoutWords
}

var k8sKind = &caKind{
	item: itemKind{prefix: k8s.VaultPrefix, noun: "CA", valid: config.ValidK8sContextName, checkRest: k8sCACheckRest,
		// ca create refuses a context set up already, so forget comes first; it
		// also drops the context's rules, which the user adds again.
		steps: func(name string) string {
			return fmt.Sprintf(", then nazar k8s forget %s (it removes the context's config entry, its rules and nazar's kubeconfig entries), then nazar k8s ca create %s, then add its certificate to the cluster's client CA bundle (nazar k8s ca show %s --microk8s), then add the context's rules again", name, name, name)
		},
		effect: func(name string) string { return "kubectl gets no credential for context " + name },
		quote:  strconv.QuoteToASCII,
	},
	cli: "k8s", store: func(d *Daemon) *certs.Store { return d.k8sCA },
	errNotFound: k8s.ErrNotFound, errBroken: k8s.ErrBroken, errUnreadable: k8s.ErrUnreadable,
	objKind: control.KindK8sCA, entry: config.K8sEntry, names: (*config.Config).K8sNames, remove: config.RemoveK8sContext,
	display: cluster.Display,
	noun:    "context", called: "context", aCalled: "a context", title: "Kubernetes context",
	finish: " to finish its setup", fixAlso: "the context's config entry", fixThen: "the cluster must then trust the new CA",
	outlive: "Certificates it minted", noCA: "so kubectl gets nothing for it",
	credOp: opK8sCredential,
	stdout: stdoutWords{refused: errStdout, cantCheck: "this system can't check where the plugin's output goes",
		logf: "k8s credential: the plugin's output can't be checked: %v", unknown: "can't tell who reads the plugin's output; try again"},
}

var awsKind = &caKind{
	item: itemKind{prefix: aws.VaultPrefix, noun: "CA", valid: config.ValidAWSName, checkRest: awsCACheckRest,
		steps: func(name string) string {
			return fmt.Sprintf(", then nazar aws forget %s, then nazar aws ca create %s, then give the trust anchor its certificate (nazar aws ca show %s)", name, name, name)
		},
		effect: func(name string) string { return "the AWS CLI and SDKs get no credential for aws entry " + name },
		quote:  awsDisplay,
	},
	cli: "aws", store: func(d *Daemon) *certs.Store { return d.awsCA },
	errNotFound: aws.ErrNotFound, errBroken: aws.ErrBroken, errUnreadable: aws.ErrUnreadable,
	objKind: control.KindAWSCA, entry: config.AWSRef, names: (*config.Config).AWSNames, remove: config.RemoveAWSEntry,
	display: awsDisplay,
	noun:    "entry", called: "aws entry", aCalled: "an aws entry", title: "AWS entry",
	fixAlso: "the entry's config", fixThen: "the trust anchor must then hold the new CA",
	outlive: "Sessions it gave", noCA: "so it gets no credential",
	credOp: opAWSCredential,
	stdout: stdoutWords{refused: errAWSStdout, cantCheck: "this system can't check where the credential's output goes",
		logf: "aws credential: the output can't be checked: %v", unknown: "can't tell who reads the credential's output; try again", through: true},
}

// target is the audit target of entry name.
func (k *caKind) target(name string) string { return k.cli + ":" + name }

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

// caFix is the fix for a CA store error: a record that reads but can't be
// used (broken) is nazar's to delete, so forget removes it; one the vault
// refuses gets the spec 9 remedy.
func (w vaultWords) caFix(k *caKind, name string, broken bool) string {
	if broken && k.item.valid(name) {
		return fmt.Sprintf("nazar %s forget %s deletes it (and %s), then nazar %s ca create %s; %s", k.cli, name, k.fixAlso, k.cli, name, k.fixThen)
	}
	return w.remedy(&k.item, name)
}

// caProblem turns a CA store error into a refusal with the spec 9 remedy.
func (d *Daemon) caProblem(k *caKind, name string, err error) error {
	switch {
	case errors.Is(err, k.errNotFound):
		return control.NewProblem(control.CodeError, "%s has no CA; nazar %s ca create %s makes one", name, k.cli, name)
	case errors.Is(err, k.errBroken):
		return control.NewProblem(control.CodeError, "the CA record of %s reads but can't be used; nothing was changed. To fix it: %s", name, d.vault.caFix(k, name, true))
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
	name, target, store := s.name, k.target(s.name), k.store(d)
	op := "set up " + k.called
	data, active, err := d.currentFile()
	if err != nil {
		return err
	}
	hasCA, caAccess, err := d.findCA(k, name)
	if err != nil {
		return err
	}
	configured := slices.Contains(k.names(active), name)
	switch {
	case hasCA && configured && s.same(active) && caAccess == s.access:
		// Set up already, as asked (a run whose later step failed): nothing
		// is loosened, nothing asked.
		return out.Emit(s.reply())
	case hasCA && configured && s.same(active):
		// Set up already, but its CA has the other access, which is fixed
		// for the CA's life: refused, never answered with a CA that is
		// not what was asked for.
		if caAccess == platform.AccessWhenUnlocked {
			return control.NewProblem(control.CodeError, "%s is set up already, and its CA signs only while %s is unlocked, for the CA's life: run this again with --only-when-unlocked%s, or nazar %s forget %s, then nazar %s ca create %s, for a new CA", name, d.traits.Machine, k.finish, k.cli, name, k.cli, name)
		}
		return control.NewProblem(control.CodeError, "%s is set up already, and its CA signs while %s is locked too, for the CA's life: run this again without --only-when-unlocked%s, or nazar %s forget %s, then nazar %s ca create %s --only-when-unlocked, for a new CA", name, d.traits.Machine, k.finish, k.cli, name, k.cli, name)
	case hasCA || configured:
		return control.NewProblem(control.CodeError, "%s is set up already (a CA or %s in config.yaml); nazar %s list shows it, nazar %s forget %s removes it", name, k.entry(name), k.cli, k.cli, name)
	}
	for _, n := range k.names(active) {
		if strings.EqualFold(n, name) {
			return control.NewProblem(control.CodeError, "config.yaml has %s %s, and names must differ in more than letter case", k.aCalled, n)
		}
	}
	if err := d.unapproved(data, active, nil); err != nil {
		return err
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
	cl, reason, err := d.askLogin(op, "not set up", target, platform.Prompt{
		Title:  fmt.Sprintf("Set up %s %q?", k.title, name),
		Lines:  s.lines(rule, pv.Diff.PromptLines()),
		Reason: fmt.Sprintf("set up the %s %q", k.title, name),
	}, peer)
	if err != nil {
		return err
	}
	defer cl.close() // any return before cl.end(true) is an approval that applied nothing
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()
	switch same, err := d.unchangedSince(data); {
	case err != nil:
		d.logOp(target, audit.Error, op+": approved, but config.yaml could not be re-read after the prompt; nothing made: "+err.Error(), peer)
		return err
	case !same:
		cl.end(false)
		d.logOp(target, audit.Error, op+": approved, but config.yaml changed while the prompt was open; nothing made", peer)
		return control.NewProblem(control.CodeStaged, "config.yaml changed while the prompt was open; nothing was made; run `nazar %s ca create` again", k.cli)
	}
	d.logOp(target, audit.Approved, op+": "+reason, peer)
	d.cache.RevokeTarget(target, k.called+" set up")
	// Each step that fails undoes the ones before it: nothing half made.
	var undo []func()
	failed := func(what string, err error) error {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
		d.logOp(target, audit.Error, op+": approved, but "+what+"; nothing kept: "+err.Error(), peer)
		return fmt.Errorf("%s; nothing was kept: %w", what, err)
	}
	ca, err := store.Create(name, s.access)
	if err != nil {
		d.logOp(target, audit.Error, op+": approved, but the CA could not be made: "+err.Error(), peer)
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
	switch written, err := d.commitConfig(newData, pv); {
	case err != nil && !written:
		return failed("config.yaml could not be updated", err)
	case err != nil:
		if werr := d.writeConfig(data); werr != nil {
			d.o.Logf("%s: restoring config.yaml: %v", k.cli, werr)
		}
		return failed("the new config.yaml could not be applied", err)
	}
	cl.end(true)
	return out.Emit(s.reply())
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
// reads, the state of the entry, and what fixes a state that is not ok.
type caStatus struct {
	ca     *control.K8sCA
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
		return caStatus{ca: &co, state: control.K8sStateOK}
	case err == nil:
		co := d.caObj(k, ca)
		return caStatus{ca: &co, state: control.K8sStateNoEntry, remedy: again}
	case errors.Is(err, k.errNotFound) && configured:
		return caStatus{state: control.K8sStateNoCA, remedy: again}
	case errors.Is(err, k.errNotFound):
		return caStatus{state: control.K8sStateAbsent}
	}
	return caStatus{state: control.K8sStateCAUnusable, broken: true, reason: err.Error(), remedy: d.vault.caFix(k, name, errors.Is(err, k.errBroken))}
}

// certPEM is the certificate of the CA of name, or "" when it can't be
// read.
func (d *Daemon) certPEM(k *caKind, name string) string {
	ca, err := k.store(d).Get(name)
	if err != nil {
		return ""
	}
	return string(ca.CertPEM())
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
	target, store := k.target(name), k.store(d)
	op := "forget " + k.called
	data, active, err := d.currentFile()
	if err != nil {
		return err
	}
	configured := slices.Contains(k.names(active), name)
	_, caErr := store.Get(name)
	hasCA := caErr == nil || errors.Is(caErr, k.errBroken)
	switch {
	case errors.Is(caErr, k.errUnreadable):
		return d.caProblem(k, name, caErr)
	case !configured && !hasCA:
		return control.NewProblem(control.CodeError, "no %s %s or CA named %s", k.cli, k.noun, name)
	}
	var newData []byte
	if configured {
		if err := d.unapproved(data, active, nil); err != nil {
			return err
		}
		if newData, err = k.remove(data, name); err != nil {
			return err
		}
	}
	var lines []string
	if hasCA {
		lines = append(lines, d.deleted("The CA is destroyed in "+d.traits.Chip+"; this can't be undone.", "CA")+" "+k.outlive+" stay valid until they end.")
	}
	if configured {
		lines = append(lines, "config.yaml loses "+k.entry(name).String()+".")
	}
	cl, reason, err := d.askLogin(op, "not forgotten", target, platform.Prompt{
		Title:  fmt.Sprintf("Forget %s %q?", k.title, name),
		Lines:  append(lines, last),
		Reason: fmt.Sprintf("forget the %s %q", k.title, name),
	}, peer)
	if err != nil {
		return err
	}
	defer cl.close() // any return before cl.end(true) is an approval that applied nothing
	d.logOp(target, audit.Approved, op+": "+reason, peer)
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()
	if configured {
		if same, err := d.unchangedSince(data); err != nil || !same {
			cl.end(false)
			d.logOp(target, audit.Error, op+": approved, but config.yaml changed while the prompt was open; nothing changed", peer)
			return control.NewProblem(control.CodeStaged, "config.yaml changed while the prompt was open; run `nazar %s forget %s` again", k.cli, name)
		}
	}
	d.cache.RevokeTarget(target, k.called+" forgotten")
	if hasCA {
		if err := store.Delete(name); err != nil {
			d.logOp(target, audit.Error, op+": approved, but the CA could not be deleted: "+err.Error(), peer)
			return d.caProblem(k, name, err)
		}
		if err := os.Remove(d.caFile(k, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			d.o.Logf("%s: removing %s: %v", k.cli, d.caFile(k, name), err)
		}
	}
	if configured {
		if err := d.writeConfig(newData); err != nil {
			d.logOp(target, audit.Error, op+": the CA is gone, but config.yaml could not be updated: "+err.Error(), peer)
			return err
		}
		pv, err := d.stager.Preview(newData)
		if err == nil {
			err = d.applyWritten(newData, pv)
		}
		if err != nil {
			d.logOp(target, audit.Error, op+": the CA is gone, but the new config.yaml could not be applied: "+err.Error(), peer)
			return err
		}
	}
	cl.end(true)
	return out.Emit(reply())
}

// caAdvice warns about every entry c configures that has no CA.
func (d *Daemon) caAdvice(k *caKind, c *config.Config) []control.ConfigProblem {
	if c == nil {
		return nil
	}
	var out []control.ConfigProblem
	for _, name := range k.names(c) {
		if _, err := k.store(d).Get(name); errors.Is(err, k.errNotFound) {
			out = append(out, control.ConfigProblem{Severity: string(config.SevWarning), Path: k.entry(name).String(),
				Message: fmt.Sprintf("%s %s has no CA, %s; run `nazar %s forget %s`, then `nazar %s ca create %s`", k.called, name, k.noCA, k.cli, name, k.cli, name)})
		}
	}
	return out
}

// caProblems lists the unusable CA items for nazar status, with the reason
// the store gives and the remedy its list command gives each.
func (d *Daemon) caProblems(k *caKind) []control.VaultProblem {
	list, err := k.store(d).List()
	if err != nil {
		d.o.Logf("%s: %v", k.cli, err)
		return nil
	}
	var out []control.VaultProblem
	for _, i := range list {
		if !i.Broken {
			continue
		}
		p := control.VaultProblem{Item: k.item.prefix + i.Name, Reason: i.Problem,
			Effect: k.item.effect(i.Name), Remedy: d.vault.caFix(k, i.Name, !i.Unreadable)}
		if !k.item.valid(i.Name) {
			p.Item, p.Effect = k.item.quote(p.Item), "none: nazar never uses it as a CA; it is listed so that it can be removed"
		}
		out = append(out, p)
	}
	return out
}
