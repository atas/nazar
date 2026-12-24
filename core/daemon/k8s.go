package daemon

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/broker"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/display"
	"github.com/atas/nazar/core/k8s"
	"github.com/atas/nazar/core/platform"
)

// The k8s commands (k8s design 7, Milestone 12). k8s.credential is the
// exec plugin's request: a value command, so Serve has checked its peer is
// the genuine nazar CLI (check 0) before it gets here.

// refuseCredentialNotCLI refuses a credential request of kind k (k8s.credential,
// aws.credential) from a peer that is not the genuine nazar CLI: one
// blocked audit line with the caller's chain, no prompt, nothing minted
// (k8s design 2.0).
func (d *Daemon) refuseCredentialNotCLI(k *caKind, req control.Request, peer *caller.Chain) error {
	name := req.Args["name"]
	if !k.item.valid(name) {
		name = "(invalid name)"
	}
	d.broker.Refuse(broker.Request{Entry: k.entry(name), Chain: peer, Operation: k.credOp}, errNotCLI)
	return control.NewProblem(control.CodeRefused, errNotCLI)
}

// usableCA checks, before the broker, that entry name has a CA that can
// sign, for the credential request op names in the audit log. A missing CA
// is refused, with makes (the commands that make one); one that can't be
// used is an error with its fix.
func (d *Daemon) usableCA(k *caKind, name, makes string, peer *caller.Chain) error {
	target := k.entry(name).Target()
	switch _, err := k.store(d).Get(name); {
	case errors.Is(err, k.errNotFound):
		d.logOp(target, audit.Blocked, k.credOp+": the "+k.noun+" has no CA", peer)
		return control.NewProblem(control.CodeRefused, "refused: %s has no CA; %s makes one", name, makes)
	case err != nil:
		d.logOp(target, audit.Error, k.credOp+": the "+k.noun+"'s CA is unusable: "+err.Error(), peer)
		return control.NewProblem(control.CodeError, "the CA of %s can't be used by this nazar-agent; fix: %s", name, d.vault.fix(&k.item, name, errors.Is(err, k.errBroken)))
	}
	return nil
}

// sameFallback reports whether entry falls to the same policy under
// current as under asked, the config a request was checked and shown
// against: half of the test, at mint time, that nothing changed while the
// request waited.
func sameFallback(entry config.Entry, asked, current *config.Config) bool {
	return current.EntryPolicy(entry).Fallback == asked.EntryPolicy(entry).Fallback
}

// refuseStdout is the check of where a credential's reply goes, before any
// prompt and whatever approval is cached; the request's Do checks again.
// It is nil for output that goes to chain[1] alone, and for a chain
// without one, which check 1 refuses (fullCaller). A refusal is audited
// through the broker as req, blocked, and is exit 3.
func (d *Daemon) refuseStdout(k *caKind, req broker.Request) error {
	if !fullCaller(req.Chain) {
		return nil
	}
	reason := d.stdoutRefusal(k, req.Chain)
	if reason == "" {
		return nil
	}
	d.broker.Refuse(req, reason)
	return control.NewProblem(control.CodeRefused, "refused: %s", reason)
}

// fullCaller reports whether peer has a chain[1] nazar knows in full: the
// program that ran the CLI and reads its output. A chain without one is
// check 1's to refuse, with its reason and the block warning (k8s design
// 2.1), so the stdout check before the broker is skipped for it.
func fullCaller(peer *caller.Chain) bool {
	c := peer.Procs
	return len(c) >= 2 && !c[1].Ref.IsPIDOnly() && !c[1].Ref.IsZero()
}

// opK8sCredential is the audit operation of a credential request.
const opK8sCredential = "k8s credential"

// k8sCACheckRest closes the check that opens the remedy for a k8s-ca/<name>
// item (spec 9), as keyCheckFirst does for a key: the check that loses
// nothing comes first.
const k8sCACheckRest = "and run nazar k8s list again (deleting the item destroys the CA for good, and the cluster must then trust a new one); if the CA is still unreadable: "

// k8sCredential mints a credential for context name (k8s design 1.2, 6.1).
// Before the broker: a valid, configured name and parseable exec info
// (else usage: the plugin's exit 2) and a usable CA (else refused, with
// the fix). The broker runs checks 1 to 3 and the gate. At mint time the
// context is read again from the config in force and check 2 is run
// against it again, so a context removed or re-pointed while the prompt was
// open mints nothing, and what is minted is what the config says then.
func (d *Daemon) k8sCredential(args map[string]string, peer *caller.Chain, out control.Emitter) error {
	name := args["name"]
	if !config.ValidK8sContextName(name) {
		return control.NewProblem(control.CodeUsage, "invalid k8s context name %s", display.Quote(name))
	}
	target := config.K8sEntry(name).Target()
	asked := d.stager.Active() // what the request is checked and shown against
	ctx, ok := asked.K8s[name]
	if !ok {
		d.logOp(target, audit.Error, "k8s credential: no such context in config.yaml", peer)
		return control.NewProblem(control.CodeUsage, "no k8s context %s in config.yaml; nazar k8s ca create %s sets it up", name, name)
	}
	got, err := k8s.ParseExecInfo(args["execInfo"])
	if err != nil {
		var u *k8s.UsageError
		if errors.As(err, &u) {
			d.logOp(target, audit.Error, "k8s credential: "+u.Msg, peer)
			return control.NewProblem(control.CodeUsage, "%s", u.Msg)
		}
		return err
	}
	if err := d.usableCA(k8sKind, name, fmt.Sprintf("nazar k8s ca create %s", name), peer); err != nil {
		return err
	}
	peer = caller.OrUnknown(peer)
	dest := ""
	if got != nil {
		dest = got.Server // the audit log quotes it
	}
	req := broker.Request{
		Entry: config.K8sEntry(name), Cluster: got, Chain: peer,
		Summary: "the Kubernetes credential for " + ctx.Cluster.Server, Operation: opK8sCredential, Destination: dest,
	}
	if err := d.refuseStdout(k8sKind, req); err != nil {
		return err
	}
	var cred k8s.Credential
	defer func() { clear(cred.KeyPEM) }()
	req.Do = func(ref platform.ApprovalRef) error {
		// Security review: the context in force now must be the
		// one the request was checked and shown against, in full (its
		// rules, clients, identity, ttl_cert and cluster, and the
		// fallback it falls to); a change of any kind while the prompt
		// was open mints nothing.
		cur := d.stager.Active()
		now := cur.K8s[name]
		if now == nil || got == nil || !reflect.DeepEqual(now, ctx) || !sameFallback(req.Entry, asked, cur) {
			return errors.New("the context changed while the request waited; nothing was minted; run the command again")
		}
		if err := now.Cluster.Match(*got); err != nil {
			return errors.New("the context's cluster does not match; nothing was minted")
		}
		if reason := d.stdoutRefusal(k8sKind, peer); reason != "" {
			return errors.New(reason + "; nothing was minted")
		}
		c, err := k8s.IssueCACert(d.k8sCA, d.o.Platform, k8s.IssueInput{Context: now, Approval: ref, Now: d.o.Now()})
		cred = c
		return err
	}
	r := d.broker.Handle(req)
	if !r.Allowed() {
		return resultProblem(r)
	}
	return out.Emit(control.K8sCredential{TypeMeta: control.Meta(control.KindK8sCredential), Name: name,
		ClientCertificateData: string(cred.CertPEM), ClientKeyData: string(cred.KeyPEM), ExpirationTimestamp: cred.NotAfter})
}

// errStdout is the refusal of a credential whose plugin output is not a
// pipe the client reads (THREAT-MODEL 5.16).
const errStdout = "the plugin's output does not go straight to the program that ran it"

// stdoutRefusal checks that the CLI's stdout is a pipe whose read end
// chain[1] alone holds, as client-go runs an exec plugin and the AWS CLI
// runs credential_process: a wrapper with exec hops that keeps the client
// the CLI's parent but copies its output (tee) is refused. It returns the
// refusal's reason in k's words, or "". Fail closed: no chain[1], no
// platform check, or a check that can't tell is a refusal.
//
// The Go SDK and Terraform run credential_process by `sh -c` (aws design
// 3.4); where sh stays as the CLI's parent instead of exec'ing it (dash,
// the /bin/sh of Debian and Ubuntu), chain[1] is that shell, holding the
// write end it passed on, and the reader is chain[2]: then, for a kind
// whose words allow it (through), the platform's StdoutThrough check, which
// asks the same of the pipe with the shell's fd 1 as the one more
// reference allowed, and nothing else of it. A platform without that check
// refuses the chain as before.
func (d *Daemon) stdoutRefusal(k *caKind, peer *caller.Chain) string {
	w := k.stdout
	if d.o.Pipes == nil {
		return w.cantCheck
	}
	if len(peer.Procs) < 2 {
		return w.refused
	}
	var ok bool
	var err error
	if th, through := d.o.Pipes.(platform.StdoutThrough); w.through && through && len(peer.Procs) >= 3 && isShellC(peer.Procs[1]) {
		ok, err = th.StdoutReadByThrough(peer.Procs[0].Ref, peer.Procs[1].Ref, peer.Procs[2].Ref)
	} else {
		ok, err = d.o.Pipes.StdoutReadBy(peer.Procs[0].Ref, peer.Procs[1].Ref)
	}
	if err != nil {
		d.o.Logf(w.logf, err)
		return d.stdoutUnknown(err, w.refused, w.unknown)
	}
	if !ok {
		return w.refused
	}
	return ""
}

// stdoutUnknown is the refusal for a stdout check that failed with err. On
// Linux the check reads /proc and fails closed for a moment on a process it
// cannot see into (package pipes): nothing wrapped the program, so the
// message says to try again, unless the client is gone. macOS has next to
// no such error and keeps its refusal word for word.
func (d *Daemon) stdoutUnknown(err error, refused, unknown string) string {
	if d.traits.Enforcer != platform.MacTraits.Enforcer && !errors.Is(err, platform.ErrNoProcess) {
		return unknown
	}
	return refused
}

// stdoutWords words the check of where a credential's output goes.
type stdoutWords struct {
	refused   string // the output goes elsewhere
	cantCheck string // no platform check
	logf      string // a check that failed, for the log
	unknown   string // a check that could not tell (stdoutUnknown)
	through   bool   // a shell between the CLI and its reader is allowed (awsStdout)
}
