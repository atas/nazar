package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/atas/nazar/core/approval"
	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/configstage"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/platform"
)

// Serve implements control.Handler. Read commands need nothing, tighten
// commands apply at once, loosen commands need the login gate (spec 6).
func (d *Daemon) Serve(ctx context.Context, req control.Request, peer *caller.Chain, out control.Emitter) {
	var err error
	switch {
	case control.ConfigFileCommand(req.Command) && d.o.ConfigOverControl:
		err = d.configFile(ctx, req, peer, out)
	case control.ValueCommand(req.Command) && !control.PeerIsNazarCLI(ctx):
		// A value goes to the genuine nazar CLI only (secrets design 7.3):
		// one guard for every command that returns one, before its handler.
		err = d.refuseNotCLI(req, peer)
	default:
		err = d.dispatch(ctx, req, peer, out)
	}
	if err != nil {
		if e := out.Emit(control.AsProblem(err)); e != nil {
			d.o.Logf("control: reply: %v", e)
		}
	}
}

// dispatch runs the handler of req's command, once Serve's guards passed.
func (d *Daemon) dispatch(ctx context.Context, req control.Request, peer *caller.Chain, out control.Emitter) error {
	switch req.Command {
	case control.CmdSecretAdd:
		return d.secretAdd(req.Args, peer, out)
	case control.CmdSecretList:
		return d.secretList(out)
	case control.CmdSecretDelete:
		return d.secretDelete(req.Args["name"], peer, out)
	case control.CmdSecretGet:
		return d.secretGet(req.Args["name"], peer, out)
	case control.CmdSecretHelper:
		return d.secretHelper(req.Args, peer, out)
	case control.CmdSecretRun:
		return d.secretRun(req.Args, peer, out)
	case control.CmdK8sCredential:
		return d.k8sCredential(req.Args, peer, out)
	case control.CmdK8sCACreate:
		return d.k8sCACreate(req.Args, peer, out)
	case control.CmdK8sCAShow:
		return d.showCA(k8sKind, req.Args["name"], out)
	case control.CmdK8sList:
		return d.k8sList(out)
	case control.CmdK8sForget:
		return d.k8sForget(req.Args, peer, out)
	case control.CmdAWSCredential:
		return d.awsCredential(ctx, req.Args, peer, out)
	case control.CmdAWSCACreate:
		return d.awsCACreate(req.Args, peer, out)
	case control.CmdAWSCAShow:
		return d.awsCAShow(req.Args["name"], out)
	case control.CmdAWSList:
		return d.awsList(out)
	case control.CmdAWSForget:
		return d.awsForget(req.Args, peer, out)
	case control.CmdSSHKeyList:
		return d.sshKeyList(out)
	case control.CmdSSHKeyPubkey:
		return d.sshKeyPubkey(req.Args["name"], out)
	case control.CmdSSHKeyCreate:
		return d.sshKeyCreate(req.Args, peer, out)
	case control.CmdSSHKeyDelete:
		return d.sshKeyDelete(req.Args["name"], peer, out)
	case control.CmdStatus:
		return d.status(ctx, req.Follow, out)
	case control.CmdRevoke:
		return d.revoke(req.Args, peer, out)
	case control.CmdConfigCheck:
		return d.configCheck(out)
	case control.CmdConfigApply:
		return d.configApply(req.Args["hash"], peer, out)
	case control.CmdTrustApp:
		return d.trustApp(req.Args["app"], peer, out)
	case control.CmdSSHKeyRules:
		return d.sshKeyRules(req.Args["name"], out)
	case control.CmdAppsList:
		return d.appsList(out)
	case control.CmdConfigEdit:
		return d.configEdit(req.Args, peer, out)
	}
	return control.NewProblem(control.CodeUsage, "unknown command %q", req.Command)
}

// noRuleLine is the prompt's line for a new entry of kind ("ssh-key",
// "secret", "k8s", "aws") that gets no rule.
func noRuleLine(kind, name string) string {
	return "no rule yet: every caller is blocked until one is added (nazar " + kind + " rule add " + name + " …)"
}

// boolArg reads the request argument name of what (ssh-key create, secret
// add, k8s ca create, aws ca create), which is checked, not trusted: "true"
// (the CLI's --only-when-unlocked or --always-ask) or absent; anything else
// is a usage error.
func boolArg(what, name string, args map[string]string) (bool, error) {
	v, ok := args[name]
	if !ok {
		return false, nil
	}
	if v != "true" {
		return false, control.NewProblem(control.CodeUsage, "%s: %s must be true or absent, not %q", what, name, v)
	}
	return true, nil
}

// terminalApp is the bundle id of the terminal app a create request was
// typed in, or "" when there is none: an unknown chain (launchd, a
// detached tool, even one still responsible to an app: that app is shown,
// never an identity), an app without a team (ad hoc, unsigned: nothing an
// app: matcher could match once pinned), or an app that runs the CLI with
// no session between them (Nazar UI.app, a Shortcuts or Automator app: the
// CLI is the session root, or a verified helper with none). A terminal is
// an app with a session between it and the command, the structure spec
// 4.1 already uses for scope: session; no bundle id or path is compared.
func terminalApp(peer *caller.Chain) string {
	if peer == nil || !peer.HasApp() || peer.AppIdentity() == "" || peer.SessionRoot.IsZero() {
		return ""
	}
	if p, ok := peer.Peer(); !ok || p.Ref == peer.SessionRoot {
		return ""
	}
	return peer.App.BundleID
}

// deleteSpec is what differs between deleting a key and deleting a secret.
type deleteSpec struct {
	kind                  *itemKind
	entry                 config.Entry
	notFound, invalidName error  // what get returns for no such item
	makes                 string // the command that makes an item for an entry left in config.yaml
	// get reads the item and says whether the vault won't give it to this
	// agent; lines are the prompt's, delete erases it and obj is the reply.
	get    func() (unreadable bool, err error)
	lines  func() []string
	delete func() error
	obj    func() any
}

// deleteItem erases a key or a secret behind the login gate. No item of
// that name, or one the vault won't give this agent, is refused before any
// prompt; config.yaml is never edited.
func (d *Daemon) deleteItem(s deleteSpec, name string, peer *caller.Chain, out control.Emitter) error {
	noun, title := s.kind.noun, s.kind.title
	unreadable, err := s.get()
	if errors.Is(err, s.notFound) && d.stager.Active().EntryPolicy(s.entry).Configured {
		return control.NewProblem(control.CodeError, "no %s named %q; config.yaml keeps its entry: %s", title, name, s.makes)
	}
	if errors.Is(err, s.notFound) || errors.Is(err, s.invalidName) {
		return control.NewProblem(control.CodeError, "no %s named %q", title, name)
	}
	if err != nil {
		return err
	}
	if unreadable {
		return control.NewProblem(control.CodeError, "%s %s can't be deleted by this nazar-agent: %s; nothing was changed. To fix it: %s", title, name, d.vault.unreadable(), d.vault.remedy(s.kind, name))
	}
	target := s.entry.Target()
	cl, reason, err := d.askLogin("delete "+noun, "not deleted", target, platform.Prompt{
		Title:  fmt.Sprintf("Delete %s %q?", title, name),
		Lines:  s.lines(),
		Reason: fmt.Sprintf("delete %s %q", title, name),
	}, peer)
	if err != nil {
		return err
	}
	defer cl.close() // any return before cl.end(true) is an approval that applied nothing
	d.logOp(target, audit.Approved, "delete "+noun+": "+reason, peer)
	if err := s.delete(); err != nil {
		d.logOp(target, audit.Error, "delete "+noun+": approved, but the "+noun+" could not be deleted: "+err.Error(), peer)
		return err
	}
	d.cache.RevokeTarget(target, noun+" deleted")
	cl.end(true)
	return out.Emit(s.obj())
}

func approvalObj(e approval.Entry) control.Approval {
	a := control.Approval{
		TypeMeta: control.Meta(control.KindApproval), Target: e.Key.Target, Rule: e.Key.Rule,
		Scope: e.Scope, ScopeID: e.Key.ScopeID, Receiver: e.Key.Receiver, Op: e.Key.Op, Covers: e.Covers,
		Chain: e.Chain, App: e.App, Created: e.Created,
	}
	if !e.Expires.IsZero() {
		t := e.Expires
		a.Expires = &t
	}
	return a
}

func (d *Daemon) statusObj() control.Status {
	st := control.Status{
		TypeMeta: control.Meta(control.KindStatus), ActiveHash: d.stager.Active().Hash,
		Approvals: []control.Approval{}, Pins: d.trust.Pins(), AgentPath: d.AgentSocket(),
	}
	if p, ok := d.stager.Pending(); ok {
		st.Staged = diffObj(p, false)
	}
	st.Problems = append(problems(d.stager.LastProblems()), d.appProblems()...)
	st.Problems = append(st.Problems, d.keyAdvice(d.stager.Active())...)
	st.Problems = append(st.Problems, d.storedAdvice(d.stager.Active())...)
	st.Vault = d.vaultProblems()
	for _, e := range d.cache.List() {
		st.Approvals = append(st.Approvals, approvalObj(e))
	}
	return st
}

// status prints the current state; with follow it then streams approval
// changes until the client goes away.
func (d *Daemon) status(ctx context.Context, follow bool, out control.Emitter) error {
	var events <-chan approval.Event
	if follow {
		ch, cancel := d.cache.Subscribe()
		defer cancel()
		events = ch
	}
	if err := out.Emit(d.statusObj()); err != nil || !follow {
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-events:
			if !ok {
				return nil
			}
			a := approvalObj(ev.Entry)
			a.Event, a.Reason = string(ev.Type), ev.Reason
			if err := out.Emit(a); err != nil {
				return nil
			}
		}
	}
}

// revoke is a tightening command: it needs no gate.
func (d *Daemon) revoke(args map[string]string, peer *caller.Chain, out control.Emitter) error {
	set := 0
	for _, k := range []string{"all", "key", "session", "app"} {
		if args[k] != "" {
			set++
		}
	}
	if set != 1 {
		return control.NewProblem(control.CodeUsage, "revoke needs exactly one of --all, --key, --session, --app")
	}
	var n int
	switch {
	case args["all"] != "":
		n = d.cache.RevokeAll("revoked")
	case args["key"] != "":
		n = d.cache.RevokeTarget(config.KeyEntry(args["key"]).Target(), "revoked")
	case args["session"] != "":
		n = d.cache.RevokeScope("session:"+args["session"], "revoked")
	case args["app"] != "":
		n = d.cache.RevokeApp(args["app"], "revoked")
	}
	d.logOp("approvals", audit.Allowed, fmt.Sprintf("revoked %d", n), peer)
	return out.Emit(control.RevokeResult{TypeMeta: control.Meta(control.KindRevokeResult), Revoked: n})
}

// ScreenLocked ends every remembered approval (session and app scopes
// alike), as `nazar revoke --all` does, and writes one audit line for the
// lock. A host that wants approvals to end when the screen locks calls it
// from the platform's OnScreenLock: nazar-agent on Linux does (THREAT-MODEL
// 7.3: an unknown lock state counts as a lock there, so
// approvals that end at lock end). The daemon registers nothing for the
// lock itself, so a host that does not call it keeps its sessions across
// a lock, as nazar-agent.app on macOS always has. Safe from any goroutine.
func (d *Daemon) ScreenLocked() {
	n := d.cache.RevokeAll("screen locked")
	word := "approvals"
	if n == 1 {
		word = "approval"
	}
	d.logOp("approvals", audit.Allowed, fmt.Sprintf("screen locked: %d %s ended", n, word), nil)
}

func problems(ps config.Problems) []control.ConfigProblem {
	var out []control.ConfigProblem
	for _, p := range ps {
		out = append(out, control.ConfigProblem{Severity: string(p.Severity), Path: p.Path, Line: p.Line, Message: p.Message})
	}
	return out
}

// warning is a warning about the config entry at path ("" when it is
// about no one entry).
func warning(path, msg string) control.ConfigProblem {
	return control.ConfigProblem{Severity: string(config.SevWarning), Path: path, Message: msg}
}

// storedAdvice is the advice about what c configures and the vault does
// not hold: secrets, then Kubernetes CAs, then AWS CAs.
func (d *Daemon) storedAdvice(c *config.Config) []control.ConfigProblem {
	out := d.secretAdvice(c)
	out = append(out, d.caAdvice(k8sKind, c)...)
	return append(out, d.caAdvice(awsKind, c)...)
}

// appProblems reports, as warnings, every app: matcher of the active
// config that matches nothing or whose installed app no longer matches its
// pin, each naming the fix (`nazar trust --app <id>`) when a command is
// one (configstage.AppProblem.Fix). The bundle id comes from the config
// file and is quoted ASCII-only, as configstage does.
func (d *Daemon) appProblems() []control.ConfigProblem {
	var out []control.ConfigProblem
	for _, p := range configstage.AppProblems(d.stager.Active(), d.trust, d.o.Platform) {
		msg := fmt.Sprintf("app: %s: %s", strconv.QuoteToASCII(p.BundleID), p.Reason)
		if p.Fix != "" {
			msg += fmt.Sprintf("; run `%s`", p.Fix)
		}
		out = append(out, warning("", msg))
	}
	return out
}

// fileProblems is what config check says about a file's config c (nil
// when invalid) read with probs: the parse problems, then the advice that
// needs the Mac's state (keys, secrets, CAs, writable path: files), each
// once. A rule edit shows the same for the file it wrote.
func (d *Daemon) fileProblems(c *config.Config, probs config.Problems) []control.ConfigProblem {
	all := problems(probs)
	all = append(all, d.keyAdvice(c)...)
	if !probs.HasErrors() {
		all = append(all, d.storedAdvice(c)...)
		all = append(all, d.pathAdvice(c)...)
	}
	out := []control.ConfigProblem{}
	seen := map[control.ConfigProblem]bool{}
	for _, p := range all {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func diffObj(p configstage.Pending, applied bool) *control.ConfigDiff {
	diff := &control.ConfigDiff{TypeMeta: control.Meta(control.KindConfigDiff), Hash: p.Config.Hash,
		Loosens: p.Diff.Loosens(), Applied: applied, Changes: append([]string{}, p.Diff.Changes...)}
	for _, f := range p.Diff.Loosening {
		diff.Loosening = append(diff.Loosening, f.Target+": "+f.Why)
	}
	return diff
}

// seconds spells a whole-second duration for a message ("1 second", "59
// seconds"); time.Duration would print a minute as "1m0s".
func seconds(d time.Duration) string {
	n := int64(d / time.Second)
	if n == 1 {
		return "1 second"
	}
	return fmt.Sprintf("%d seconds", n)
}

func sameContent(data []byte, active *config.Config) bool {
	if data == nil {
		return active.Raw == nil
	}
	return bytes.Equal(data, active.Raw)
}
