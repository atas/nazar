package daemon

import (
	"bytes"
	"fmt"
	"strconv"
	"time"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/platform"
)

// configEdit is config.edit: it applies one edit to config.yaml, under the
// lock the file poller takes, and observes its own result at once without
// the background prompt. A tightening applies; a loosening is written and
// staged only with allowLoosen (the CLI's --allow-loosen-access, which then
// sends the config.apply that shows the one prompt) and otherwise refused
// with what it would loosen (control.LoosensRefusal, exit 2), nothing
// written, so an agent can show a rule to the person and only the person
// at the Mac can open access (spec 6). The edit is
// refused, and nothing written, when the file is invalid, is not exactly
// the approved config (ErrNotApproved below), changed since the caller
// read it (ifHash), or would be invalid afterwards. It is refused too
// while an earlier edit's loosening holds the background prompt (editHold)
// and while any login prompt is claimed or open (no hold may start under a
// prompt claimed before it).
//
// Only a file that holds exactly the approved config, with nothing
// pending, is edited, so what is classified is the edit's own
// change and nothing else: an edit on a file holding someone else's
// change (staged, or not observed yet) would otherwise be reported, and
// approved by `nazar config apply`, as the edit's own. It never observes
// content it did not write: a hand edit it refuses stays unobserved, and
// the poller prompts for it exactly as if the edit had not been asked for.
func (d *Daemon) configEdit(args map[string]string, peer *caller.Chain, out control.Emitter) error {
	op := args["op"]
	e, edit, err := editFor(args)
	if err != nil {
		return err
	}
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()
	data, err := d.readConfig()
	if err != nil {
		return err
	}
	if err := d.editable(e, data, args); err != nil {
		return err
	}
	newData, err := edit(data)
	if err != nil {
		return control.NewProblem(control.CodeError, "%v", err)
	}
	nw, probs, err := d.parseEdited(newData)
	if err != nil {
		return err
	}
	if err := d.chipRefusal(nw, e); err != nil {
		return err
	}
	res := control.ConfigEdit{TypeMeta: control.Meta(control.KindConfigEdit), Op: op, Path: d.o.ConfigPath,
		Hash: contentHash(newData), Problems: []control.ConfigProblem{}}
	what := fmt.Sprintf("config edit (%s %s)", op, nameEdited(&res, e))
	// What config check says about the file as written, the new rule's
	// own warnings included.
	res.Problems = d.fileProblems(nw, probs)
	if bytes.Equal(newData, data) {
		// Nothing to write, and the file is the approved config: in force.
		res.Applied = true
		return out.Emit(res)
	}
	if err := d.refuseLoosening(newData, args["allowLoosen"] == "true", what, peer); err != nil {
		return err
	}
	if err := d.writeConfig(newData); err != nil {
		return err
	}
	res.Changed = true
	if err := d.observeEdit(newData, &res, what, peer); err != nil {
		return err
	}
	return out.Emit(res)
}

// nameEdited sets the field of res that names entry e (Key, Secret, Context
// or AWS) and returns what the audit line calls it: a key by its bare
// name, anything else by its target.
func nameEdited(res *control.ConfigEdit, e config.Entry) string {
	switch {
	case e.IsSecret():
		res.Secret = e.Name
	case e.IsK8s():
		res.Context = e.Name
	case e.IsAWS():
		res.AWS = e.Name
	default:
		res.Key = e.Name
		return e.Name
	}
	return e.Target()
}

// editable refuses an edit of entry e unless data, config.yaml as just
// read, may be edited now: it is valid, exactly the approved config, has
// the entry a context's or an aws entry's edit needs, no earlier edit holds
// the background prompt, no login prompt is claimed or open, and it is
// what the caller read (ifHash). The caller holds reloadMu.
func (d *Daemon) editable(e config.Entry, data []byte, args map[string]string) error {
	if data != nil {
		if _, probs := config.Parse(data, d.configEnv()); probs.HasErrors() {
			return control.NewProblem(control.CodeError, "config.yaml is invalid; fix it first (`nazar config check`)")
		}
	}
	if p := d.notApproved(data); p != nil {
		return p
	}
	// A context needs its cluster and identity, which only k8s ca create
	// writes on its own prompt: an edit never creates one. The file
	// is the approved config (notApproved), so this is the entry it edits.
	if e.IsK8s() && d.stager.Active().K8s[e.Name] == nil {
		return control.NewProblem(control.CodeError, "there is no k8s context %s in config.yaml; nazar k8s ca create %s sets one up", e.Name, e.Name)
	}
	if e.IsAWS() && d.stager.Active().AWS[e.Name] == nil {
		return control.NewProblem(control.CodeError, "there is no aws entry %s in config.yaml; nazar aws ca create %s sets one up", e.Name, e.Name)
	}
	if err := d.noOpenEdit(); err != nil {
		return err
	}
	if want, ok := args["ifHash"]; ok && want != contentHash(data) {
		return control.NewProblem(control.CodeError, "config.yaml changed since it was read; read it again (`%s`)", e.ListCommand())
	}
	return nil
}

// noOpenEdit refuses an edit while another one waits for its approval or a
// login prompt is claimed or open. The caller holds reloadMu.
func (d *Daemon) noOpenEdit() error {
	if h := d.heldLocked(); h != "" {
		// The file was put back to the approved config after an edit's
		// loosening was staged, and that edit's apply has not come yet:
		// another edit now would take its place in the prompt the user is
		// waiting for (editHold).
		return control.NewProblem(control.CodeError, "a change made with nazar is waiting for approval (`nazar config apply`); approve it, or edit again in %s", seconds(d.hold.until.Sub(d.o.Now())+time.Second-1))
	}
	// No hold may start while a login prompt is claimed or open: the
	// claimer read the hold before claiming, and its prompt would then be
	// shown during the hold, for a change that is not this edit's, at the
	// moment the user expects their own (approveStagedShown reads it again;
	// this makes that read authoritative). Lock order reloadMu → prompts.mu.
	if d.prompts.isOpen() {
		return control.NewProblem(control.CodeError, "an approval prompt is open; answer it first, then edit again; nothing was changed")
	}
	return nil
}

// parseEdited parses config.yaml as an edit would write it; an invalid
// result is refused with its errors.
func (d *Daemon) parseEdited(newData []byte) (*config.Config, config.Problems, error) {
	nw, probs := config.Parse(newData, d.configEnv())
	if probs.HasErrors() {
		p := control.NewProblem(control.CodeError, "the edited config.yaml would be invalid; nothing was changed")
		for _, pr := range probs {
			if pr.Severity == config.SevError {
				p.Details = append(p.Details, pr.Path+": "+pr.Message)
			}
		}
		return nil, nil, p
	}
	return nw, probs, nil
}

// chipRefusal refuses an edit that gives key e a rule its recorded
// protection cannot serve, with the fix, instead of failing at sign time
// (keyadvice.go says why: the chip refuses a dialog or none gate, and a
// remembered login lapses after minutes). Every edit that adds such a
// policy is refused, whether or not it loosens access now: a rule added
// behind one that shadows it is no loosening when added, and removing the
// shadowing rule later adds no unfit policy, so a loosening-only check let
// it through (a security review of --always-ask). One already in the
// approved entry (a hand edit, or a rule added before that check) never
// stops a tightening or a fitting rule: only a growing count is refused.
// Only nazar's own edits are refused; a hand edit of the file is staged and
// warned about as before.
func (d *Daemon) chipRefusal(nw *config.Config, e config.Entry) error {
	if !e.IsKey() || chipUnfit(nw, e.Name) <= chipUnfit(d.stager.Active(), e.Name) {
		return nil
	}
	if info, err := d.keys.Get(e.Name); err == nil && info.Auth == platform.AuthUserPresence {
		return control.NewProblem(control.CodeError, "SSH key %s asks on every use (enforced by %s); create another key for a looser rule (nothing was changed)", strconv.QuoteToASCII(e.Name), d.traits.Enforcer)
	}
	return nil
}

// refuseLoosening refuses an edit that loosens access unless the caller
// said so (allowLoosen, the CLI's --allow-loosen-access, which then
// approves it at once): without it, the file stays the approved config and
// the caller is told what the change would loosen, so an agent can show a
// rule to the person without touching the file or the prompt. The
// classification is the one Observe would make of the written file: the
// file is the approved config with nothing pending (notApproved), which is
// exactly what Preview compares against.
func (d *Daemon) refuseLoosening(newData []byte, allowLoosen bool, what string, peer *caller.Chain) error {
	pv, err := d.stager.Preview(newData)
	if err != nil {
		return control.NewProblem(control.CodeError, "%v", err)
	}
	if pv.Diff.Loosens() && !allowLoosen {
		p := control.NewProblem(control.CodeUsage, "%s", control.LoosensRefusal)
		p.Details = append(p.Details, pv.Diff.PromptLines()...)
		d.logOp("config", audit.Blocked, what+": refused: it loosens access and --allow-loosen-access was not given; nothing was changed", peer)
		return p
	}
	return nil
}

// observeEdit observes the edit just written and records in res whether it
// is staged or in force. It observes exactly the bytes written, never a
// re-read of the file: a hand edit that lands after the write is the
// poller's to see (and to prompt for); this edit must not stage it, or mark
// it seen, as its own. The caller holds reloadMu.
func (d *Daemon) observeEdit(newData []byte, res *control.ConfigEdit, what string, peer *caller.Chain) error {
	d.lastSeen = contentHash(newData)
	r := d.stager.Observe(newData)
	pend, staged := d.stager.Pending()
	switch {
	case r.Staged && staged && bytes.Equal(pend.Config.Raw, newData):
		// Classified against the approved config, which the file was: the
		// diff is exactly this edit's change.
		res.Staged = diffObj(pend, false)
		// Hold the background prompt for anything else until this change's
		// apply has been handled (editHold).
		d.hold = editHold{hash: res.Staged.Hash, until: d.o.Now().Add(editHoldFor)}
		d.logOp("config", audit.Blocked, what+": staged; run nazar config apply", peer)
	case r.Applied || (!r.Staged && !r.Invalid && sameContent(newData, d.stager.Active())):
		if r.Applied {
			d.prompts.forget() // the contents seen so far were changes against the old config
		}
		res.Applied = true
		d.logOp("config", audit.Allowed, what+": applied", peer)
	default:
		d.logOp("config", audit.Error, what+": written, but it could not be observed", peer)
		return control.NewProblem(control.CodeError, "config.yaml was written but the edit could not be observed; run `nazar config check`")
	}
	return nil
}

// chipUnfit counts the policies that can apply to key which a
// user-presence key cannot serve (config.ChipPresenceFits).
func chipUnfit(c *config.Config, key string) int {
	n := 0
	for _, p := range c.Policies(key) {
		if !config.ChipPresenceFits(p) {
			n++
		}
	}
	return n
}

// notApproved refuses an edit of data unless it is exactly the approved
// (active) config with nothing staged and the approved config was read
// from the vault (after a rebuild the built-in default is in force and
// the whole file waits for the gate). The refusal is a plain error (exit
// 1), never staged (exit 4) and never the loosening refusal (exit 2):
// either would present the other change as the edit's own, and a caller
// answers a staged edit with `nazar config apply`, which would put the
// other change's prompt in front of the user as the edit's own.
func (d *Daemon) notApproved(data []byte) *control.Problem {
	_, pending := d.stager.Pending()
	unreadable := d.stager.Unreadable()
	if !pending && unreadable == "" && sameContent(data, d.stager.Active()) {
		return nil
	}
	p := control.NewProblem(control.CodeError, "config.yaml has changes that are not approved yet; run `nazar config apply` or revert them first")
	switch {
	case pending:
		p.Details = append(p.Details, "a change to config.yaml is staged; `nazar config check` shows it")
	case unreadable != "":
		p.Details = append(p.Details, "the approved config could not be read ("+unreadable+"), so all of config.yaml waits for approval")
	default:
		p.Details = append(p.Details, "config.yaml differs from the approved config (changed by hand or by another program); `nazar config check` shows the change")
	}
	return p
}
