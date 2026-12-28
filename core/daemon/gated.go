package daemon

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/configstage"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/platform"
)

// The steps every command that loosens access on its own login prompt
// shares (ssh-key create and delete, secret add and rm, k8s and aws ca
// create and forget): the file must be the approved config, the change is
// previewed, the prompt is claimed and shown, the file is read again and
// must not have changed, and only then is anything written and applied.

// currentFile observes config.yaml and returns its bytes with the config
// in force.
func (d *Daemon) currentFile() ([]byte, *config.Config, error) {
	d.Reload()
	data, err := d.readConfig()
	if err != nil {
		return nil, nil, err
	}
	return data, d.stager.Active(), nil
}

// unapproved is the exit 4 refusal of a gated command when data is not
// exactly the config in force (active) with nothing staged, or nil. staged,
// when given, may word the refusal for the staged config (a create command
// whose name it already has an entry for); nil from it is the plain one.
func (d *Daemon) unapproved(data []byte, active *config.Config, staged func(*config.Config) error) error {
	pend, pending := d.stager.Pending()
	if !pending && sameContent(data, active) {
		return nil
	}
	if pending && staged != nil {
		if err := staged(pend.Config); err != nil {
			return err
		}
	}
	return control.NewProblem(control.CodeStaged, "config.yaml has changes that aren't approved yet; run `nazar config check`")
}

// approvedFile is currentFile for a command that needs the file to be the
// approved config: anything else is unapproved's refusal.
func (d *Daemon) approvedFile(staged func(*config.Config) error) ([]byte, *config.Config, error) {
	data, active, err := d.currentFile()
	if err != nil {
		return nil, nil, err
	}
	if err := d.unapproved(data, active, staged); err != nil {
		return nil, nil, err
	}
	return data, active, nil
}

// ruleForPeer is the one rule a create command writes for the terminal app
// it was typed in: base for that app (terminalApp), or nil when there is
// none.
func ruleForPeer(peer *caller.Chain, base config.RuleSpec) *config.RuleSpec {
	app := terminalApp(peer)
	if app == "" {
		return nil
	}
	base.Apps = []string{"app:" + app}
	return &base
}

// claimLogin claims the login prompt of a loosen command (target, for the
// audit log; op names the command there) under the throttle. A
// refusal is audited as blocked, with the caller's chain, and returned as
// exit 3 (the gate was not passed) spelling refusal and the reason; a
// vault that cannot record the opening prompt is exit 1. On success the
// caller defers the claim's close at once, shows the prompt, and ends the
// claim as applied only once the change took effect; any other return
// leaves it to the deferred close, which counts as not applied.
func (d *Daemon) claimLogin(target, op, refusal string, peer *caller.Chain) (*loginClaim, error) {
	cl, err := d.prompts.claim(d.o.Now, false)
	switch {
	case err == nil:
		return cl, nil
	case errors.Is(err, errPromptOpen), errors.As(err, new(cooldownError)):
		d.logOp(target, audit.Blocked, op+": not asked: "+err.Error(), peer)
		return nil, control.NewProblem(control.CodeRefused, "%s: %v", refusal, err)
	default:
		d.logOp(target, audit.Error, op+": prompt not shown: the vault refused to record it", peer)
		return nil, control.NewProblem(control.CodeError, "cannot record the approval prompt in the vault %s: %v", d.vault.cantRecord(), err)
	}
}

// gatedOp is one gated command at work: op names it in the audit log,
// refusal is what a refused prompt says was not done ("not created"),
// target and peer are the audit line's. A command builds it once.
type gatedOp struct {
	d                   *Daemon
	op, refusal, target string
	peer                *caller.Chain
}

// log audits text for the command with decision dec.
func (g gatedOp) log(dec audit.Decision, text string) {
	g.d.logOp(g.target, dec, g.op+": "+text, g.peer)
}

// approved audits the approved prompt with the gate's reason.
func (g gatedOp) approved(reason string) { g.log(audit.Approved, reason) }

// failed audits a step that failed after the approval: text says what
// could not be done.
func (g gatedOp) failed(text string, err error) {
	g.log(audit.Error, "approved, but "+text+": "+err.Error())
}

// ask claims the login prompt of the command (claimLogin) and shows it
// (show). On approval the caller defers the claim's close at once, logs
// the approval (a create command only once the file was read again), and
// ends the claim as applied once the change took effect.
func (g gatedOp) ask(prompt platform.Prompt) (*loginClaim, string, error) {
	cl, err := g.d.claimLogin(g.target, g.op, g.refusal, g.peer)
	if err != nil {
		return nil, "", err
	}
	reason, err := g.show(cl, prompt)
	if err != nil {
		return nil, "", err
	}
	return cl, reason, nil
}

// show shows the login prompt that cl claimed. A prompt that was not
// approved is audited with its decision, ends the claim as not applied and
// is exit 3, spelling refusal and the reason. One that could not be shown
// at all is exit 1 with the same words and no cooldown: the user refused
// nothing, and may run the command again once they did what the reason
// says. On approval nothing is audited yet and the claim stays open.
func (g gatedOp) show(cl *loginClaim, prompt platform.Prompt) (string, error) {
	approved := false
	defer func() {
		if !approved {
			cl.close() // a refusal, or a panic under the prompt
		}
	}()
	prompt.Caller = g.peer.PeerRef()
	dec, reason, shown := g.d.broker.Login(prompt)
	code := control.CodeRefused
	if !shown {
		cl.release()
		code = control.CodeError
	}
	if dec != audit.Approved {
		g.log(dec, reason)
		return "", control.NewProblem(code, "%s: %s", g.refusal, reason)
	}
	approved = true
	return reason, nil
}

// unchangedSince reads config.yaml again and reports whether it is still
// data, the bytes the approved change was made from. The caller holds
// reloadMu from before this read until its change is applied, so the poller
// can neither stage the change the daemon is writing nor slip one in.
func (d *Daemon) unchangedSince(data []byte) (bool, error) {
	again, err := d.readConfig()
	if err != nil {
		return false, err
	}
	return bytes.Equal(again, data), nil
}

// recheck is what follows the approved prompt of a command that creates
// something (ssh-key create, secret add, ca create), called with reloadMu
// held: config.yaml must still be data, the bytes the approved edit was
// made from, and only then is the approval audited. A file that can't be
// read again, or that changed, is audited as an error saying nothing was
// verb ("created"); the changed one is exit 4, ending in again, the
// command to run again. The approval of an edit to a file that is gone
// applied nothing, so for the throttle it is not an approval.
func (g gatedOp) recheck(cl *loginClaim, data []byte, verb, again, reason string) error {
	switch same, err := g.d.unchangedSince(data); {
	case err != nil:
		g.failed("config.yaml could not be re-read after the prompt; nothing "+verb, err)
		return err
	case !same:
		cl.end(false)
		g.log(audit.Error, "approved, but config.yaml changed while the prompt was open; nothing "+verb)
		return control.NewProblem(control.CodeStaged, "config.yaml changed while the prompt was open; %s", again)
	}
	g.approved(reason)
	return nil
}

// commit is commitConfig for the entry of a noun ("key") that was just
// made (past: "created"), with both failures audited: did is what the
// audit line says was done ("key created"). The item stays, blocked, when
// the file could not be written.
func (g gatedOp) commit(p configPreview, did, noun, past string) error {
	switch written, err := g.d.commitConfig(p.data, p.pending); {
	case err != nil && !written:
		g.log(audit.Error, "approved and "+did+", but config.yaml could not be updated: "+err.Error())
		return fmt.Errorf("%s %s, but config.yaml could not be updated (the %s stays blocked until configured): %w", noun, past, noun, err)
	case err != nil:
		g.log(audit.Error, "approved and "+did+", but the new config.yaml could not be applied: "+err.Error())
		return err
	}
	return nil
}

// commitConfig writes newData to config.yaml and puts it in force as the
// approved change pv previews. written says whether the file was replaced,
// so the caller can word (or undo) a failure of the second step.
func (d *Daemon) commitConfig(newData []byte, pv configstage.Pending) (written bool, err error) {
	if err := d.writeConfig(newData); err != nil {
		return false, err
	}
	return true, d.applyWritten(newData, pv)
}

// applyWritten puts pv in force for a config.yaml that already holds
// newData, and marks those bytes as seen so the poller does not stage them.
// The caller holds reloadMu.
func (d *Daemon) applyWritten(newData []byte, pv configstage.Pending) error {
	if err := d.stager.ApplyAuthenticated(pv); err != nil {
		return err
	}
	d.lastSeen = contentHash(newData)
	d.prompts.forget() // the contents seen so far were changes against the old config
	return nil
}
