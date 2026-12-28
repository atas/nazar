package daemon

import (
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/atas/nazar/core/atomicfile"
	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/configstage"
	"github.com/atas/nazar/core/control"
)

func (d *Daemon) configCheck(out control.Emitter) error {
	d.Reload()
	data, err := d.readConfig()
	if err != nil {
		return err
	}
	res := control.ConfigCheck{TypeMeta: control.Meta(control.KindConfigCheck), Path: d.o.ConfigPath,
		ActiveHash: d.stager.Active().Hash, Problems: []control.ConfigProblem{}}
	if data == nil {
		res.Valid = true
		res.Problems = append(res.Problems, warning("", "no config file; every key is blocked"))
	} else {
		// The key advice judges the file checked (a staged edit included),
		// not the active config; an invalid file gets its errors only, and
		// a missing one blocks every key, so neither has gates to compare.
		c, probs := config.Parse(data, d.configEnv())
		res.Valid = !probs.HasErrors()
		res.Problems = append(res.Problems, d.fileProblems(c, probs)...)
	}
	res.Problems = append(res.Problems, d.appProblems()...)
	if p, ok := d.stager.Pending(); ok {
		res.Staged = diffObj(p, false)
	}
	return out.Emit(res)
}

// configApply is `nazar config apply`: the one way to ask again for a
// staged change once the background prompt was denied or not answered. It
// observes the file itself (without the background prompt, so the prompt it
// shows is its own), and is refused without a prompt while a login prompt
// is open or during the cooldown after a prompt that approved nothing:
// the change stays staged, so the exit code is 4 (spec 6). A content
// it was the first to observe and then can't ask about is reported blocked
// like one the poller found, since the poller won't see it again. Every
// refusal is audited as blocked with the caller's chain, like the other
// loosen commands' (claimLogin): a process polling `config apply` to be
// the one asking the moment the cooldown ends must leave a trace of who
// it was (spec 4.6), and the per-content line of autoPrompt names nobody.
//
// want and an edit's hold choose the change (stagedFor). The hold ends once
// the prompt for the edit's change has been shown, whatever its outcome. An
// apply that showed nothing (another prompt open, the cooldown, the vault,
// or the file changing before the prompt came up) handled nothing and
// leaves it on until its bound: a process can cause such an apply on
// purpose, and its next rewrite would get the background prompt the user
// expects for the edit. The hold is read before the claim, and an edit can
// take it in between; approveStagedShown reads it again once the prompt is
// claimed (errHeld), and that refusal is refuseHeld's too.
func (d *Daemon) configApply(want string, peer *caller.Chain, out control.Emitter) error {
	p, staged, nothing, err := d.stagedFor(want, peer)
	switch {
	case err != nil:
		return err
	case nothing != nil:
		return out.Emit(*nothing)
	}
	// The opening prompt is recorded in the vault first, so a process killed
	// with it on screen relaunches suppressed; no record, no prompt.
	cl, err := d.prompts.claim(d.o.Now, true)
	switch {
	case err == nil:
	case errors.Is(err, errPromptOpen), errors.As(err, new(cooldownError)):
		d.logOp("config", audit.Blocked, "config apply: not asked: "+err.Error(), peer)
		if staged {
			d.autoPrompt(p.Config.Hash) // reports the content blocked
		}
		return control.NewProblem(control.CodeStaged, "%v (the change stays staged)", err)
	default:
		d.logOp("config", audit.Error, "config prompt not shown: the vault refused to record it", peer)
		return control.NewProblem(control.CodeError, "cannot record the config prompt in the vault %s: %v; the change stays staged", d.vault.cantRecord(), err)
	}
	// approveStagedShown ends the claim on every way out.
	applied, shown, err := d.approveStagedShown(cl, p.Config.Hash, peer, false)
	if shown { // a hold on this change (the edit's own) has been handled
		d.releaseHold(p.Config.Hash)
	}
	if errors.Is(err, errHeld) {
		// The hold started after it was read above, before the claim.
		return d.refuseHeld(p.Config.Hash, peer)
	}
	if err := applyProblem(err, shown, applied); err != nil {
		return err
	}
	return out.Emit(diffObj(p, true))
}

// stagedFor observes the file and returns the staged change config apply
// asks about; staged says this call was the first to observe it. nothing,
// when set, is the reply for a file that stages no change.
//
// want, when not empty, is the hash of the staged change the caller asks
// about (the CLI sends the hash of the change its edit staged, or the one
// `config check` showed it): the file is observed first, and when
// what is staged then is not that change (another process rewrote
// config.yaml after the edit) nothing is claimed or shown and the reply is
// a plain error (exit 1, so the caller does not run apply again); the
// rewrite is reported blocked like any content nobody asked about, never
// put in front of the user in the prompt they expect for their own change.
// A change already in force answers "nothing is staged".
// Approve(want) then refuses a change made while the prompt is open.
//
// While an edit's loosening holds the background prompt (editHold), only
// that change is asked about: `config apply` of any other content, with or
// without a hash, is refused the same way (exit 1, nothing asked), or a
// process that rewrote the file would run it at once and its prompt would
// be the one the user is waiting for. An apply refused because the file no
// longer holds the edit's change leaves the hold on, since something is
// rewriting the file.
func (d *Daemon) stagedFor(want string, peer *caller.Chain) (p configstage.Pending, staged bool, nothing *control.ConfigDiff, err error) {
	staged, held := d.syncConfig()
	p, ok := d.stager.Pending()
	why := "it changed again while an earlier change was waiting for your approval, so nazar did not ask about it, and does not ask about it on its own later."
	if held != "" {
		why = editHoldWhy
	}
	if want != "" && (!ok || p.Config.Hash != want) {
		if !ok && d.stager.Active().Hash == want {
			return p, staged, nothingStaged(want), nil
		}
		d.logOp("config", audit.Blocked, "config apply: the staged change is not the one asked for", peer)
		if ok && (staged || held != "") {
			d.blockStaged(p.Config.Hash, why)
		}
		return p, staged, nil, control.NewProblem(control.CodeError, "config.yaml changed since the change you asked to approve was staged; nothing was asked and nothing applied; run `nazar config check` to see what it holds now")
	}
	if ok && held != "" && p.Config.Hash != held {
		return p, staged, nil, d.refuseHeld(p.Config.Hash, peer)
	}
	if !ok {
		return p, staged, nothingStaged(d.stager.Active().Hash), nil
	}
	return p, staged, nil, nil
}

// nothingStaged is config apply's reply when no change is staged: the
// config in force (hash) and no changes.
func nothingStaged(hash string) *control.ConfigDiff {
	return &control.ConfigDiff{TypeMeta: control.Meta(control.KindConfigDiff), Hash: hash, Changes: []string{}}
}

// applyProblem is config apply's error for the outcome of its prompt: err
// from approveStagedShown, whether the prompt was shown, and whether the
// change was applied. nil is a change in force.
func applyProblem(err error, shown, applied bool) error {
	switch {
	case errors.Is(err, configstage.ErrBusy):
		return control.NewProblem(control.CodeStaged, "an approval prompt for this change is already open")
	case !shown && (errors.Is(err, configstage.ErrStale) || errors.Is(err, configstage.ErrNothingStaged)):
		return control.NewProblem(control.CodeStaged, "config.yaml changed before the prompt was shown; nothing was asked and nothing applied; run `nazar config apply` again")
	case errors.Is(err, configstage.ErrStale), errors.Is(err, configstage.ErrNothingStaged):
		return control.NewProblem(control.CodeStaged, "config.yaml changed while the prompt was open; nothing applied; run `nazar config apply` again")
	case err != nil:
		return err
	case !applied:
		return control.NewProblem(control.CodeRefused, "the config change was not approved; it stays staged")
	}
	return nil
}

// refuseHeld is configApply's refusal of a staged change (hash) other than
// the one an edit's hold waits for: nothing asked, the caller audited
// blocked with its chain, the content reported blocked once (exit 1).
func (d *Daemon) refuseHeld(hash string, peer *caller.Chain) error {
	d.logOp("config", audit.Blocked, "config apply: a change made with nazar is waiting for approval; the staged change is not it", peer)
	d.blockStaged(hash, editHoldWhy)
	return control.NewProblem(control.CodeError, "config.yaml changed while a change made with nazar was waiting for approval; nothing was asked and nothing applied; run `nazar config check` to see what it holds now, and `nazar config apply` again once that change has been approved or denied (at most %s)", seconds(editHoldFor))
}

// writeConfig replaces config.yaml with data, with the mode
// Options.ConfigFileMode names.
func (d *Daemon) writeConfig(data []byte) error {
	return writeFileAtomic(d.o.ConfigPath, data, d.o.ConfigFileMode)
}

// writeFileAtomic replaces path. With fixed 0 it keeps the file's mode
// (0600 for a new file); any other fixed is the mode the file gets, new or
// replaced. If path is a symlink (dotfile managers), the link's target is
// replaced and the link is kept.
func writeFileAtomic(path string, data []byte, fixed fs.FileMode) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	mode := os.FileMode(0o600)
	if fixed != 0 {
		mode = fixed.Perm()
	} else if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(path, data, mode)
}

// configFile serves config.read and config.write (design 15.6): how the
// CLI reads and replaces a config.yaml the user can't write. Both are
// answered to the genuine nazar CLI only, like a value command.
func (d *Daemon) configFile(ctx context.Context, req control.Request, peer *caller.Chain, out control.Emitter) error {
	if !control.PeerIsNazarCLI(ctx) {
		d.logOp("config", audit.Blocked, req.Command+": "+errNotCLI, peer)
		return control.NewProblem(control.CodeRefused, errNotCLI)
	}
	if req.Command == control.CmdConfigRead {
		return d.configRead(req.Args, out)
	}
	return d.configWrite(req.Args, peer, out)
}

// configRead replies with config.yaml's bytes and content hash. A file
// that is not there has no bytes and the hash "missing".
func (d *Daemon) configRead(args map[string]string, out control.Emitter) error {
	if len(args) != 0 {
		return control.NewProblem(control.CodeUsage, "config.read takes no arguments")
	}
	data, err := d.readConfig()
	if err != nil {
		return err
	}
	if len(data) > config.MaxFileSize {
		return control.NewProblem(control.CodeError, "config.yaml is larger than %d bytes", config.MaxFileSize)
	}
	return out.Emit(control.ConfigFile{TypeMeta: control.Meta(control.KindConfigFile), Data: data, Hash: contentHash(data)})
}

// configWrite replaces config.yaml with the request's data when the file
// still has the hash the edit started from (base). It applies nothing and
// does not tell the poller: the next Reload finds the file changed, as
// after an edit made by hand, so a tightening applies at once and a
// loosening is staged and waits for its `config apply` (editHold). The reply is the
// new hash.
func (d *Daemon) configWrite(args map[string]string, peer *caller.Chain, out control.Emitter) error {
	for k := range args {
		if k != "data" && k != "base" {
			return control.NewProblem(control.CodeUsage, "config.write takes data and base")
		}
	}
	enc, hasData := args["data"]
	base := args["base"]
	if !hasData || base == "" {
		return control.NewProblem(control.CodeUsage, "config.write takes data and base")
	}
	data, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return control.NewProblem(control.CodeUsage, "config.write: data is not base64")
	}
	if len(data) > config.MaxFileSize {
		return control.NewProblem(control.CodeUsage, "config.write: the file is larger than %d bytes", config.MaxFileSize)
	}
	// Under reloadMu the poller and the daemon's own edits can't change the
	// file between the comparison and the write.
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()
	cur, err := d.readConfig()
	if err != nil {
		return err
	}
	if contentHash(cur) != base {
		return control.NewProblem(control.CodeError, "config.yaml changed since the edit started; nothing was written")
	}
	if err := d.noOpenEdit(); err != nil {
		return err
	}
	if data == nil {
		data = []byte{} // an empty file, not a missing one
	}
	if err := d.writeConfig(data); err != nil {
		d.logOp("config", audit.Error, "config.yaml could not be written: "+err.Error(), peer)
		return err
	}
	d.logOp("config", audit.Allowed, "config.yaml written (nazar config edit); not applied by the write", peer)
	if pv, err := d.stager.Preview(data); err == nil && pv.Diff.Loosens() {
		// The CLI sends this change's apply next, as after config.edit.
		d.hold = editHold{hash: contentHash(data), until: d.o.Now().Add(editHoldFor)}
	}
	return out.Emit(control.ConfigFile{TypeMeta: control.Meta(control.KindConfigFile), Hash: contentHash(data)})
}
