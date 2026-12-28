package daemon

import (
	"errors"
	"time"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/configstage"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/platform"
)

// editHoldFor bounds the hold a loosening staged by config.edit puts on the
// background prompt (editHold). The CLI (for a person, a script, an agent
// or the window alike) sends the config.apply bound to the edit's hash the
// moment the edit returns staged, so the hold normally ends within a
// second; the bound only matters when no apply comes (a CLI killed in
// between, or a client of the control socket that is not the CLI), and
// keeps a later hand edit from going unprompted for long.
const editHoldFor = 30 * time.Second

// editHoldWhy is the warning's reason for a content staged during a hold.
const editHoldWhy = "it changed while a change made with nazar (`nazar ssh-key rule`, `nazar ssh-key set`, `nazar config edit` or the Nazar window) was waiting for approval, so nazar did not ask about it, and does not ask about it on its own later."

// editHold is the hold on the background prompt from the moment
// config.edit stages a loosening, or config.write writes the file (hash,
// the edit's content), until the
// `config apply` of that change has been handled or until passes.
// A process watching config.yaml sees the edit land before the edit's
// reply reaches the CLI; a rewrite it makes then, prompted for in the
// background (the poller's tick, or its own `nazar config check`), would
// put its change in front of the user exactly when they expect the prompt
// for their own, under the same title. During the hold no other content is
// prompted for, by the poller or by `config apply`: each is reported
// blocked once and never asked about on its own later. Guarded by reloadMu.
type editHold struct {
	hash  string
	until time.Time
}

// stagedBlockedReason is the audit reason of a staged change that got no
// automatic prompt.
const stagedBlockedReason = "config change staged; run nazar config apply"

// errHeld refuses, after the prompt was claimed, a config prompt for a
// change other than the one an edit's hold is waiting for (editHold): the
// caller read the hold before it claimed, and the hold started in between.
var errHeld = errors.New("a change made with nazar is waiting for approval; the staged change is not it")

// heldLocked returns the hash of the edit holding the background prompt,
// or "" when there is no hold or it has run out. The caller holds reloadMu.
func (d *Daemon) heldLocked() string {
	if d.hold.hash != "" && !d.o.Now().Before(d.hold.until) {
		d.hold = editHold{}
	}
	return d.hold.hash
}

// releaseHold ends the hold of the edit whose content hash is hash (its
// `config apply` was handled); a hold of another edit stays.
func (d *Daemon) releaseHold(hash string) {
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()
	if d.hold.hash == hash {
		d.hold = editHold{}
	}
}

// autoPrompt starts the background prompt for the newly staged content
// hash, or, when it may not prompt (seen before, prompts suppressed, a
// prompt open, the cooldown running, the vault refusing to record the
// prompt), reports the content as blocked: one audit line and one update
// of the non-modal warning per content, naming `nazar config apply`. The
// warning says why this content got no prompt, which is not the same for
// every cause: after a suppression nazar never asks on its own again, while
// another prompt or the cooldown only stood in the way of this content,
// which is still not asked about later. A content seen before is one
// prompted for or reported blocked against the current active config; every
// change of that config forgets them all.
func (d *Daemon) autoPrompt(hash string) {
	c := &d.prompts
	fresh, suppressed := c.see(hash)
	if !fresh {
		return
	}
	why := "nazar does not ask again on its own after a prompt was denied, not answered, or approved after the file had changed."
	if !suppressed {
		var cool cooldownError
		switch cl, err := c.claim(d.o.Now, true); {
		case err == nil:
			go func() {
				if _, _, err := d.approveStagedShown(cl, hash, nil, true); err != nil && !errors.Is(err, configstage.ErrBusy) && !errors.Is(err, errHeld) {
					d.o.Logf("config: approval: %v", err)
				}
			}()
			return
		case errors.Is(err, errPromptOpen):
			why = "nazar does not ask while another approval prompt is open, and does not ask about this change on its own later."
		case errors.As(err, &cool):
			why = "nazar does not ask for " + seconds(cool.left) + " after a prompt was denied, not answered, or approved after the file had changed, and does not ask about this change on its own later."
		default:
			d.o.Logf("config: cannot record the prompt in the vault, not asking: %v", err)
			why = "nazar could not record the prompt in the vault " + d.vault.cantRecord() + ", so it did not ask."
		}
	}
	d.warnStaged(why)
}

// blockStaged reports the staged content hash blocked without asking, as
// autoPrompt does when it may not prompt (once per content), saying why.
func (d *Daemon) blockStaged(hash, why string) {
	if fresh, _ := d.prompts.see(hash); fresh {
		d.warnStaged(why)
	}
}

// warnStaged is the blocked report of a staged content: one audit line and
// one update of the non-modal warning, saying why it got no prompt.
func (d *Daemon) warnStaged(why string) {
	count := d.prompts.countBlocked()
	d.logOp("config", audit.Blocked, stagedBlockedReason, nil)
	d.o.Platform.ShowWarning(platform.Warning{
		ID:    "config|staged",
		Title: "A change to nazar's config is waiting for approval",
		Lines: []string{
			layout.ConfigFileTilde + " changed, but the new rules are not in force:",
			why,
			"Run `nazar config check` to see the change and `nazar config apply` to approve it.",
		},
		Count: count,
	})
}

// approveStagedShown shows the login prompt for the staged change whose hash is
// hash and applies it on approval. The caller has claimed the prompt (cl);
// it is ended here whatever happens, with the outcome decided by what
// happened to the change, not by the gate's answer alone: an approval of a
// change that was no longer the file's content when it came (the file was
// rewritten while the prompt was open) or that could not be recorded
// applied nothing, so it counts as not approved and cannot re-arm the
// automatic prompt. peer is the control client that asked (nil for
// the background prompt), for the audit log. With auto, a content that got
// no prompt after all (the staged change moved on first) is forgotten
// again, so a later staging of it can still be asked about once. A content
// whose prompt was shown is remembered only when its change did not apply:
// an applied one is the active config now, and the throttle's memory
// starts over with it (loginPrompts.outcome), so the same bytes staged
// again after a later change are asked about again.
//
// The edit hold is read again once the prompt is claimed, right before it
// is shown: the caller read it before claiming (Reload, configApply), and
// an edit can stage its loosening and take the hold in between (claiming
// is a vault write). Approve's hash check does not catch that, since the
// attacker can write its content again after the edit (A → C0 → X → A).
// From the claim on, no hold can start (configEdit is refused while a
// prompt is claimed), so this read is authoritative. A change that is not
// the held one gets no prompt (errHeld): the claim is released without a
// cooldown, and the background prompt reports the content blocked with
// editHoldWhy instead of forgetting it.
//
// A login gate that failed with nothing shown (platform.ErrNotShown: no
// terminal to ask in, or a desktop with no polkit agent) is no refusal: no cooldown, and the
// automatic prompts stay on. The content stays seen, so that it is not
// asked about over and over, and the background prompt reports it blocked.
//
// It also reports whether the prompt was shown: an apply that showed
// nothing has not handled the change. Without auto, a prompt that could not
// be shown is an error with the reason (exit 4: the change stays staged).
func (d *Daemon) approveStagedShown(cl *loginClaim, hash string, peer *caller.Chain, auto bool) (bool, bool, error) {
	defer cl.close()
	asked, shown := false, false
	var dec audit.Decision
	var reason string
	ok, err := d.stager.Approve(hash, func(p configstage.Pending) (bool, error) {
		d.reloadMu.Lock()
		held := d.heldLocked()
		d.reloadMu.Unlock()
		if held != "" && held != p.Config.Hash {
			return false, errHeld
		}
		asked = true
		dec, reason, shown = d.broker.Login(platform.Prompt{
			Title:  "Allow this change to nazar's config?",
			Lines:  p.Diff.PromptLines(),
			Reason: "approve a change to " + layout.ConfigFileTilde,
			Caller: peer.PeerRef(),
		})
		return dec == audit.Approved, nil
	})
	if !asked {
		cl.release()
		switch {
		case auto && errors.Is(err, errHeld):
			// autoPrompt marked it seen and reported nothing: report it
			// now, once, and never ask about it on its own later.
			d.prompts.see(hash)
			d.warnStaged(editHoldWhy)
		case auto:
			d.prompts.unsee(hash)
		}
		return ok, false, err
	}
	applied := ok && err == nil
	if !applied {
		d.prompts.see(hash)
	}
	if shown {
		cl.end(applied)
	} else {
		cl.release()
	}
	switch {
	case applied:
		d.logOp("config", audit.Approved, "config change: "+reason, peer)
	case dec == audit.Approved && errors.Is(err, configstage.ErrStale):
		d.logOp("config", audit.Error, "config change: approved, but config.yaml changed while the prompt was open; nothing applied", peer)
	case dec == audit.Approved:
		d.logOp("config", audit.Error, "config change: approved, but it could not be applied: "+err.Error(), peer)
	default:
		d.logOp("config", dec, "config change: "+reason, peer)
	}
	switch {
	case shown:
	case auto:
		d.warnStaged("nazar could not ask for your approval: " + reason + ".")
	default:
		err = control.NewProblem(control.CodeStaged, "nazar could not ask for your approval: %s; the change stays staged", reason)
	}
	return ok, shown, err
}
