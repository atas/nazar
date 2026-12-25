package daemon

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/configstage"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/platform"
)

// trustApp is `nazar trust --app <bundle id>` (spec 4.2, 4.8): it pins the
// team of the installed app for the bundle id, behind the login gate,
// because a pin is new trust. configstage.TrustApp refuses an app that
// can't be pinned (not installed, ambiguous, not validly signed) before
// any prompt and returns an already matching pin without one. Every value
// shown or logged comes from the config or from disk, so it is quoted
// ASCII-only; the broker cleans the prompt and the audit formatter quotes
// the line as well.
func (d *Daemon) trustApp(bundleID string, peer *caller.Chain, out control.Emitter) error {
	if bundleID == "" {
		return control.NewProblem(control.CodeUsage, "trust --app needs %s", d.trustWords().id)
	}
	q := strconv.QuoteToASCII
	var reason string
	// The claim is taken inside the approver, once TrustApp found a pin to
	// ask about; it is ended as applied below, only once the pin is written,
	// and as not applied by the deferred close on any other way out.
	var cl *loginClaim
	defer func() {
		if cl != nil {
			cl.close()
		}
	}()
	approved := false
	c, err := configstage.TrustApp(bundleID, d.trust, d.o.Platform, func(c configstage.PinChange) (bool, error) {
		pin := d.traits.PinWord // "team" on macOS, "executable hash" on Linux
		claim, err := d.claimLogin("app:"+c.BundleID, "trust --app", "not pinned", peer)
		if err != nil {
			return false, err
		}
		cl = claim
		var dec audit.Decision
		dec, reason = d.broker.Login(d.trustPrompt(c))
		d.logOp("app:"+c.BundleID, dec, fmt.Sprintf("trust --app: pin %s %s: %s", pin, q(c.Team), reason), peer)
		approved = dec == audit.Approved
		if !approved {
			cl.end(false)
		}
		return approved, nil
	})
	if err != nil && approved {
		d.logOp("app:"+c.BundleID, audit.Error, "trust --app: approved, but the pin could not be written: "+err.Error(), peer)
	}
	if err != nil {
		return d.trustProblem(bundleID, reason, err)
	}
	if cl != nil {
		cl.end(true) // the pin is written (no claim: it already matched, no prompt)
	}
	return out.Emit(control.AppPin{TypeMeta: control.Meta(control.KindAppPin), BundleID: c.BundleID, Team: c.Team,
		OldTeam: c.Old, Path: c.Path, Changed: c.Old != c.Team})
}

// trustWords words trust --app: macOS pins the team that signed an app,
// Linux the hash of its executable.
type trustWords struct {
	id  string // what names an app, with its article
	pin string // the prompt's line for the pin, before its value
	// the line for a pin that is replaced: before the old value, and why
	replaces, changed string
	scope             string // what the pin does to app: matchers
	// why an app can't be pinned
	notInstalled, several string
}

// trustWords is the words for d's platform.
func (d *Daemon) trustWords() trustWords {
	if d.traits.CodeSigning {
		return trustWords{
			id: "a bundle id", pin: "signed by team", replaces: "replaces the pinned team", changed: "the app's signer changed",
			scope:        "app: matchers for this bundle id will match only this team from now on.",
			notInstalled: "no app with this bundle id is installed",
			several:      "several installed apps have this bundle id and they are signed by different teams",
		}
	}
	return trustWords{
		id: "an app id", pin: d.traits.PinWord, replaces: "replaces the pinned " + d.traits.PinWord, changed: "the app's executable changed",
		scope:        "app: matchers for this app will match only this executable from now on.",
		notInstalled: "no app with this app id is installed",
		several:      "several installed apps have this app id, with different executables",
	}
}

// trustPrompt is the login prompt for pinning c.
func (d *Daemon) trustPrompt(c configstage.PinChange) platform.Prompt {
	q := strconv.QuoteToASCII
	pin := d.traits.PinWord // "team" on macOS, "executable hash" on Linux
	w := d.trustWords()
	lines := []string{
		"app: " + q(c.BundleID),
		"installed at " + q(c.Path),
		w.pin + " " + q(c.Team),
	}
	if c.Old != "" {
		lines = append(lines, w.replaces+" "+q(c.Old)+": "+w.changed)
	}
	lines = append(lines, w.scope)
	title := fmt.Sprintf("Trust %s %s as app %s?", pin, q(c.Team), q(c.BundleID))
	if c.Old != "" {
		title = fmt.Sprintf("Replace the pinned %s of app %s (%s → %s)?", pin, q(c.BundleID), q(c.Old), q(c.Team))
	}
	return platform.Prompt{Title: title, Lines: lines, Reason: "trust app " + q(c.BundleID)}
}

// trustProblem is what trust --app answers when pinning bundleID failed
// with err; reason is the login prompt's, when it was shown.
func (d *Daemon) trustProblem(bundleID, reason string, err error) error {
	q := strconv.QuoteToASCII
	var refused *control.Problem
	var notFound *platform.NotFoundError
	switch {
	case errors.As(err, &refused):
		return refused // the throttle refused the prompt
	case errors.Is(err, configstage.ErrNotApproved):
		return control.NewProblem(control.CodeRefused, "not pinned: %s", reason)
	case errors.As(err, &notFound):
		// The platform says why no process can match this id (Linux: a
		// desktop entry that runs a launcher or a script); the reason's
		// values are quoted by the platform.
		return control.NewProblem(control.CodeError, "app %s can't be pinned: %s", q(bundleID), notFound.Reason)
	case errors.Is(err, platform.ErrNotFound):
		return control.NewProblem(control.CodeError, "app %s can't be pinned: %s", q(bundleID), d.trustWords().notInstalled)
	case errors.Is(err, platform.ErrAmbiguous):
		return control.NewProblem(control.CodeError, "app %s can't be pinned: %s", q(bundleID), d.trustWords().several)
	}
	return control.NewProblem(control.CodeError, "%v", err)
}
