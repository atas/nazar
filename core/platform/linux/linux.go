//go:build linux

// Package linux is platform.Platform on a Linux desktop, put together from
// its parts: keys in the TPM (tpm), the file vault the caller opens
// (vault), the login gate through polkit (polkit), the lock state through
// logind (session), the dialog gate and the block warning through the
// session helper, since the agent is not in the user's session
// (Options.Screen), processes and their execs from /proc (procfs) and
// desktop apps from their .desktop entries (desktop). It adds only what
// the parts share: the approval refs the login gate issues and the
// user-presence keys check (approvals.go), and the Traits that word the
// core's messages for Linux.
//
// New takes every outside thing explicitly: the TPM transport, the vault,
// the bus connections, the screen. Nothing here names
// /dev/tpmrm0 or opens a bus; only cmd/nazar-agent does, so a test is
// never on the host's TPM or desktop.
package linux

import (
	"errors"
	"fmt"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/linux/desktop"
	"github.com/atas/nazar/core/platform/linux/polkit"
	"github.com/atas/nazar/core/platform/linux/procfs"
	"github.com/atas/nazar/core/platform/linux/session"
	"github.com/atas/nazar/core/platform/linux/sessionlink"
	"github.com/atas/nazar/core/platform/linux/tpm"
)

// Options is everything a Platform is made of. TPM, Vault and Logind are
// required. UID is the user the agent serves, which need not be the one it
// runs as (design 15.1). Logind because with no connection no screen lock is ever seen
// and OnScreenLock's callbacks never run, which the design does not allow
// (an unknown state counts as locked: THREAT-MODEL 7.3). A connection
// that is there but cannot reach logind is fine: the state is unknown, and
// package session runs the callbacks for it. The rest may be left out, and
// then that part fails closed: no Polkit means the login gate errors, no
// Screen means the dialog gate errors and warnings are dropped.
type Options struct {
	// TPM is the open TPM transport (/dev/tpmrm0 in production, a swtpm
	// socket in tests). Required: there is no default device. The
	// Platform owns it from New on and closes it with Close.
	TPM transport.TPMCloser
	// Vault holds the TPM key blobs (tpm.VaultPrefix). Required.
	Vault platform.Vault
	// Polkit is the connection polkit is reached on: the system bus.
	Polkit *dbus.Conn
	// Logind is the connection logind is reached on: the system bus in
	// production, a private bus with a fake in tests. Required.
	Logind *dbus.Conn
	// Subject names who asks polkit, resolved on every Authenticate. nil:
	// polkit.SessionSubject of the user's display session (Session.DisplaySession).
	Subject func() (polkit.Subject, error)
	// Screen shows the dialog gate and the block warning in the user's
	// session for an agent that is not in it: the link to the session
	// helper (sessionlink.Server). nil: Confirm is an error and warnings
	// are dropped.
	Screen Screen
	// Terminal readies the caller's terminal for the login gate of a user
	// with no desktop session: the link to the terminal helper. nil: the
	// login gate needs a desktop.
	Terminal Terminal
	// DataDirs are the data dirs whose applications folders hold the
	// desktop entries. nil: desktop.DefaultDataDirs(), the system's only,
	// where an entry counts only when root alone can write it. Set (tests
	// and the nazartest build, whose entries are the test user's): the
	// entries are read whoever owns them (desktop.Index.AnyOwner).
	DataDirs []string
	// UID is the uid of the user the agent serves: the user whose
	// processes call it (procfs.NewFor), whose apps are listed, whose
	// sessions logind is asked about and who must authenticate to polkit.
	UID int
}

// Screen is what an agent outside the user's session needs from inside
// it: the Allow/Deny window of the dialog gate and the block warning.
// Confirm follows platform.Platform's contract: true only for the user's
// Allow, (false, nil) for a refusal or the timeout, an error when the
// window could not be shown. It never answers true with an error.
type Screen interface {
	Confirm(platform.Prompt) (bool, error)
	ShowWarning(platform.Warning)
}

// Terminal is what the login gate needs where there is no desktop. Login
// has polkit's text agent registered for caller, in the terminal caller
// runs in, when it returns; done takes it away and gives the terminal back.
type Terminal interface {
	Login(caller platform.ProcessRef, timeout time.Duration) (done func(), err error)
}

// Platform is platform.Platform on Linux. Every method may be called from
// any goroutine.
type Platform struct {
	// The keys in the TPM, the processes and their execs from /proc and
	// the desktop apps: their methods are the Platform's own.
	*tpm.Keys
	*procfs.Procs
	*desktop.Index

	auth      *polkit.Authority // nil: no connection to polkit
	screen    Screen            // nil: no dialog gate, no warnings
	terminal  Terminal          // nil: no login gate without a desktop
	uid       int
	session   *session.Session
	approvals approvals
}

var (
	_ Screen             = (*sessionlink.Server)(nil)
	_ Terminal           = (*sessionlink.Server)(nil)
	_ platform.Platform  = (*Platform)(nil)
	_ platform.Describer = (*Platform)(nil)
	_ platform.Exec      = (*Platform)(nil)
)

// New makes the Platform. It creates the TPM's storage root key, so it
// fails when the TPM cannot be used; nothing else is touched until a
// method is called.
func New(o Options) (*Platform, error) {
	if o.TPM == nil {
		return nil, errors.New("linux: New needs a TPM transport")
	}
	if o.Vault == nil {
		return nil, errors.New("linux: New needs a vault")
	}
	if o.Logind == nil {
		return nil, errors.New("linux: New needs a connection to logind: without one no screen lock can be seen")
	}
	p := &Platform{
		screen:   o.Screen,
		terminal: o.Terminal,
		uid:      o.UID,
		Procs:    procfs.NewFor(o.UID),
		session:  session.New(o.Logind, o.UID),
	}
	dataDirs := o.DataDirs
	if dataDirs == nil {
		dataDirs = desktop.DefaultDataDirs()
	}
	p.Index = desktop.NewIndex(dataDirs, p.Procs, o.UID)
	if o.DataDirs != nil {
		p.AnyOwner()
	}
	if o.Polkit != nil {
		subject := o.Subject
		if subject == nil {
			subject = p.displaySubject
		}
		p.auth = polkit.New(o.Polkit, o.UID, subject)
	}
	keys, err := tpm.Open(o.TPM, o.Vault, p.session.Locked, p.approvals.isLive)
	if err != nil {
		p.session.Close()
		return nil, fmt.Errorf("linux: %w", err)
	}
	p.Keys = keys
	return p, nil
}

// displaySubject is the default polkit subject: the user's display
// session, looked up on every check because it may not exist when the
// agent starts.
func (p *Platform) displaySubject() (polkit.Subject, error) {
	id, err := p.session.DisplaySession()
	if err != nil {
		return polkit.Subject{}, err
	}
	return polkit.SessionSubject(id), nil
}

// Close flushes the storage root key, closes the TPM and stops the
// session's goroutines. The bus connections stay the caller's to close.
func (p *Platform) Close() error {
	p.session.Close()
	return p.Keys.Close()
}

// Traits says this is Linux: no code signatures, and messages that name
// nazar, the password, the screen and the TPM.
func (p *Platform) Traits() platform.Traits { return platform.LinuxTraits }

// OnScreenLock is session.Session's. Every other method of
// platform.Platform, platform.Describer and platform.Exec that is not
// written out in this package is the embedded part's.
func (p *Platform) OnScreenLock(fn func()) { p.session.OnScreenLock(fn) }

// ShowWarning shows the block warning through the Screen. With none it is
// dropped.
func (p *Platform) ShowWarning(w platform.Warning) {
	if p.screen != nil {
		p.screen.ShowWarning(w)
	}
}
