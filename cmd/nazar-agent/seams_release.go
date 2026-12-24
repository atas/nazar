//go:build linux && !nazartest

package main

// The release build's outside things: the real device, the real buses, and
// for the session helper the desktop's dialog program and session bus. No
// NAZAR_TEST_* variable is read here or anywhere else in this build.

import (
	"fmt"
	"os"

	"github.com/godbus/dbus/v5"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"

	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/platform/linux/dialog"
)

// openAgentParts opens /dev/tpmrm0 first (the one failure a person has to
// fix, so it is the one reported when nothing else is up), then one system
// bus connection each for polkit and logind (both required). The polkit
// subject stays nil: the served user's display session, looked up on every
// check. The agent opens no session bus and no dialog program: those are
// the session helper's.
func openAgentParts(sys layout.System, uid int) (parts, error) {
	tr, err := linuxtpm.Open(tpmDevice)
	if err != nil {
		return parts{}, tpmError(err)
	}
	p := parts{TPM: tr}
	fail := func(err error) (parts, error) {
		p.closeBuses()
		tr.Close()
		return parts{}, err
	}
	if p.Polkit, err = dbus.ConnectSystemBus(); err != nil {
		return fail(fmt.Errorf("can't reach the system bus, where polkit is: %v", err))
	}
	if p.Logind, err = dbus.ConnectSystemBus(); err != nil {
		return fail(fmt.Errorf("can't reach the system bus, where logind is: %v", err))
	}
	return p, nil
}

// openHelperParts is the session's side: zenity or kdialog, looked for at
// each prompt with the session's environment, and the session bus for the
// notification server (optional: no warnings without it).
func openHelperParts() helperParts {
	p := helperParts{Dialog: func() dialog.Dialog {
		// With none installed the Dialog still comes back, and its
		// Confirm is the error that says what to install.
		d, _ := dialog.Find(os.Getenv("XDG_CURRENT_DESKTOP"), os.Environ)
		return d
	}}
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		logger.Printf("no session bus (%v): block warnings will not be shown", err)
		return p
	}
	p.Notify = conn
	return p
}
