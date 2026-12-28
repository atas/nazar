//go:build linux

package main

// The session helper, `nazar-agent session` (design 15.4). The agent runs
// as the nazar system user, outside the desktop session, so it can open no
// window there. The helper runs as the user, inside the session, started
// by the user unit nazar-session.service. It connects to the agent's
// session socket and serves three requests (core/platform/linux/
// sessionlink): show the Allow/Deny window, show the block notification,
// hand over the text of ~/.ssh/known_hosts.
//
// It is not trusted with anything. It gets prompt text and returns yes or
// no. A program running as the user can run a helper of its own, drive
// this one or press the button, so the dialog gate stops a program that
// asks, not one that attacks (design 15.10). Only the login gate, which
// the agent asks polkit for, holds against code running as the user.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/atas/nazar/core/boundedio"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/peertrust"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/linux/dialog"
	"github.com/atas/nazar/core/platform/linux/session"
	"github.com/atas/nazar/core/platform/linux/sessionlink"
	"github.com/atas/nazar/core/platform/linux/terminal"
	"github.com/atas/nazar/core/ssh/knownhosts"
	"github.com/atas/nazar/core/unixsock"
)

// helperParts are the helper's outside things: openHelperParts (one per
// build) gives them. Dialog finds the dialog program at each prompt, so
// installing one needs no restart; with none its Confirm is an error that
// says what to install. Notify is the session bus, nil when there is none
// (warnings are then dropped).
type helperParts struct {
	Dialog func() dialog.Dialog
	Notify *dbus.Conn
}

// readKnownHosts is the text of ~/.ssh/known_hosts under home. A missing
// file is empty. A file past the cap is an error: a part of it would name
// hosts wrongly.
func readKnownHosts(home string) ([]byte, error) {
	f, err := os.Open(filepath.Join(home, ".ssh", "known_hosts"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return []byte{}, nil
		}
		return nil, err
	}
	defer f.Close()
	data, err := boundedio.ReadAll(f, knownhosts.MaxFileSize)
	if errors.Is(err, boundedio.ErrTooLarge) {
		return nil, fmt.Errorf("known_hosts is larger than %d bytes", knownhosts.MaxFileSize)
	}
	if err != nil {
		return nil, err
	}
	return data, nil
}

// socketWait is how long the helper waits between two tries for a session
// socket that is not there yet.
var socketWait = 500 * time.Millisecond

// dialAgent connects to socket, one of the agent's two for helpers. With no state folder
// nazar is not set up for this user, and the answer is nil with no error.
// With one, the agent is this user's and a missing socket means it is not
// up yet: at boot, or between a crash and its unit starting it again. The
// agent makes the socket last, after the TPM, the buses and the vault. So
// the helper waits for it, as long as it takes, and ends only with ctx.
// Giving up here would leave the session with no helper until the next
// login: the dialog gate fails and block warnings are dropped.
func dialAgent(ctx context.Context, sys layout.System, socket string) (*net.UnixConn, error) {
	for {
		if _, err := os.Stat(sys.State); errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return nil, nil
		}
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: socket, Net: "unix"})
		if err == nil {
			return c, nil
		}
		// No file: the agent is not up. A file nobody listens on: an agent
		// that died left it.
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) && !errors.Is(err, syscall.ECONNREFUSED) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(socketWait):
		}
	}
}

// helper is one of the two programs that serve the agent as the user: name
// is what its errors call it, socket where the agent listens for it, and
// handlers what it does (stop ends what they use).
type helper struct {
	name     string
	socket   func(layout.System) string
	handlers func(home string) (h sessionlink.Handlers, stop func())
}

// helpers are the helpers by nazar-agent's argument. The session helper
// needs a desktop and is the only part of nazar that does. The terminal
// helper runs wherever the user is logged in (core/platform/linux/terminal).
var helpers = map[string]helper{
	"session":  {"session helper", layout.System.SessionSocket, sessionHandlers},
	"terminal": {"terminal helper", layout.System.TerminalSocket, terminalHandlers},
}

func sessionHandlers(home string) (sessionlink.Handlers, func()) {
	p := openHelperParts()
	notifier := session.NewNotifier(p.Notify)
	stop := func() {
		notifier.Close()
		if p.Notify != nil {
			p.Notify.Close()
		}
	}
	return sessionlink.Handlers{
		Confirm:    func(prompt platform.Prompt) (bool, error) { return p.Dialog().Confirm(prompt) },
		Warn:       notifier.ShowWarning,
		KnownHosts: func() ([]byte, error) { return readKnownHosts(home) },
	}, stop
}

func terminalHandlers(home string) (sessionlink.Handlers, func()) {
	return sessionlink.Handlers{
		Login:      terminal.New().Login,
		KnownHosts: func() ([]byte, error) { return readKnownHosts(home) },
	}, func() {}
}

// helperMain is `nazar-agent session` or `nazar-agent terminal`. With no state folder nazar is not
// set up for this user, and the helper ends quietly with exit 0. With no
// socket yet it waits for the agent. A listener that is not the
// nazar user's agent gets nothing. Once the link is up the helper serves
// until it is lost, which is exit 1 so that its unit starts it again, or
// until SIGTERM, which is exit 0.
func helperMain(h helper, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintln(stderr, "nazar-agent:", err)
		return 1
	}
	uid := getuid()
	if uid == 0 {
		return fail(errHelperRoot)
	}
	home, err := lookupHome(uid)
	if err != nil {
		return fail(err)
	}
	sys := systemFor(uid)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	c, err := dialAgent(ctx, sys, h.socket(sys))
	if ctx.Err() != nil {
		if c != nil {
			c.Close()
		}
		return 0
	}
	if err != nil {
		return fail(fmt.Errorf("%s: %v", h.name, err))
	}
	if c == nil {
		return 0
	}
	defer c.Close()
	// Before a byte is sent or read: the listener is the nazar user's.
	record := trustDir(sys)
	if err := unixsock.WithFD(c, func(fd int) error { return peertrust.CheckAgent(fd, record, uid) }); err != nil {
		return fail(fmt.Errorf("%s: %v", h.name, err))
	}
	handlers, stopHandlers := h.handlers(home)
	defer stopHandlers()
	err = sessionlink.Run(ctx, c, handlers)
	if ctx.Err() != nil {
		return 0
	}
	return fail(fmt.Errorf("%s: the link to nazar-agent was lost: %v", h.name, err))
}
