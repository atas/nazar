package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atas/nazar/bridge/cbridge/cfake"
	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/launchagent"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/platform/fake"
	"github.com/atas/nazar/internal/testutil"
)

// launchWorld starts the core as an agent that launchd started through a
// link (bin/nazar-agent, to version 1 of a package) under a test label,
// with the watch's seams replaced: nothing exits, and launchctl is
// recorded, never run.
type launchWorld struct {
	home, link, v1, v2, ctl string
	exited                  chan int
	mu                      sync.Mutex
	launchctl               []string
	ctlAtExit               bool // the control socket was still there when the agent left
}

const testLabel = "dev.nazar.test.watch"

func startLaunchWorld(t *testing.T, grace time.Duration) *launchWorld {
	t.Helper()
	home := testutil.RealShortDir(t)
	w := &launchWorld{home: home, link: filepath.Join(home, "bin", "nazar-agent"), ctl: layout.ControlSocket(home),
		v1: filepath.Join(home, "1", "nazar-agent"), v2: filepath.Join(home, "2", "nazar-agent"), exited: make(chan int, 1)}
	testutil.Script(t, w.v1)
	testutil.Script(t, w.v2)
	if err := os.Mkdir(filepath.Dir(w.link), 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.Symlink(t, w.v1, w.link)

	old := launchSeams
	t.Cleanup(func() {
		stop()
		launchSeams = old
	})
	launchSeams = launchWatch{
		every: 5 * time.Millisecond,
		grace: grace,
		arg0:  func() string { return w.link },
		label: func() string { return testLabel },
		exe:   func() (string, error) { return w.v1, nil },
		exit: func(code int) {
			_, err := os.Stat(w.ctl)
			w.mu.Lock()
			w.ctlAtExit = err == nil
			w.mu.Unlock()
			w.exited <- code
		},
		launchctl: func(args ...string) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.launchctl = append(w.launchctl, strings.Join(args, " "))
			return errors.New("not run in tests")
		},
	}
	if st := start(cfake.Install(fake.New(time.Now()), fake.NewVault(), &audit.MemorySink{}), home); st != 0 {
		t.Fatalf("start: status %d", st)
	}
	waitFor(t, func() bool { _, err := os.Stat(w.ctl); return err == nil })
	return w
}

func (w *launchWorld) exit(t *testing.T) int {
	t.Helper()
	select {
	case code := <-w.exited:
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.ctlAtExit {
			t.Error("the agent left before the core had stopped")
		}
		return code
	case <-time.After(10 * time.Second):
		t.Fatal("the agent did not leave")
		return 0
	}
}

func (w *launchWorld) calls() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.launchctl...)
}

func (w *launchWorld) stays(t *testing.T) {
	t.Helper()
	select {
	case code := <-w.exited:
		t.Fatalf("the agent left with status %d", code)
	case <-time.After(150 * time.Millisecond):
	}
}

// An upgrade moves the link the agent was started through: the agent
// waits while it dangles, then stops the core and leaves with a status
// launchd restarts it for. Its LaunchAgent is not touched.
func TestAgentLeavesForTheProgramItsLaunchLinkNamesNow(t *testing.T) {
	w := startLaunchWorld(t, launchagent.Grace)
	plist := launchagent.PlistPath(w.home, testLabel)
	testutil.WriteFile(t, plist, string(launchagent.Plist(testLabel, w.link)), 0o644)
	w.stays(t)
	if err := os.Remove(w.link); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(w.v1); err != nil {
		t.Fatal(err)
	}
	w.stays(t) // in the middle of the upgrade
	testutil.Symlink(t, w.v2, w.link)
	if code := w.exit(t); code != restartStatus || code == 0 {
		t.Fatalf("exit status %d, want %d", code, restartStatus)
	}
	if _, err := os.Stat(plist); err != nil {
		t.Fatalf("the LaunchAgent was removed on an upgrade: %v", err)
	}
	if c := w.calls(); len(c) != 0 {
		t.Fatalf("launchctl ran: %q", c)
	}
}

// An uninstall without `nazar uninstall`: once the link and the agent's
// file have been gone for the grace period, the agent removes its own
// LaunchAgent, boots itself out and leaves with status 0.
func TestAgentRemovesItsLaunchAgentWhenItsFilesAreGone(t *testing.T) {
	w := startLaunchWorld(t, 300*time.Millisecond)
	plist := launchagent.PlistPath(w.home, testLabel)
	testutil.WriteFile(t, plist, string(launchagent.Plist(testLabel, w.link)), 0o644)
	other := launchagent.PlistPath(w.home, "dev.nazar.test.other")
	testutil.WriteFile(t, other, string(launchagent.Plist("dev.nazar.test.other", w.link)), 0o644)
	gone := time.Now()
	for _, p := range []string{w.link, w.v1} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	w.stays(t) // inside the grace period
	if _, err := os.Stat(plist); err != nil {
		t.Fatalf("the LaunchAgent went before the grace period: %v", err)
	}
	if code := w.exit(t); code != 0 {
		t.Fatalf("exit status %d, want 0 (launchd must not start it again)", code)
	}
	if d := time.Since(gone); d < 300*time.Millisecond {
		t.Fatalf("left after %v, before the grace period", d)
	}
	if _, err := os.Stat(plist); !os.IsNotExist(err) {
		t.Fatalf("the LaunchAgent is still there: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatalf("another LaunchAgent was removed: %v", err)
	}
	if c, want := w.calls(), "bootout gui/"+strconv.Itoa(os.Getuid())+"/"+testLabel; len(c) != 1 || c[0] != want {
		t.Fatalf("launchctl %q, want %q", c, want)
	}
}

// A LaunchAgent that starts another program is not this agent's to
// remove: it is left alone and the agent keeps running.
func TestAgentLeavesAnotherProgramsLaunchAgentAlone(t *testing.T) {
	w := startLaunchWorld(t, 20*time.Millisecond)
	plist := launchagent.PlistPath(w.home, testLabel)
	testutil.WriteFile(t, plist, string(launchagent.Plist(testLabel, w.v2)), 0o644)
	for _, p := range []string{w.link, w.v1} {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	w.stays(t)
	if _, err := os.Stat(plist); err != nil {
		t.Fatalf("another program's LaunchAgent was removed: %v", err)
	}
	if _, err := os.Stat(w.ctl); err != nil {
		t.Fatalf("the core stopped: %v", err)
	}
	if c := w.calls(); len(c) != 0 {
		t.Fatalf("launchctl ran: %q", c)
	}
}
