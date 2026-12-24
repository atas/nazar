//go:build linux

// Package daemon runs a helper program (swtpm, dbus-daemon) for one test
// and stops it at cleanup. Test-only code; nothing in it ships.
package daemon

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/atas/nazar/internal/testutil"
)

// Start starts cmd in its own process group, so a terminal's signals reach
// the test and not it, and stops it at cleanup.
func Start(t testing.TB, cmd *exec.Cmd) *testutil.Proc {
	t.Helper()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	p, err := testutil.Start(cmd)
	if err != nil {
		t.Fatalf("%s: %v", cmd.Path, err)
	}
	t.Cleanup(func() { Stop(p) })
	return p
}

// Stop ends a program Start started: SIGTERM, then SIGKILL after five
// seconds. It returns once the program is gone.
func Stop(p *testutil.Proc) { p.Stop(syscall.SIGTERM, 5*time.Second) }

// SharedDir is a fresh folder under /tmp, removed at cleanup, that other
// users can enter and not list: for a socket a process of another user
// connects to (the end-to-end test's agent runs as the nazar user, design
// 15.9).
func SharedDir(t testing.TB, prefix string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o711); err != nil {
		t.Fatal(err)
	}
	return dir
}
