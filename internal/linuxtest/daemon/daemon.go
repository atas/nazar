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
)

// Proc is a started program.
type Proc struct {
	// Exited closes when the program has exited and been reaped.
	Exited chan struct{}
	cmd    *exec.Cmd
	err    error
}

// Start starts cmd in its own process group, so a terminal's signals reach
// the test and not it, and stops it at cleanup.
func Start(t testing.TB, cmd *exec.Cmd) *Proc {
	t.Helper()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("%s: %v", cmd.Path, err)
	}
	p := &Proc{Exited: make(chan struct{}), cmd: cmd}
	go func() { p.err = cmd.Wait(); close(p.Exited) }()
	t.Cleanup(p.Stop)
	return p
}

// Err is what Wait returned. Call it only once Exited has closed.
func (p *Proc) Err() error { return p.err }

// Stop ends the program: SIGTERM, then SIGKILL after five seconds. It
// returns once the program is gone.
func (p *Proc) Stop() {
	select {
	case <-p.Exited:
		return
	default:
	}
	p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.Exited:
	case <-time.After(5 * time.Second):
		p.cmd.Process.Kill()
		<-p.Exited
	}
}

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
