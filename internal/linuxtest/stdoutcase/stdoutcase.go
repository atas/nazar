//go:build linux

// Package stdoutcase is the Linux side of internal/proctest: the two seams
// (a full ref from /proc, a pty from internal/linuxtest/pty) and the conformance Stdout
// hook over them. Test-only code; nothing in it ships.
package stdoutcase

import (
	"os"
	"testing"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/conformance"
	"github.com/atas/nazar/core/platform/linux/procfs"
	"github.com/atas/nazar/internal/linuxtest/pty"
	"github.com/atas/nazar/internal/proctest"
)

// Children is a table of real child processes with the Linux seams. Every
// child is killed and reaped, and every end the test keeps closed, when t
// ends.
func Children(t *testing.T) *proctest.Children {
	c := &proctest.Children{T: t, Ref: Ref, Terminal: func(t *testing.T) (ptmx, tty *os.File) { return pty.Open(t) }}
	t.Cleanup(c.KillAll)
	return c
}

// Start sets up c and returns the writer (the process whose fd 1 the case
// set up, a child of this process) and the reader (this process), both as
// full refs. The children live until t ends; for StdoutGone the writer has
// exited and been reaped before Start returns.
func Start(t *testing.T, c conformance.StdoutCase) (writer, reader platform.ProcessRef) {
	t.Helper()
	return Children(t).Stdout(t, c)
}

// Ref is the full ref of a live process, from /proc, as the Linux platform
// forms it.
func Ref(t *testing.T, pid int) platform.ProcessRef {
	t.Helper()
	st, err := procfs.ReadStat(pid)
	if err != nil {
		t.Fatalf("stat of %d: %v", pid, err)
	}
	return platform.ProcessRef{PID: pid, Generation: procfs.Generation(st.StartTicks)}
}
