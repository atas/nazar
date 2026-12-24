//go:build linux

// Package stdoutcase is the Linux side of internal/proctest: the two seams
// (a full ref from /proc, a pty from /dev/ptmx) and the conformance Stdout
// hook over them. Test-only code; nothing in it ships.
package stdoutcase

import (
	"fmt"
	"os"
	"testing"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/conformance"
	"github.com/atas/nazar/core/platform/linux/procfs"
	"github.com/atas/nazar/internal/proctest"
	"golang.org/x/sys/unix"
)

// Children is a table of real child processes with the Linux seams. Every
// child is killed and reaped, and every end the test keeps closed, when t
// ends.
func Children(t *testing.T) *proctest.Children {
	c := &proctest.Children{T: t, Ref: Ref, Terminal: terminal}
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

// terminal opens a pty from /dev/ptmx (O_NOCTTY: never this process's
// terminal) and returns its controller and its terminal side.
func terminal(t *testing.T) (ptmx, tty *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("no pty: %v", err)
	}
	fd := int(ptmx.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock pty: %v", err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("pty number: %v", err)
	}
	tty, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return ptmx, tty
}
