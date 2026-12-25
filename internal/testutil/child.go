package testutil

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// StartChild starts cmd with a pipe on its stdin and one on its stdout,
// and its stderr on the test's when cmd names none. It returns cmd, the
// write end of its stdin and a reader of its stdout, for the line a child
// prints once it is ready. At cleanup the stdin is closed and the child
// killed and reaped.
func StartChild(t testing.TB, cmd *exec.Cmd) (*exec.Cmd, io.WriteCloser, *bufio.Reader) {
	t.Helper()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Stderr == nil {
		cmd.Stderr = os.Stderr
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		cmd.Process.Kill()
		cmd.Wait()
	})
	return cmd, stdin, bufio.NewReader(stdout)
}

// WaitExe waits until /proc/<pid>/exe names path: until the process runs
// that file. A child is the program it was started as only once its exec
// is done, and under a binfmt_misc emulator (Rosetta in an amd64
// container on a Mac) it first runs the emulator's stub, which then
// re-execs the program: the same pid and start, another exe link for a
// moment. Linux only.
func WaitExe(t testing.TB, pid int, path string) {
	t.Helper()
	link := fmt.Sprintf("/proc/%d/exe", pid)
	var got string
	if !Poll(10*time.Second, time.Millisecond, func() bool {
		got, _ = os.Readlink(link)
		return got == path
	}) {
		t.Fatalf("process %d runs %q, want %q", pid, got, path)
	}
}
