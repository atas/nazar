package testutil

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// StartChild starts cmd with a pipe on its stdin and one on its stdout,
// and its stderr on the test's when cmd names none. It returns cmd, the
// write end of its stdin and a reader of its stdout, for the line a child
// prints once it is ready (WaitLine). At cleanup the stdin is closed and the child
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

// StartKilled starts cmd and has it killed and reaped when the test ends.
func StartKilled(t testing.TB, cmd *exec.Cmd) *exec.Cmd {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	return cmd
}

// ReadLine reads one line of r, without the space around it. ok is false
// when none came within timeout; a reader that ended gives what it had.
func ReadLine(r *bufio.Reader, timeout time.Duration) (line string, ok bool) {
	got := make(chan string, 1)
	go func() {
		s, _ := r.ReadString('\n')
		got <- strings.TrimSpace(s)
	}()
	select {
	case line = <-got:
		return line, true
	case <-time.After(timeout):
		return "", false
	}
}

// WaitLine fails the test unless the next line of r is want: the line a
// child prints once it is ready.
func WaitLine(t testing.TB, r *bufio.Reader, want string) {
	t.Helper()
	if line, ok := ReadLine(r, 30*time.Second); !ok || line != want {
		t.Fatalf("the child printed %q, want %q", line, want)
	}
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
