//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/internal/linuxtest/pty"
	"github.com/atas/nazar/internal/testutil"
)

// TestIsTerminalOnlyForATerminal: /dev/null is a character device but not
// a terminal, so `nazar k8s ca create` run with stdin from /dev/null must
// not prompt, and `secret add` must read it as piped input. Only a real
// terminal (here a pty) answers the termios request.
func TestIsTerminalOnlyForATerminal(t *testing.T) {
	null, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if isTerminal(int(null.Fd())) {
		t.Error("/dev/null is taken for a terminal")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if isTerminal(int(r.Fd())) {
		t.Error("a pipe is taken for a terminal")
	}

	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminal(int(f.Fd())) {
		t.Error("a regular file is taken for a terminal")
	}

	_, pts := pty.Open(t)
	if !isTerminal(int(pts.Fd())) {
		t.Error("a pty is not taken for a terminal")
	}
}

// TestTermiosAnswer: only ENOTTY says "not a terminal". Any other failure
// on a character device (a seccomp sandbox answering EPERM, say) may be a
// real terminal, where reading the value would echo it, so it counts as
// one and `secret add` refuses.
func TestTermiosAnswer(t *testing.T) {
	for _, c := range []struct {
		name       string
		err        error
		charDevice bool
		want       bool
	}{
		{"answered", nil, true, true},
		{"ENOTTY on a character device, like /dev/null", unix.ENOTTY, true, false},
		{"ENOTTY on anything else", unix.ENOTTY, false, false},
		{"EPERM on a character device", unix.EPERM, true, true},
		{"EPERM on anything else", unix.EPERM, false, false},
		{"stdin closed", unix.EBADF, false, false},
	} {
		if got := termiosAnswer(c.err, func() bool { return c.charDevice }); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// waitingInput is what the terminal pts holds for the next read.
func waitingInput(t *testing.T, pts *os.File) int {
	t.Helper()
	n, err := unix.IoctlGetInt(int(pts.Fd()), unix.TIOCINQ)
	if err != nil {
		t.Fatalf("TIOCINQ: %v", err)
	}
	return n
}

// hiddenRead runs readHiddenFrom on pts, types typed once echo is off, and
// returns its result, what the terminal showed, and the terminal's
// settings before and after.
func hiddenRead(t *testing.T, typed string) (line []byte, err error, out string, before, after *unix.Termios) {
	t.Helper()
	ptmx, pts := pty.Open(t)
	before = pty.Termios(t, pts)
	type result struct {
		line []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		l, e := readHiddenFrom(int(pts.Fd()))
		done <- result{l, e}
	}()
	pty.EchoOff(t, pts)
	if _, e := ptmx.WriteString(typed); e != nil {
		t.Fatal(e)
	}
	var r result
	select {
	case r = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the hidden read did not return")
	}
	return r.line, r.err, pty.Shown(t, ptmx, pts), before, pty.Termios(t, pts)
}

// TestHiddenLineOnLinux: a line typed at the prompt is read with echo off,
// is never shown, and the terminal is as it was afterwards.
func TestHiddenLineOnLinux(t *testing.T) {
	const value = "typed-at-the-terminal"
	line, err, out, before, after := hiddenRead(t, value+"\n")
	if err != nil || string(line) != value {
		t.Fatalf("read %q, %v; want %q", line, err, value)
	}
	if strings.Contains(out, value) {
		t.Errorf("the terminal showed the value: %q", out)
	}
	if *after != *before {
		t.Errorf("the terminal was not restored: %+v, want %+v", after, before)
	}
}

// TestHiddenLineRefusesOnLinux: the same refusals as on macOS, the
// terminal restored and nothing left for the shell.
func TestHiddenLineRefusesOnLinux(t *testing.T) {
	for _, c := range []struct {
		name, typed, want string
	}{
		{"a multi-line paste", "first-line\nsecond-line\n", "more than one line"},
		{"over the limit", strings.Repeat("x", maxHiddenLine+1) + "\n", "too long"},
		{"an escape sequence", "\x1b[200~pasted\n", "escape sequence"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ptmx, pts := pty.Open(t)
			before := pty.Termios(t, pts)
			done := make(chan error, 1)
			go func() {
				l, err := readHiddenFrom(int(pts.Fd()))
				if l != nil {
					err = fmt.Errorf("returned a value: %w", err)
				}
				done <- err
			}()
			pty.EchoOff(t, pts)
			if _, err := ptmx.WriteString(c.typed); err != nil {
				t.Fatal(err)
			}
			var err error
			select {
			case err = <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("the hidden read did not return")
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err %v, want %q", err, c.want)
			}
			for _, typed := range []string{"first-line", "second-line", "xxx", "pasted"} {
				if strings.Contains(err.Error(), typed) {
					t.Errorf("the message repeats the input: %v", err)
				}
			}
			if *pty.Termios(t, pts) != *before {
				t.Errorf("the terminal was not restored")
			}
			if n := waitingInput(t, pts); n != 0 {
				t.Errorf("%d bytes left for the shell, want none", n)
			}
			out := pty.Shown(t, ptmx, pts)
			for _, typed := range []string{"first-line", "second-line", "xxx", "pasted"} {
				if strings.Contains(out, typed) {
					t.Errorf("the terminal showed the input: %q", out)
				}
			}
		})
	}
}

// TestHiddenLineAtTheLimitOnLinux: the longest line the prompt takes is
// read whole.
func TestHiddenLineAtTheLimitOnLinux(t *testing.T) {
	value := strings.Repeat("y", maxHiddenLine)
	line, err, _, _, _ := hiddenRead(t, value+"\n")
	if err != nil || string(line) != value {
		t.Fatalf("read %d bytes, %v; want %d", len(line), err, len(value))
	}
}

// TestHiddenLineEmptyOnLinux: Ctrl-D on an empty line ends it: an empty
// value, which secret add refuses as empty.
func TestHiddenLineEmptyOnLinux(t *testing.T) {
	line, err, _, before, after := hiddenRead(t, "\x04")
	if err != nil || len(line) != 0 {
		t.Fatalf("read %q, %v; want an empty line", line, err)
	}
	if *after != *before {
		t.Error("the terminal was not restored")
	}
}

// startSecretAdd runs the real CLI's `secret add GH_TOKEN` with the pty as
// stdin and, with ctty, as its controlling terminal (so Ctrl-C reaches it
// as it does at a shell), and waits for its prompt with echo off.
func startSecretAdd(t *testing.T, ctty bool) (p *testutil.Proc, ptmx, pts *os.File, before *unix.Termios, stderr *bytes.Buffer) {
	t.Helper()
	cli := buildNazar(t, t.TempDir())
	ptmx, pts = pty.Open(t)
	before = pty.Termios(t, pts)
	stderr = &bytes.Buffer{}
	cmd := exec.Command(cli, "secret", "add", "GH_TOKEN")
	cmd.Stdin = pts
	cmd.Stdout = stderr
	cmd.Stderr = stderr
	cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	if ctty {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	}
	p, err := testutil.Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Stop(os.Kill, 0) })
	pty.EchoOff(t, pts)
	return p, ptmx, pts, before, stderr
}

// exitCode waits for the CLI to exit and returns its exit code.
func exitCode(t *testing.T, p *testutil.Proc) int {
	t.Helper()
	if !p.ExitedWithin(30 * time.Second) {
		t.Fatal("secret add did not exit")
	}
	return p.Cmd.ProcessState.ExitCode()
}

// TestSecretAddAtATerminalPrompts runs the real CLI with a pty as stdin,
// the path `nazar secret add NAME` takes when typed by hand on Linux: it
// asks with typing hidden, the terminal never shows the value, and the
// terminal is restored when it exits (here with no agent to send it to).
func TestSecretAddAtATerminalPrompts(t *testing.T) {
	const value = "typed-at-the-terminal"
	p, ptmx, pts, before, stderr := startSecretAdd(t, false)
	if _, err := ptmx.WriteString(value + "\n"); err != nil {
		t.Fatal(err)
	}
	code := exitCode(t, p)
	if code == 0 || code == control.ExitUsage {
		t.Fatalf("exit %d with no agent; stderr %q", code, stderr.String())
	}
	got := stderr.String()
	if !strings.Contains(got, "value for GH_TOKEN (typing is hidden): ") || strings.Contains(got, "no hidden prompt") {
		t.Errorf("stderr: %q", got)
	}
	if strings.Contains(got, value) {
		t.Errorf("stderr has the value: %q", got)
	}
	if *pty.Termios(t, pts) != *before {
		t.Error("the terminal was not restored")
	}
	if out := pty.Shown(t, ptmx, pts); strings.Contains(out, value) {
		t.Errorf("the terminal showed the value: %q", out)
	}
}

// TestSecretAddInterruptedAtThePrompt: Ctrl-C at the terminal and the
// signals a session's end sends stop the CLI with exit 130, the terminal
// restored and what was typed so far discarded, never shown.
func TestSecretAddInterruptedAtThePrompt(t *testing.T) {
	for _, c := range []struct {
		name string
		stop func(t *testing.T, cmd *exec.Cmd, ptmx *os.File)
	}{
		{"Ctrl-C", func(t *testing.T, _ *exec.Cmd, ptmx *os.File) {
			if _, err := ptmx.WriteString("\x03"); err != nil {
				t.Fatal(err)
			}
		}},
		{"SIGTERM", func(t *testing.T, cmd *exec.Cmd, _ *os.File) { _ = cmd.Process.Signal(syscall.SIGTERM) }},
		{"SIGHUP", func(t *testing.T, cmd *exec.Cmd, _ *os.File) { _ = cmd.Process.Signal(syscall.SIGHUP) }},
		{"SIGQUIT", func(t *testing.T, cmd *exec.Cmd, _ *os.File) { _ = cmd.Process.Signal(syscall.SIGQUIT) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, ptmx, pts, before, stderr := startSecretAdd(t, true)
			const partial = "half-typed"
			if _, err := ptmx.WriteString(partial); err != nil {
				t.Fatal(err)
			}
			// A partial line is not counted by TIOCINQ in canonical mode;
			// give the kernel a moment to take it in.
			time.Sleep(200 * time.Millisecond)
			c.stop(t, p.Cmd, ptmx)
			if code := exitCode(t, p); code != 130 {
				t.Fatalf("exit %d, want 130; stderr %q", code, stderr.String())
			}
			if *pty.Termios(t, pts) != *before {
				t.Error("the terminal was not restored")
			}
			// The shell's next line: only its own newline is waiting if
			// what was typed at the prompt was discarded.
			if _, err := ptmx.WriteString("\n"); err != nil {
				t.Fatal(err)
			}
			for deadline := time.Now().Add(30 * time.Second); waitingInput(t, pts) == 0; {
				if time.Now().After(deadline) {
					t.Fatal("the terminal never took the newline")
				}
				time.Sleep(5 * time.Millisecond)
			}
			if n := waitingInput(t, pts); n != 1 {
				t.Errorf("%d bytes waiting for the shell, want 1 (its newline): the typed bytes were kept", n)
			}
			if out := pty.Shown(t, ptmx, pts) + stderr.String(); strings.Contains(out, partial) {
				t.Errorf("the typed bytes were shown: %q", out)
			}
		})
	}
}

// TestBuiltCLIHelpOffersThePrompt: main wires the switch, so the real CLI's
// help on Linux offers the hidden prompt.
func TestBuiltCLIHelpOffersThePrompt(t *testing.T) {
	cli := buildNazar(t, t.TempDir())
	cmd := exec.Command(cli, "secret", "add", "--help")
	cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), "typed at a hidden prompt") || strings.Contains(string(out), "no hidden prompt") {
		t.Errorf("secret add --help:\n%s", out)
	}
}

// TestSecretAddWithStdinFromDevNull runs the real CLI with stdin from
// /dev/null, a character device but no terminal: that is piped input with
// nothing in it, so the value is empty, not a refusal to read a terminal.
func TestSecretAddWithStdinFromDevNull(t *testing.T) {
	cli := buildNazar(t, t.TempDir())
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()

	var stderr bytes.Buffer
	cmd := exec.Command(cli, "secret", "add", "GH_TOKEN")
	cmd.Stdin = null
	cmd.Stderr = &stderr
	cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	err = cmd.Run()

	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != control.ExitUsage {
		t.Fatalf("exit: %v, want %d; stderr %q", err, control.ExitUsage, stderr.String())
	}
	if got := stderr.String(); !strings.Contains(got, "the value is empty") || strings.Contains(got, "no hidden prompt") {
		t.Fatalf("stderr: %q, want the value called empty, not a terminal refusal", got)
	}
}
