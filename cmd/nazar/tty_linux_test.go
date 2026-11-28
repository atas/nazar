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
)

// openPty opens a pseudo-terminal, returning its controlling side and the
// terminal a program would have as stdin.
func openPty(t *testing.T) (ptmx, pts *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	t.Cleanup(func() { ptmx.Close() })
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock pty: %v", err)
	}
	n, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("pty number: %v", err)
	}
	pts, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the pty's terminal: %v", err)
	}
	t.Cleanup(func() { pts.Close() })
	return ptmx, pts
}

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

	_, pts := openPty(t)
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

// echoOff waits until the terminal pts has echo off (the reader has
// started) and returns its settings then.
func echoOff(t *testing.T, pts *os.File) *unix.Termios {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; {
		tio, err := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatalf("TCGETS: %v", err)
		}
		if tio.Lflag&unix.ECHO == 0 {
			return tio
		}
		if time.Now().After(deadline) {
			t.Fatal("echo never went off")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// shown is everything the terminal pts showed up to now: a marker is
// written from the program's side and the controlling side is read up to
// it, so an echo of what was typed before, which the kernel puts out
// first, is in it.
func shown(t *testing.T, ptmx, pts *os.File) string {
	t.Helper()
	const marker = "--end-of-output--"
	if _, err := pts.WriteString(marker); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		var out []byte
		buf := make([]byte, 4096)
		for !bytes.Contains(out, []byte(marker)) {
			n, err := ptmx.Read(buf)
			out = append(out, buf[:n]...)
			if err != nil {
				break
			}
		}
		got <- string(out)
	}()
	select {
	case s := <-got:
		return strings.ReplaceAll(s, marker, "")
	case <-time.After(30 * time.Second):
		t.Fatal("the terminal's output never reached the marker")
		return ""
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
	ptmx, pts := openPty(t)
	before, e := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
	if e != nil {
		t.Fatal(e)
	}
	type result struct {
		line []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		l, e := readHiddenFrom(int(pts.Fd()))
		done <- result{l, e}
	}()
	echoOff(t, pts)
	if _, e := ptmx.WriteString(typed); e != nil {
		t.Fatal(e)
	}
	var r result
	select {
	case r = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the hidden read did not return")
	}
	after, e = unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
	if e != nil {
		t.Fatal(e)
	}
	return r.line, r.err, shown(t, ptmx, pts), before, after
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
			ptmx, pts := openPty(t)
			before, _ := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
			done := make(chan error, 1)
			go func() {
				l, err := readHiddenFrom(int(pts.Fd()))
				if l != nil {
					err = fmt.Errorf("returned a value: %w", err)
				}
				done <- err
			}()
			echoOff(t, pts)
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
			after, _ := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
			if *after != *before {
				t.Errorf("the terminal was not restored")
			}
			if n := waitingInput(t, pts); n != 0 {
				t.Errorf("%d bytes left for the shell, want none", n)
			}
			out := shown(t, ptmx, pts)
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
func startSecretAdd(t *testing.T, ctty bool) (cmd *exec.Cmd, ptmx, pts *os.File, before *unix.Termios, stderr *bytes.Buffer, done chan error) {
	t.Helper()
	cli := buildNazar(t, t.TempDir())
	ptmx, pts = openPty(t)
	before, err := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	stderr = &bytes.Buffer{}
	cmd = exec.Command(cli, "secret", "add", "GH_TOKEN")
	cmd.Stdin = pts
	cmd.Stdout = stderr
	cmd.Stderr = stderr
	cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	if ctty {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done = make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	echoOff(t, pts)
	return cmd, ptmx, pts, before, stderr, done
}

func waitExit(t *testing.T, cmd *exec.Cmd, done chan error) int {
	t.Helper()
	select {
	case err := <-done:
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("secret add did not exit")
		return -1
	}
}

// TestSecretAddAtATerminalPrompts runs the real CLI with a pty as stdin,
// the path `nazar secret add NAME` takes when typed by hand on Linux: it
// asks with typing hidden, the terminal never shows the value, and the
// terminal is restored when it exits (here with no agent to send it to).
func TestSecretAddAtATerminalPrompts(t *testing.T) {
	const value = "typed-at-the-terminal"
	cmd, ptmx, pts, before, stderr, done := startSecretAdd(t, false)
	if _, err := ptmx.WriteString(value + "\n"); err != nil {
		t.Fatal(err)
	}
	code := waitExit(t, cmd, done)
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
	after, _ := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
	if *after != *before {
		t.Error("the terminal was not restored")
	}
	if out := shown(t, ptmx, pts); strings.Contains(out, value) {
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
			cmd, ptmx, pts, before, stderr, done := startSecretAdd(t, true)
			const partial = "half-typed"
			if _, err := ptmx.WriteString(partial); err != nil {
				t.Fatal(err)
			}
			// A partial line is not counted by TIOCINQ in canonical mode;
			// give the kernel a moment to take it in.
			time.Sleep(200 * time.Millisecond)
			c.stop(t, cmd, ptmx)
			if code := waitExit(t, cmd, done); code != 130 {
				t.Fatalf("exit %d, want 130; stderr %q", code, stderr.String())
			}
			after, _ := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
			if *after != *before {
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
			if out := shown(t, ptmx, pts) + stderr.String(); strings.Contains(out, partial) {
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
