//go:build linux && linuxe2e

package e2e

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestSecretAddAtTheHiddenPrompt: `nazar secret add` typed at a terminal
// reads the value with echo off, the agent stores it behind the login gate,
// and `nazar get` gives back exactly what was typed. The terminal never
// shows it and is restored when the CLI exits.
func TestSecretAddAtTheHiddenPrompt(t *testing.T) {
	const value = "nazar-e2e-typed-4d2e"
	w := newWorld(t)

	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ptmx.Close()
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pts.Close()
	before, err := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	// Whatever the terminal shows, collected until the test ends.
	var shown bytes.Buffer
	shownDone := make(chan struct{})
	go func() {
		defer close(shownDone)
		buf := make([]byte, 4096)
		for {
			n, err := ptmx.Read(buf)
			shown.Write(buf[:n])
			if err != nil {
				return
			}
		}
	}()

	w.q.Push(true)
	var out bytes.Buffer
	cmd := exec.Command(filepath.Join(bin, "nazar"), "secret", "add", "TYPED")
	cmd.Env = w.env()
	cmd.Stdin = pts
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { _ = cmd.Process.Kill() }()

	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		tio, err := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		if tio.Lflag&unix.ECHO == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("echo never went off; output %q", out.String())
		}
	}
	if _, err := ptmx.WriteString(value + "\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("secret add: %v\n%s", err, out.String())
		}
	case <-time.After(60 * time.Second):
		t.Fatalf("secret add hung: %s", out.String())
	}
	if !strings.Contains(out.String(), "value for TYPED (typing is hidden): ") || strings.Contains(out.String(), value) {
		t.Fatalf("output %q", out.String())
	}
	after, err := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	if *after != *before {
		t.Error("the terminal was not restored")
	}

	w.approveConfig("apiVersion: nazar/v1\nkind: Config\nsecrets:\n  TYPED:\n    deliver: [stdout]\n    rules:\n      - apps: [any]\n        gate: dialog\n        scope: use\n")
	w.q.Push(true)
	if got, code := w.nazar("get", "TYPED"); code != 0 || got != value+"\n" {
		t.Fatalf("nazar get: exit %d, output %q", code, got)
	}

	pts.Close()
	ptmx.Close()
	<-shownDone
	if strings.Contains(shown.String(), value) {
		t.Errorf("the terminal showed the value: %q", shown.String())
	}
}
