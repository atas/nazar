//go:build linux && linuxe2e

package e2e

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/internal/linuxtest/pty"
	"github.com/atas/nazar/internal/testutil"
)

// TestSecretAddAtTheHiddenPrompt: `nazar secret add` typed at a terminal
// reads the value with echo off, the agent stores it behind the login gate,
// and `nazar get` gives back exactly what was typed. The terminal never
// shows it and is restored when the CLI exits.
func TestSecretAddAtTheHiddenPrompt(t *testing.T) {
	const value = "nazar-e2e-typed-4d2e"
	w := newWorld(t)

	ptmx, pts := pty.Open(t)
	before := pty.Termios(t, pts)

	w.q.Push(true)
	var out bytes.Buffer
	cmd := exec.Command(filepath.Join(bin, "nazar"), "secret", "add", "TYPED")
	cmd.Env = w.env()
	cmd.Stdin = pts
	cmd.Stdout, cmd.Stderr = &out, &out
	p, err := testutil.Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop(os.Kill, 0)

	pty.EchoOff(t, pts)
	if _, err := ptmx.WriteString(value + "\n"); err != nil {
		t.Fatal(err)
	}
	if !p.ExitedWithin(60 * time.Second) {
		t.Fatal("secret add hung")
	}
	if err := p.Err(); err != nil {
		t.Fatalf("secret add: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "value for TYPED (typing is hidden): ") || strings.Contains(out.String(), value) {
		t.Fatalf("output %q", out.String())
	}
	if *pty.Termios(t, pts) != *before {
		t.Error("the terminal was not restored")
	}

	w.approveConfig("apiVersion: nazar/v1\nkind: Config\nsecrets:\n  TYPED:\n    deliver: [stdout]\n    rules:\n      - apps: [any]\n        gate: dialog\n        scope: use\n")
	w.q.Push(true)
	if got, code := w.nazar("get", "TYPED"); code != 0 || got != value+"\n" {
		t.Fatalf("nazar get: exit %d, output %q", code, got)
	}

	if shown := pty.Shown(t, ptmx, pts); strings.Contains(shown, value) {
		t.Errorf("the terminal showed the value: %q", shown)
	}
}
