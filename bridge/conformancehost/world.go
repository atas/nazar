//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/bridge/cbridge"
	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/codesign"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/daemon"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/platform/fake"
	"github.com/atas/nazar/internal/testutil"
)

// daemonWorld is one end-to-end test's daemon on realProcs, in this
// process: a temp folder with the CLI's home in it, the platform (its
// login and dialog gates allow), the audit sink, the daemon's log and the
// CLI the daemon pins by cdhash.
type daemonWorld struct {
	rp        *realProcs
	sink      *audit.MemorySink
	log       testutil.SyncBuf
	tmp, home string
	cli       string
	env       []string // the environment nazar runs the CLI with
}

// newDaemonWorld makes the folders (prefix names the one in /tmp) and the
// platform; start runs the daemon.
func newDaemonWorld(t *testing.T, b *cbridge.Bridge, prefix, cli string) *daemonWorld {
	t.Helper()
	tmp, err := os.MkdirTemp("/tmp", prefix) // short: sun_path is 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	if tmp, err = filepath.EvalSymlinks(tmp); err != nil { // /private/tmp: the platform reports realpaths
		t.Fatal(err)
	}
	w := &daemonWorld{tmp: tmp, home: filepath.Join(tmp, "home"), cli: cli, sink: &audit.MemorySink{}}
	if err := os.MkdirAll(w.home, 0o700); err != nil {
		t.Fatal(err)
	}
	f := fake.New(time.Now())
	f.SetDefaults(fake.Answer{Allow: true}, fake.Answer{Allow: true}) // login and dialog
	w.rp = &realProcs{Fake: f, b: b}
	return w
}

// start runs the daemon until the test ends and returns once its control
// socket answers. more sets what the test adds to the options, which hold
// an empty vault.
func (w *daemonWorld) start(t *testing.T, more func(o *daemon.Options)) {
	t.Helper()
	req, err := codesign.CLIRequirement("", cdhashOf(t, w.cli))
	if err != nil {
		t.Fatal(err)
	}
	o := daemon.Options{
		Platform: w.rp, Vault: fake.NewVault(), AuditSink: w.sink, Home: w.home,
		PollInterval: 50 * time.Millisecond, GateTimeout: func() time.Duration { return time.Minute },
		Logf:      func(format string, args ...any) { fmt.Fprintf(&w.log, format+"\n", args...) },
		VerifyCLI: codesign.CLIVerifier(w.rp, req),
	}
	more(&o)
	d, err := daemon.New(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); d.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		if t.Failed() {
			t.Logf("daemon log:\n%s\naudit:\n%s", w.log.String(), w.auditDump())
		}
	})
	w.waitUntil(t, "the control socket", func() bool {
		c, err := net.Dial("unix", layout.ControlSocket(w.home))
		if err == nil {
			c.Close()
		}
		return err == nil
	})
}

// nazar runs the CLI and returns its stdout and exit code.
func (w *daemonWorld) nazar(t *testing.T, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, w.cli, args...)
	cmd.Env = w.env
	cmd.WaitDelay = 5 * time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("nazar %v hung", args)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), ee.ExitCode()
	}
	if err != nil {
		t.Fatal(err)
	}
	return out.String(), 0
}

// approve writes body and waits until the daemon enforces it: it asks its
// login gate (the fake's: allow) and applies it.
func (w *daemonWorld) approve(t *testing.T, body string) {
	t.Helper()
	check := func() control.ConfigCheck {
		out, _ := w.nazar(t, "--json", "config", "check")
		var c control.ConfigCheck
		json.Unmarshal([]byte(out), &c)
		return c
	}
	before := check().ActiveHash
	p := layout.ConfigFile(w.home)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	w.waitUntil(t, "the config in force", func() bool {
		c := check()
		if !c.Valid && len(c.Problems) > 0 {
			t.Fatalf("config.yaml is not valid: %+v", c.Problems)
		}
		return c.Valid && c.Staged == nil && c.ActiveHash != before
	})
}

func (w *daemonWorld) auditDump() string { return strings.Join(w.sink.Lines(), "\n") }

func (w *daemonWorld) waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s\ndaemon log:\n%s\naudit:\n%s", what, w.log.String(), w.auditDump())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

var cdhashRE = regexp.MustCompile(`(?m)^CDHash=([0-9a-f]{40})$`)

// cdhashOf is the cdhash of the code at path, as codesign prints it.
func cdhashOf(t *testing.T, path string) string {
	t.Helper()
	out, err := exec.Command("/usr/bin/codesign", "-dvvv", path).CombinedOutput()
	m := cdhashRE.FindSubmatch(out)
	if m == nil {
		t.Fatalf("no cdhash for %s: %v\n%s", path, err, out)
	}
	return string(m[1])
}
