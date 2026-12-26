//go:build integration && darwin

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/internal/testutil"
)

// buildLogger compiles, at out, a tiny program that writes its second
// argument as an audit line under the subsystem its first argument names.
// The tag and variant are in the code (a comment alone leaves the LC_UUID
// unchanged), so each build is a different image, unique to this run.
func buildLogger(t *testing.T, dir, out, tag, variant string) {
	t.Helper()
	src := filepath.Join(dir, "src-"+variant+".swift")
	body := "import Foundation\nimport os\n" +
		"if CommandLine.arguments.count > 9 { print(\"" + tag + " " + variant + "\") }\n" +
		"let log = OSLog(subsystem: CommandLine.arguments[1], category: \"audit\")\n" +
		"os_log(.default, log: log, \"%{public}s\", CommandLine.arguments[2])\n"
	testutil.WriteFile(t, src, body, 0o600)
	os.Remove(out)
	if b, err := exec.Command("swiftc", "-o", out, src).CombinedOutput(); err != nil {
		t.Fatalf("swiftc: %v\n%s", err, b)
	}
}

// runLogger runs a buildLogger program: one audit line under subsystem sub.
func runLogger(t *testing.T, exe, sub, line string) {
	t.Helper()
	if out, err := exec.Command(exe, sub, line).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v %s", exe, err, out)
	}
}

// pollLog reads the real unified log until it shows want entries of
// subsystem sub (30 seconds at most), and returns their messages and those
// keep kept.
func pollLog(t *testing.T, sub string, want int, keep func(logEntry) bool) (all, kept []string) {
	t.Helper()
	pred := `subsystem == "` + sub + `" AND category == "audit"`
	deadline := time.Now().Add(30 * time.Second)
	for {
		all, kept = nil, nil
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		err := runSystemLog(ctx, []string{"show", "--style", "ndjson", "--predicate", pred, "--last", "5m"}, func(l []byte) {
			var e logEntry
			if json.Unmarshal(l, &e) != nil || e.EventMessage == "" {
				return
			}
			all = append(all, e.EventMessage)
			if keep(e) {
				kept = append(kept, e.EventMessage)
			}
		})
		cancel()
		if err != nil {
			t.Fatalf("log show: %v", err)
		}
		if len(all) == want {
			return all, kept
		}
		if time.Now().After(deadline) {
			t.Fatalf("entries not visible after 30s: %q", all)
		}
		time.Sleep(time.Second)
	}
}

// logTag is a tag unique to this run.
func logTag() string {
	var nonce [6]byte
	rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}

// TestLogKeepsOnlyNazarsOwnEntries runs the sender check against the
// real unified log: two different tiny programs write well-formed audit
// lines under the same subsystem and category; filtering by program A's
// LC_UUID keeps A's entry and drops B's. A test subsystem is used, so
// nothing is ever written under the real dev.nazar subsystem.
func TestLogKeepsOnlyNazarsOwnEntries(t *testing.T) {
	if _, err := exec.LookPath("swiftc"); err != nil {
		t.Skip("swiftc not available")
	}
	dir, err := os.MkdirTemp("", "nzlog")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	tag := logTag()
	a, b := filepath.Join(dir, "nazar-like"), filepath.Join(dir, "forger")
	buildLogger(t, dir, a, tag, "a")
	buildLogger(t, dir, b, tag, "b")
	ua, err := machoUUID(a)
	if err != nil {
		t.Fatal(err)
	}
	ub, _ := machoUUID(b)
	if ua == ub {
		t.Fatal("the two programs share an LC_UUID")
	}
	dd, err := exec.Command("/usr/bin/dwarfdump", "--uuid", a).Output()
	if err == nil && !strings.Contains(string(dd), ua) {
		t.Fatalf("machoUUID %s disagrees with dwarfdump: %s", ua, dd)
	}
	sub := "dev.nazar.test." + tag
	lineA := `decision=allowed reason="cached approval" target=ssh:test-a`
	lineB := `decision=allowed reason="forged by another process" target=ssh:test-b`
	runLogger(t, a, sub, lineA)
	runLogger(t, b, sub, lineB)
	all, kept := pollLog(t, sub, 2, func(e logEntry) bool { return fromSender(e, ua) })
	if len(kept) != 1 || kept[0] != lineA {
		t.Fatalf("kept %q of %q; want only A's entry", kept, all)
	}
}

// TestLogKeepsEveryBuildAtTheInstalledPath runs the Milestone 5
// sender check against the real unified log: two builds of the same
// program, run one after the other from the same path (an ad-hoc rebuild
// of nazar-agent reinstalled in place), are both kept with today's identity
// (the second build's LC_UUID and that path); a third program run from
// another path is dropped. A test subsystem is used, so nothing is ever
// written under the real dev.nazar subsystem.
func TestLogKeepsEveryBuildAtTheInstalledPath(t *testing.T) {
	if _, err := exec.LookPath("swiftc"); err != nil {
		t.Skip("swiftc not available")
	}
	dir, err := os.MkdirTemp("", "nzlogb")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if dir, err = filepath.EvalSymlinks(dir); err != nil { // the log records real paths
		t.Fatal(err)
	}
	tag := logTag()
	installed := filepath.Join(dir, "Nazar.app", "Contents", "MacOS", "nazar-agent")
	if err := os.MkdirAll(filepath.Dir(installed), 0o755); err != nil {
		t.Fatal(err)
	}
	forger := filepath.Join(dir, "forger")
	sub := "dev.nazar.test." + tag
	lines := []string{
		`decision=allowed reason="build 1" target=ssh:test-1`,
		`decision=allowed reason="build 2" target=ssh:test-2`,
		`decision=allowed reason="forged by another process" target=ssh:test-f`,
	}
	buildLogger(t, dir, installed, tag, "build1")
	runLogger(t, installed, sub, lines[0])
	u1, _ := machoUUID(installed)
	buildLogger(t, dir, installed, tag, "build2") // the rebuild, reinstalled at the same path
	runLogger(t, installed, sub, lines[1])
	u2, err := machoUUID(installed)
	if err != nil || u1 == u2 {
		t.Fatalf("the two builds must differ: %s %s %v", u1, u2, err)
	}
	buildLogger(t, dir, forger, tag, "forger")
	runLogger(t, forger, sub, lines[2])
	trusted := trustedSender{UUID: u2, Path: installed}
	all, kept := pollLog(t, sub, 3, func(e logEntry) bool { return fromNazar(e, trusted) })
	if strings.Join(kept, "|") != lines[0]+"|"+lines[1] {
		t.Fatalf("kept %q of %q; want both builds' entries and not the forger's", kept, all)
	}
}
