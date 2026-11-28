//go:build linux

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/loaders"
)

// The agent refuses to run as root before it looks anything up: polkit
// approves root without asking, so no gate would mean anything, and the
// keys would be made in root's name.
func TestAgentRefusesRoot(t *testing.T) {
	defer func(u func() int, h func(int) (string, error)) { getuid, lookupHome = u, h }(getuid, lookupHome)
	getuid = func() int { return 0 }
	lookupHome = func(int) (string, error) {
		t.Error("the home was looked up for root")
		return "", errors.New("no")
	}
	var stderr bytes.Buffer
	if code := agentMain(&stderr); code != 1 {
		t.Fatalf("exit %d, want 1; stderr %q", code, stderr.String())
	}
	if got := stderr.String(); !strings.HasPrefix(got, "nazar-agent: ") || !strings.Contains(got, "root") {
		t.Fatalf("stderr %q does not say it refuses root", got)
	}
}

// The loaders are written under ~/.nazar/loaders when the agent starts, and
// the daemon gets that folder by its real path. When they can't be written
// the folder is "", which turns nazar run off and nothing else.
func TestLoaderDir(t *testing.T) {
	real := t.TempDir()
	if r, err := filepath.EvalSymlinks(real); err == nil {
		real = r
	}
	home := filepath.Join(real, "home")
	if err := layout.Prepare(mkdir(t, home)); err != nil {
		t.Fatal(err)
	}
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	want := filepath.Join(home, ".nazar", "loaders")
	if got := loaderDir(home, logf); got != want || len(logged) != 0 {
		t.Fatalf("loaderDir = %q (%q), want %q", got, logged, want)
	}
	for name, body := range map[string]string{"node/env.cjs": loaders.Node, "python/sitecustomize.py": loaders.Python} {
		if b, err := os.ReadFile(filepath.Join(want, name)); err != nil || string(b) != body {
			t.Fatalf("%s is not the loader this agent was built with: %v", name, err)
		}
	}
	// A home reached through a link: the real path.
	link := filepath.Join(real, "link")
	if err := os.Symlink(home, link); err != nil {
		t.Fatal(err)
	}
	if got := loaderDir(link, logf); got != want {
		t.Fatalf("loaderDir through a link = %q, want %q", got, want)
	}
	// No ~/.nazar to write into.
	if got := loaderDir(filepath.Join(real, "absent"), logf); got != "" || len(logged) != 1 || !strings.Contains(logged[0], "nazar run is off") {
		t.Fatalf("loaderDir with no home = %q, logged %q", got, logged)
	}
}

func mkdir(t *testing.T, dir string) string {
	t.Helper()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
