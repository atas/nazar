//go:build linux

package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// socketAnswers reaches the old agent's socket from the open ~/.nazar and
// follows nothing there: install --system runs it as root over a folder
// the user's programs write. A listening socket of the user's at
// run/control.sock answers. A run folder that is a link, a control.sock
// that is a link (each to a socket that does listen), a socket of another
// user's, a socket nobody listens on, a file and a missing name do not.
func TestSocketAnswersFollowsNoLink(t *testing.T) {
	// Short paths: a socket's name is at most 107 bytes.
	base, err := os.MkdirTemp("/tmp", "nzo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	uid := os.Getuid()
	listen := func(path string) {
		t.Helper()
		l, err := net.Listen("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
	}
	// old makes a ~/.nazar with a run folder, or without one, and opens it.
	n := 0
	old := func(run bool) (string, *os.File) {
		t.Helper()
		n++
		dir := filepath.Join(base, string(rune('a'+n)))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if run {
			if err := os.Mkdir(filepath.Join(dir, "run"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		f, err := openDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return dir, f
	}
	// Somewhere else, a socket that listens: what a link would lead to.
	elsewhere := filepath.Join(base, "else")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	listen(filepath.Join(elsewhere, "control.sock"))

	dir, f := old(true)
	listen(filepath.Join(dir, "run", "control.sock"))
	if !socketAnswers(f, uid) {
		t.Fatal("a listening socket of the user's at run/control.sock does not answer")
	}
	if socketAnswers(f, uid+1) {
		t.Error("a socket of another user's answers")
	}

	dir, f = old(false)
	if socketAnswers(f, uid) {
		t.Error("no run folder answers")
	}
	if err := os.Symlink(elsewhere, filepath.Join(dir, "run")); err != nil {
		t.Fatal(err)
	}
	if socketAnswers(f, uid) {
		t.Error("a run folder that is a link was followed")
	}

	dir, f = old(true)
	if socketAnswers(f, uid) {
		t.Error("no control.sock answers")
	}
	if err := os.Symlink(filepath.Join(elsewhere, "control.sock"), filepath.Join(dir, "run", "control.sock")); err != nil {
		t.Fatal(err)
	}
	if socketAnswers(f, uid) {
		t.Error("a control.sock that is a link was followed")
	}

	dir, f = old(true)
	if err := os.WriteFile(filepath.Join(dir, "run", "control.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if socketAnswers(f, uid) {
		t.Error("a regular file answers")
	}

	// A socket file nobody listens on any more.
	dir, f = old(true)
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "run", "control.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()
	if socketAnswers(f, uid) {
		t.Error("a socket nobody listens on answers")
	}
}
