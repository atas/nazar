package launchagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/internal/testutil"
)

// world is a bin folder with a nazar-agent link into version 1 of a
// package, as Homebrew lays it out, and a second version to move it to.
type world struct {
	dir, link, v1, v2 string
	now               time.Time
	w                 *Watch
}

func newWorld(t *testing.T) *world {
	t.Helper()
	dir := testutil.RealShortDir(t)
	s := &world{dir: dir, link: filepath.Join(dir, "bin", "nazar-agent"), now: time.Unix(1000, 0)}
	for _, v := range []string{"1", "2"} {
		testutil.Script(t, filepath.Join(dir, v, "nazar-agent"))
	}
	s.v1, s.v2 = filepath.Join(dir, "1", "nazar-agent"), filepath.Join(dir, "2", "nazar-agent")
	if err := os.Mkdir(filepath.Dir(s.link), 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.Symlink(t, s.v1, s.link)
	w, err := NewWatch(s.link, s.v1)
	if err != nil {
		t.Fatal(err)
	}
	w.now = func() time.Time { return s.now }
	s.w = w
	return s
}

func (s *world) check(t *testing.T, what string, want State) {
	t.Helper()
	if got := s.w.Check(); got != want {
		t.Fatalf("%s: state %d, want %d", what, got, want)
	}
}

func remove(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
}

// An upgrade: the package manager removes the link and the old version,
// then points the link at the new one. The agent waits while the link
// dangles and is told to restart once it names another program.
func TestWatchSeesARepointedLinkAndWaitsOnADanglingOne(t *testing.T) {
	s := newWorld(t)
	s.check(t, "the link names this agent", Running)
	remove(t, s.link)
	testutil.Symlink(t, filepath.Join(s.dir, "3", "nazar-agent"), s.link)
	s.check(t, "dangling link, own file still there", Running)
	remove(t, s.v1)
	s.now = s.now.Add(Grace - time.Second)
	s.check(t, "dangling link, own file gone, inside the grace period", Running)
	remove(t, s.link)
	testutil.Symlink(t, s.v2, s.link)
	s.check(t, "the link names the new version", Replaced)
}

// What the link names must be a program: a folder or a plain file is not
// one to restart into.
func TestWatchIgnoresALinkToSomethingThatIsNoProgram(t *testing.T) {
	s := newWorld(t)
	plain := filepath.Join(s.dir, "notes.txt")
	testutil.WriteFile(t, plain, "x", 0o644)
	for _, target := range []string{s.dir, plain} {
		remove(t, s.link)
		testutil.Symlink(t, target, s.link)
		s.check(t, target, Running)
	}
}

// A path that is the agent's own file (no link): a new build written over
// it is another program too.
func TestWatchSeesItsOwnPathReplaced(t *testing.T) {
	s := newWorld(t)
	w, err := NewWatch(s.v1, s.v1)
	if err != nil {
		t.Fatal(err)
	}
	if got := w.Check(); got != Running {
		t.Fatalf("state %d", got)
	}
	// The new build exists before the old one goes, so the filesystem
	// cannot give it the old one's file number.
	testutil.Script(t, s.v1+".new")
	if err := os.Rename(s.v1+".new", s.v1); err != nil {
		t.Fatal(err)
	}
	if got := w.Check(); got != Replaced {
		t.Fatalf("after a new build: state %d, want Replaced", got)
	}
}

// An uninstall: Gone only once the link and the agent's own file have both
// been gone for the whole grace period, and the count starts again when
// either comes back.
func TestWatchIsGoneOnlyAfterTheGracePeriodWithBothGone(t *testing.T) {
	s := newWorld(t)
	remove(t, s.link)
	s.check(t, "only the link is gone", Running)
	s.now = s.now.Add(2 * Grace)
	s.check(t, "only the link is gone, for a long time", Running)
	remove(t, s.v1)
	s.check(t, "both gone, first seen", Running)
	s.now = s.now.Add(Grace - time.Second)
	s.check(t, "both gone, a second short of the grace period", Running)

	testutil.Symlink(t, s.dir, s.link) // the path is back (as something else)
	s.check(t, "the path is back", Running)
	remove(t, s.link)
	s.check(t, "gone again", Running)
	s.now = s.now.Add(Grace - time.Second)
	s.check(t, "gone again: the count started again", Running)
	s.now = s.now.Add(time.Second)
	s.check(t, "both gone for the grace period", Gone)
}

func TestRunReturnsTheFirstStateThatIsNotRunning(t *testing.T) {
	s := newWorld(t)
	remove(t, s.link)
	testutil.Symlink(t, s.v2, s.link)
	limit, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	if got := s.w.Run(limit, time.Millisecond); got != Replaced {
		t.Fatalf("state %d, want Replaced", got)
	}
	testutil.Symlink(t, s.v1, s.link+".new")
	if err := os.Rename(s.link+".new", s.link); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if got := s.w.Run(ctx, time.Millisecond); got != Running {
		t.Fatalf("state %d, want Running when the context ends", got)
	}
}

func TestNewWatchNeedsTheAgentsFile(t *testing.T) {
	if _, err := NewWatch("/nonexistent/link", "/nonexistent/nazar-agent"); err == nil {
		t.Fatal("a watch for a file that is not there")
	}
}

// Remove removes the plist that starts the program and boots the job out;
// a plist that starts another program, a missing one and a bad label are
// left alone, and launchctl is not run.
func TestRemoveOnlyThePlistThatStartsTheProgram(t *testing.T) {
	home := testutil.ShortDir(t)
	const label = "dev.nazar.test.r1"
	plist := PlistPath(home, label)
	if want := filepath.Join(home, "Library", "LaunchAgents", label+".plist"); plist != want {
		t.Fatalf("plist path %q, want %q", plist, want)
	}
	if err := os.MkdirAll(filepath.Dir(plist), 0o755); err != nil {
		t.Fatal(err)
	}
	var calls []string
	launchctl := func(args ...string) error { calls = append(calls, strings.Join(args, " ")); return nil }
	const program = "/opt/pkg/bin/A&B/nazar-agent"

	if err := Remove(home, label, program, 501, launchctl); err == nil {
		t.Fatal("no plist: no error")
	}
	for _, other := range []string{"/opt/pkg/bin/A&B/nazar-agent2", "/elsewhere/nazar-agent", program + "/x"} {
		testutil.WriteFile(t, plist, string(Plist(label, other)), 0o644)
		if err := Remove(home, label, program, 501, launchctl); err == nil {
			t.Fatalf("a plist that starts %s was taken for ours", other)
		}
		if _, err := os.Stat(plist); err != nil {
			t.Fatalf("a plist that starts %s was removed: %v", other, err)
		}
	}
	testutil.WriteFile(t, plist, string(Plist(label, program)), 0o644)
	if err := Remove(home, "../"+label, program, 501, launchctl); err == nil {
		t.Fatal("a label with a path in it was accepted")
	}
	if len(calls) != 0 {
		t.Fatalf("launchctl ran: %q", calls)
	}

	if err := Remove(home, label, program, 501, launchctl); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(plist); !os.IsNotExist(err) {
		t.Fatalf("plist still there: %v", err)
	}
	if len(calls) != 1 || calls[0] != "bootout gui/501/"+label {
		t.Fatalf("launchctl %q", calls)
	}

	// launchctl's error is reported (the caller then exits by itself).
	testutil.WriteFile(t, plist, string(Plist(label, program)), 0o644)
	boom := errors.New("boom")
	if err := Remove(home, label, program, 501, func(...string) error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
}

func TestValidLabel(t *testing.T) {
	for l, want := range map[string]bool{"dev.nazar.agent": true, "dev.nazar.test-x1": true, "": false, "0": true,
		"a/b": false, "../x": false, "a b": false, strings.Repeat("a", 129): false} {
		if ValidLabel(l) != want {
			t.Errorf("ValidLabel(%q) = %v", l, !want)
		}
	}
}

// A build written over the agent's file in place keeps the file's number:
// it is another program all the same.
func TestWatchSeesItsOwnFileWrittenOver(t *testing.T) {
	s := newWorld(t)
	w, err := NewWatch(s.v1, s.v1)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.v1, []byte("#!/bin/sh\nexit 0 # a new build\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := w.Check(); got != Replaced {
		t.Fatalf("after a build written in place: state %d, want Replaced", got)
	}
}
