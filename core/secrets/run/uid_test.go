package run

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The agent as its own user, serving another (design 15.5): "can the user
// move this folder" is answered from the parent's owner and mode.
func TestMovableByOwnerAndMode(t *testing.T) {
	for _, c := range []struct {
		owner uint32
		mode  uint32
		want  bool
	}{
		{1000, 0o700, true},  // the user's own: they can make it writable
		{1000, 0o555, true},  // the same
		{0, 0o755, false},    // root's, nobody else writes
		{0, 0o711, false},    // the same
		{1001, 0o750, false}, // another user's, nobody else writes
		{0, 0o775, true},     // group-writable: the user may be in the group
		{0, 0o757, true},     // open to all
		{0, 0o1777, true},    // /tmp: sticky is not told apart, so movable
	} {
		if got := movableBy(1000, c.owner, c.mode); got != c.want {
			t.Errorf("owner %d mode %o: movable %v, want %v", c.owner, c.mode, got, c.want)
		}
	}
}

// With a UID that is not this process's, PinAbove pins the folders that
// user could move and skips the ones only someone else can change.
func TestPinAboveForAnotherUser(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	base, err := os.MkdirTemp("/tmp", "nzu")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	if base, err = filepath.EvalSymlinks(base); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(base, "open")
	dir := filepath.Join(open, "in", "loaders")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	paths := func(r *Resolver) string {
		t.Helper()
		pins, err := r.PinAbove(filepath.Join(dir, "node"))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range pins {
			if !f.Dir {
				t.Fatalf("%s pinned as a file", f.Path)
			}
			got = append(got, f.Path)
		}
		return strings.Join(got, ":")
	}
	// Another user: base, "in" and the test's folders are this process's,
	// with no write bit for others, so that user can't move what is in
	// them. "open" is writable by all, so "in" can be moved. base is in
	// /tmp, which is writable by all.
	other := &Resolver{UID: os.Geteuid() + 1}
	if got, want := paths(other), filepath.Join(open, "in")+":"+base; got != want {
		t.Errorf("for another user PinAbove = %q, want %q", got, want)
	}
	// This process's own user, by number or by default: everything it owns.
	want := strings.Join([]string{dir, filepath.Join(open, "in"), open, base}, ":")
	for _, r := range []*Resolver{{}, {UID: os.Geteuid()}} {
		if got := paths(r); got != want {
			t.Errorf("UID %d: PinAbove = %q, want %q", r.UID, got, want)
		}
	}
	if got := paths(&Resolver{}); got != pathsOf(t, dir) {
		t.Errorf("the package's PinAbove differs from a Resolver without a UID")
	}
	// A parent that can't be read is unknown, and unknown is movable.
	if !other.movable("/nonexistent-nazar-test/x") {
		t.Error("a folder whose parent can't be read must count as movable")
	}
}

func pathsOf(t *testing.T, dir string) string {
	t.Helper()
	pins, err := PinAbove(filepath.Join(dir, "node"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range pins {
		got = append(got, f.Path)
	}
	return strings.Join(got, ":")
}

// A file the agent may not read: for its own user the message is the
// errno, as before. Serving another user it names the path and says that
// nazar-agent can't read it.
func TestPermissionRefusalNamesTheAgent(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	tr := newTree(t)
	closed := filepath.Join(tr.root, "home")
	prog := write(t, filepath.Join(closed, "bin", "node"), elf+" node", 0o755)
	script := write(t, filepath.Join(tr.root, "secret.py"), "print(1)\n", 0o644)
	if err := os.Chmod(closed, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(script, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(closed, 0o755) })

	for _, c := range []struct {
		argv []string
		path string
	}{
		{[]string{prog}, prog},                // a program under a folder that can't be entered
		{[]string{"python3", script}, script}, // a script that can't be read
		{[]string{"node", "--require", prog, filepath.Join(tr.root, "x.js")}, prog}, // a file element
	} {
		own := tr.resolver()
		_, err := own.Resolve(c.argv)
		var ref *Refusal
		if !errors.As(err, &ref) {
			t.Fatalf("%q: %v, want a refusal", c.argv, err)
		}
		if want := c.path + ": permission denied"; ref.Msg != want {
			t.Errorf("%q for the agent's own user: %q, want %q", c.argv, ref.Msg, want)
		}

		other := tr.resolver()
		other.UID = os.Geteuid() + 1
		_, err = other.Resolve(c.argv)
		if !errors.As(err, &ref) {
			t.Fatalf("%q: %v, want a refusal", c.argv, err)
		}
		if !strings.HasPrefix(ref.Msg, c.path+": ") || !strings.Contains(ref.Msg, "nazar-agent can't read it") {
			t.Errorf("%q for another user: %q, want the path and that nazar-agent can't read it", c.argv, ref.Msg)
		}
		if ref.Usage {
			t.Errorf("%q: a file the agent can't read is not a usage error", c.argv)
		}
	}
	// Any other refusal reads the same for both.
	other := tr.resolver()
	other.UID = os.Geteuid() + 1
	_, e1 := tr.resolver().Resolve([]string{filepath.Join(tr.root, "missing")})
	_, e2 := other.Resolve([]string{filepath.Join(tr.root, "missing")})
	if e1 == nil || e2 == nil || e1.Error() != e2.Error() {
		t.Errorf("a missing file: %v and %v, want the same refusal", e1, e2)
	}
	// PinAbove words a folder it can't open the same way.
	wide := filepath.Join(tr.root, "wide")
	shut := filepath.Join(wide, "shut")
	if err := os.MkdirAll(filepath.Join(shut, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wide, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(shut, 0o755) })
	if _, err := other.PinAbove(filepath.Join(shut, "x", "y")); err == nil || !strings.Contains(err.Error(), "nazar-agent can't read it") {
		t.Errorf("PinAbove through a closed folder: %v", err)
	}
}
