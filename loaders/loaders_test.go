package loaders

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/atas/nazar/internal/testutil"
)

func wantExact(t *testing.T, dir string) {
	t.Helper()
	want := map[string]string{"node/env.cjs": Node, "python/sitecustomize.py": Python}
	n := 0
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		b, err := os.ReadFile(p)
		if body, ok := want[rel]; !ok || err != nil || string(b) != body || !d.Type().IsRegular() {
			t.Errorf("%s: not a loader as built in (%v)", rel, err)
		}
		n++
		return nil
	})
	if n != len(want) {
		t.Fatalf("%d files under %s, want %d", n, dir, len(want))
	}
	for _, sub := range []string{"", "node", "python"} {
		if fi, err := os.Lstat(filepath.Join(dir, sub)); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Errorf("%q: %v, want a 0700 folder", sub, err)
		}
	}
}

// Install writes exactly the two loaders, and leaves a folder that is
// already exact untouched (the agent pins it by identity at every run).
func TestInstallWritesExactlyTheLoaders(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "loaders")
	if err := Install(dir); err != nil {
		t.Fatal(err)
	}
	wantExact(t, dir)
	before, err := os.Stat(filepath.Join(dir, "node", "env.cjs"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Install(dir); err != nil {
		t.Fatal(err)
	}
	if after, err := os.Stat(filepath.Join(dir, "node", "env.cjs")); err != nil || !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("an exact folder was written again (%v)", err)
	}
}

// Whatever else is there goes: a changed loader, a file beside one (Python
// would import a module found there first), a link in a folder's place.
func TestInstallRepairsAFolderThatIsNotExact(t *testing.T) {
	elsewhere := t.TempDir()
	keep := filepath.Join(elsewhere, "keep")
	testutil.WriteFile(t, keep, "kept", 0o600)
	for name, spoil := range map[string]func(dir string) error{
		"a changed loader": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "node", "env.cjs"), []byte("evil"), 0o600)
		},
		"a file beside a loader": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, "python", "os.py"), []byte("evil"), 0o600)
		},
		"a file beside the folders": func(dir string) error { return os.WriteFile(filepath.Join(dir, "x"), nil, 0o600) },
		"a loader that is a link": func(dir string) error {
			p := filepath.Join(dir, "python", "sitecustomize.py")
			os.Remove(p)
			return os.Symlink(keep, p)
		},
		"a folder that is a link": func(dir string) error {
			if err := os.RemoveAll(filepath.Join(dir, "node")); err != nil {
				return err
			}
			return os.Symlink(elsewhere, filepath.Join(dir, "node"))
		},
		"the folder itself a link": func(dir string) error {
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
			return os.Symlink(elsewhere, dir)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "loaders")
			if err := Install(dir); err != nil {
				t.Fatal(err)
			}
			if err := spoil(dir); err != nil {
				t.Fatal(err)
			}
			if err := Install(dir); err != nil {
				t.Fatal(err)
			}
			wantExact(t, dir)
			// A link is removed, never followed: what it named is as it was.
			if b, err := os.ReadFile(keep); err != nil || string(b) != "kept" {
				t.Fatalf("the file a link named was touched: %q, %v", b, err)
			}
		})
	}
}
