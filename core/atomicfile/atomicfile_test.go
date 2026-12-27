package atomicfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atas/nazar/internal/testutil"
)

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.plist")
	if err := Write(p, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	testutil.WantFile(t, p, "one", "the first write")
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
	if err := Write(p, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	testutil.WantFile(t, p, "two", "the replacement")
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o after replace", fi.Mode().Perm())
	}
	// The link itself is replaced; its target is never written.
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("v"), 0o600)
	l := filepath.Join(dir, "l.plist")
	os.Symlink(victim, l)
	if err := Write(l, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	testutil.WantFile(t, victim, "v", "wrote through a link")
	if fi, err := os.Lstat(l); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("%v %v", fi, err)
	}
	// A missing folder is an error, and no temp file is ever left behind.
	if err := Write(filepath.Join(dir, "nope", "x"), []byte("x"), 0o644); err == nil {
		t.Fatal("missing folder accepted")
	}
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "a.plist,l.plist,victim" {
		t.Fatalf("folder holds %q", names)
	}
}
