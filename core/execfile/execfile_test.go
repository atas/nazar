package execfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsExecutable(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	prog, plain := write("prog", 0o755), write("plain", 0o644)
	link, dangling := filepath.Join(dir, "link"), filepath.Join(dir, "dangling")
	if err := os.Symlink(prog, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "nothing"), dangling); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		prog:                         true,
		write("group", 0o610):        true, // any execute bit
		link:                         true, // through a link
		plain:                        false,
		dir:                          false, // a folder's search bit is no execute bit
		dangling:                     false,
		filepath.Join(dir, "absent"): false,
	} {
		if got := IsExecutable(path); got != want {
			t.Errorf("IsExecutable(%s) = %v, want %v", filepath.Base(path), got, want)
		}
	}
}
