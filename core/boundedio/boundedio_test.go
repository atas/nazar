package boundedio

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/atas/nazar/internal/testutil"
)

func TestReadAll(t *testing.T) {
	for _, n := range []int{0, 1, 9, 10} {
		got, err := ReadAll(strings.NewReader(strings.Repeat("x", n)), 10)
		if err != nil || len(got) != n {
			t.Errorf("%d bytes of at most 10: %d bytes, %v", n, len(got), err)
		}
	}
	if got, err := ReadAll(strings.NewReader(strings.Repeat("x", 11)), 10); !errors.Is(err, ErrTooLarge) || got != nil {
		t.Errorf("11 bytes of at most 10: %q, %v", got, err)
	}
	// It never reads far past the limit.
	r := strings.NewReader(strings.Repeat("x", 100))
	if _, err := ReadAll(r, 10); !errors.Is(err, ErrTooLarge) || r.Len() != 89 {
		t.Errorf("read %d of 100 bytes for a limit of 10, %v", 100-r.Len(), err)
	}
}

func TestReadRegular(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	testutil.WriteFile(t, file, "0123456789", 0o600)
	if got, err := ReadRegular(file, 10); err != nil || string(got) != "0123456789" {
		t.Fatalf("%q, %v", got, err)
	}
	if _, err := ReadRegular(file, 9); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a file over the limit: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadRegular(link, 10); err != nil || len(got) != 10 {
		t.Fatalf("through a link: %q, %v", got, err)
	}
	if _, err := ReadRegular(filepath.Join(dir, "missing"), 10); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a missing file: %v", err)
	}
	// A FIFO with no writer would block an open for ever: it is refused
	// before it is opened, as a folder is.
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, fifo} {
		if _, err := ReadRegular(p, 10); !errors.Is(err, ErrNotRegular) {
			t.Errorf("%s: %v", p, err)
		}
	}
}
