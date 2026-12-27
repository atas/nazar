//go:build darwin || linux

package mounts

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/atas/nazar/internal/testutil"
)

// The watch on this process's own view (the kqueue on macOS, this mount
// namespace's mountinfo on Linux) with nothing mounted: no change through
// file writes, a rename and a process; a change once stopped (fail
// closed). A mount itself is checked on macOS by the conformance suite in
// NazarConformanceHost (make conformance), which attaches a disk image in
// a temp dir, and on Linux by TestWatchSeesAMountAndAnUnmount.
func TestWatchWithNothingMounted(t *testing.T) {
	m := New()
	if m == nil {
		t.Fatal("no mount watch here: late-env would be refused")
	}
	changed, stop, err := m.WatchMounts()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "f"), "x", 0o600)
	if err := os.Rename(filepath.Join(dir, "f"), filepath.Join(dir, "g")); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("true").Run(); err != nil {
		t.Fatal(err)
	}
	if changed() {
		t.Fatal("a change with nothing mounted (a volume the system mounted meanwhile fails this too: run again)")
	}
	stop()
	stop()
	if !changed() {
		t.Fatal("after stop, changed must report a change")
	}
}
