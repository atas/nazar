package run

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// On Linux a FUSE volume counts as one the user mounted, whoever mounted
// it; the kernel's own file systems are the system's. The real statfs of a
// file in the temp folder (never FUSE where the suite runs) answers 0.
func TestFUSEVolumesAreTheUsers(t *testing.T) {
	if volumeOwner(unix.FUSE_SUPER_MAGIC) == 0 {
		t.Fatal("a FUSE volume counts as the system's")
	}
	for name, typ := range map[string]int64{"ext4": unix.EXT4_SUPER_MAGIC, "tmpfs": unix.TMPFS_MAGIC, "overlayfs": unix.OVERLAYFS_SUPER_MAGIC, "btrfs": unix.BTRFS_SUPER_MAGIC, "nfs": unix.NFS_SUPER_MAGIC} {
		if volumeOwner(typ) != 0 {
			t.Errorf("%s counts as a volume the user mounted", name)
		}
	}
	file := filepath.Join(realTemp(t), "f")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if uid, err := mountedBy(f); err != nil || uid != 0 {
		t.Fatalf("mountedBy(a temp file) = %d, %v; want 0", uid, err)
	}
	// Pin goes through it: with the seam answering as for FUSE, the file
	// is refused in the words the user sees.
	old := mountedBy
	t.Cleanup(func() { mountedBy = old })
	mountedBy = func(*os.File) (uint32, error) { return volumeOwner(unix.FUSE_SUPER_MAGIC), nil }
	if _, err := Pin(file); err == nil || !strings.Contains(err.Error(), "on a volume you mounted") {
		t.Fatalf("Pin on a FUSE volume: %v", err)
	}
}
