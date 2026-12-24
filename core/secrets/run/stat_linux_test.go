package run

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/internal/testutil"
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
	file := filepath.Join(testutil.RealDir(t), "f")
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

// posixACL is a system.posix_acl_access value: the owner rwx, the named
// user with perm, the group r-x, the mask, others r-x.
func posixACL(named uint32, perm, mask uint16) []byte {
	b := binary.LittleEndian.AppendUint32(nil, 2) // POSIX_ACL_XATTR_VERSION
	for _, e := range []struct {
		tag, perm uint16
		id        uint32
	}{
		{0x01, 7, math.MaxUint32},    // ACL_USER_OBJ
		{0x02, perm, named},          // ACL_USER
		{0x04, 5, math.MaxUint32},    // ACL_GROUP_OBJ
		{0x10, mask, math.MaxUint32}, // ACL_MASK
		{0x20, 5, math.MaxUint32},    // ACL_OTHER
	} {
		b = binary.LittleEndian.AppendUint16(b, e.tag)
		b = binary.LittleEndian.AppendUint16(b, e.perm)
		b = binary.LittleEndian.AppendUint32(b, e.id)
	}
	return b
}

// A POSIX ACL that lets a named user (or group) write a folder needs no
// reading of its own: an ACL with a named entry must have a mask, the
// kernel keeps the mask in the mode's group bits (acl(5)), and a named
// entry writes only through the mask. So movableBy's look at the group
// bit already calls such a folder movable, and one whose mask takes the
// write away is not. This holds the kernel to that, on a real folder.
func TestNamedACLWriteShowsInTheMode(t *testing.T) {
	const someoneElse = 54321
	for _, c := range []struct {
		what       string
		perm, mask uint16
		movable    bool
	}{
		{"named user may write", 7, 7, true},
		{"named user's write is masked", 7, 5, false},
		{"named user may only read", 5, 5, false},
	} {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := unix.Setxattr(dir, "system.posix_acl_access", posixACL(someoneElse, c.perm, c.mask), 0); err != nil {
			if errors.Is(err, unix.ENOTSUP) {
				t.Skipf("no POSIX ACLs on %s: %v", dir, err)
			}
			t.Fatal(err)
		}
		var st unix.Stat_t
		if err := unix.Stat(dir, &st); err != nil {
			t.Fatal(err)
		}
		// The folder is this user's; ask as its owner were root, so only
		// the mode decides.
		if got := movableBy(someoneElse, 0, uint32(st.Mode)); got != c.movable {
			t.Errorf("%s: mode %o, movable %v, want %v", c.what, st.Mode&0o7777, got, c.movable)
		}
	}
}
