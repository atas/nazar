package run

import (
	"math"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// ctimeNs is the inode change time of st.
func ctimeNs(st *syscall.Stat_t) int64 { return st.Ctim.Nano() }

// mountedBy says whether the volume f is on is the system's (0) or one a
// process of the user may be behind (not 0). Linux records no mount owner.
// A user without root mounts through FUSE (fusermount, gvfs, sshfs, an
// encrypted home in user space), and a FUSE volume is a program answering
// each read, which can give nazar and the interpreter different bytes. So
// every FUSE volume counts as the user's, whoever mounted it (ntfs-3g from
// root too). A volume udisks2 mounts for the user (a USB stick, a disk
// image) is not FUSE and is not caught here (THREAT-MODEL 7.5). A mount made in
// another mount namespace is not seen here: the exec watch refuses a
// program that runs in one (core/platform/linux/procfs). A variable: the
// tests' seam.
var mountedBy = func(f *os.File) (uint32, error) {
	c, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	var st unix.Statfs_t
	var serr error
	if err := c.Control(func(fd uintptr) { serr = unix.Fstatfs(int(fd), &st) }); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	return volumeOwner(int64(st.Type)), nil
}

// volumeOwner is mountedBy's answer for a file system type (statfs f_type).
func volumeOwner(fsType int64) uint32 {
	if fsType == unix.FUSE_SUPER_MAGIC {
		return math.MaxUint32
	}
	return 0
}
