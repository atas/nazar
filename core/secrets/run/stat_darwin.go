package run

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// ctimeNs is the inode change time of st.
func ctimeNs(st *syscall.Stat_t) int64 { return st.Ctimespec.Nano() }

// mountOwner is the uid that mounted the volume st describes, as the
// kernel recorded it (statfs f_owner): 0 for the volumes macOS mounts
// itself (the system and data volumes, a disk plugged in), the user's uid
// for a disk image, a share or a file-system extension a process of the
// user mounted (measured on macOS 27).
func mountOwner(st *unix.Statfs_t) uint32 { return st.Owner }
