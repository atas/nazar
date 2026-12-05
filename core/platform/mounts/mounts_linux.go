//go:build linux

package mounts

import (
	"sync"

	"github.com/atas/nazar/core/platform"
	"golang.org/x/sys/unix"
)

// mountinfo is the file whose poll state is the watch: the mount table of
// the namespace of the process it belongs to.
type mountinfo struct{ path string }

// New is the mountinfo mount watch, on this process's mount namespace.
func New() platform.Mounts { return mountinfo{"/proc/self/mountinfo"} }

// WatchMounts: the kernel numbers every change of a mount namespace's
// table (a mount, an unmount, a move) and keeps, per open mountinfo, the
// number that file last saw, starting with the one at the open. poll
// reports POLLERR|POLLPRI when the two differ. The number is raised inside
// mount(2) and umount(2), under the lock that makes the change, so every
// change that completes after the open is seen by the next poll, however
// short it was. Needs no root. It sees this namespace only: a process in
// another mount namespace is refused by the exec watch
// (core/platform/linux/procfs). A poll that fails (but EINTR) is a change.
func (m mountinfo) WatchMounts() (func() bool, func(), error) {
	fd, err := unix.Open(m.path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var mu sync.Mutex
	seen, closed := false, false
	changed := func() bool {
		mu.Lock()
		defer mu.Unlock()
		for !seen && !closed {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLPRI}}
			n, err := unix.Poll(fds, 0)
			if err == unix.EINTR {
				continue
			}
			// POLLIN alone is not asked for and not a change; anything
			// reported at all is POLLPRI, POLLERR or a broken fd.
			seen = err != nil || n != 0
			break
		}
		return seen || closed
	}
	stop := func() {
		mu.Lock()
		defer mu.Unlock()
		if !closed {
			closed = true
			unix.Close(fd)
		}
	}
	return changed, stop, nil
}
