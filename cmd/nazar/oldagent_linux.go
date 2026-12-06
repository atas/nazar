//go:build linux

package main

import (
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// socketAnswers says whether something accepts a connection on
// run/control.sock under old, the open ~/.nazar of the user uid: the
// per-user agent of an old install. It sends nothing.
//
// install --system asks this as root about a folder the user's programs
// write, so nothing in it is followed: run is opened from old without
// following a link, the socket is taken as a path handle (O_PATH) the same
// way, it must be a socket of the user's, and the connection is made to
// that handle through /proc/self/fd. A link at either name, or a swap
// after the check, can't send root's connection to another socket on the
// machine. Anything else at those names is no old agent answering.
func socketAnswers(old *os.File, uid int) bool {
	run, err := openDirAt(old, "run")
	if err != nil {
		return false
	}
	defer run.Close()
	fd, err := unix.Openat(int(run.Fd()), "control.sock", unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || int(st.Uid) != uid {
		return false
	}
	c, err := net.DialTimeout("unix", fmt.Sprintf("/proc/self/fd/%d", fd), 2*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}
