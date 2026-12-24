// Package unixsock creates the agent and control sockets safely and reads the
// kernel-verified UID of a connected peer.
package unixsock

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// MaxPathLen is the sun_path limit on macOS (104 including the NUL).
const MaxPathLen = 103

// probeTimeout bounds the connect() used to tell a live socket from a stale one.
const probeTimeout = 5 * time.Second

// Listen creates a Unix socket at path. The parent folder is created 0700 if
// missing and must be a real directory (not a symlink) owned by the current
// user with no group/other access. A stale socket at path (nobody listens)
// is replaced; a socket that accepts connections, or any other existing
// file, is an error. The socket itself is chmod 0600.
//
// Two instances starting at once (LaunchAgent plus a manual start) are
// serialized with an advisory lock on the folder, so exactly one of them
// binds and the other sees the winner's live socket instead of a window in
// which it looks stale.
func Listen(path string) (*net.UnixListener, error) {
	return listen(path, 0o700, 0o600, CheckPrivateDir, privateStat)
}

// ListenShared is Listen for a socket that other users must be able to
// reach: the agent of one user serving another (design 15.3). The parent
// folder may be entered by others. It must be a real directory (not a
// symlink) owned by the current user with no group or other write bit, so
// only this user can make, replace or remove a socket in it. It is made
// 0711 when missing; folders above it are not made. The socket is chmod
// 0666. File modes can't name one uid, so whoever serves the socket must
// check each peer itself (RequireUID). A stale socket is handled as in
// Listen.
func ListenShared(path string) (*net.UnixListener, error) {
	return listen(path, 0o711, 0o666, checkSharedDir, sharedStat)
}

// listen is Listen and ListenShared. checkDir approves the folder by path
// and statOK approves it again once it is open (lockDir).
func listen(path string, dirMode, sockMode fs.FileMode, checkDir func(string) error, statOK func(*unix.Stat_t) bool) (*net.UnixListener, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("unixsock: %q is not an absolute path", path)
	}
	if len(path) > MaxPathLen {
		return nil, fmt.Errorf("unixsock: %s is longer than %d bytes", path, MaxPathLen)
	}
	dir := filepath.Dir(path)
	if dirMode == 0o700 {
		if err := os.MkdirAll(dir, dirMode); err != nil {
			return nil, fmt.Errorf("unixsock: %w", err)
		}
	} else if err := os.Mkdir(dir, dirMode); err == nil {
		// The umask may have taken bits away; a folder made here is this
		// user's, so setting its mode is safe.
		if err := os.Chmod(dir, dirMode); err != nil {
			return nil, fmt.Errorf("unixsock: %w", err)
		}
	} else if !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("unixsock: %w", err)
	}
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	unlock, err := lockDir(dir, statOK)
	if err != nil {
		return nil, err
	}
	defer unlock()

	if err := RemoveStale(path); err != nil {
		return nil, err
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("unixsock: %w", err)
	}
	l.SetUnlinkOnClose(true)
	// Between bind and this chmod the node carries the umask-derived mode.
	// A 0700 folder keeps it out of reach of other users meanwhile; in a
	// shared folder the socket is meant to be reachable anyway.
	if err := os.Chmod(path, sockMode); err != nil {
		l.Close()
		return nil, fmt.Errorf("unixsock: %w", err)
	}
	return l, nil
}

// privateStat is CheckPrivateDir's rule on an open folder.
func privateStat(st *unix.Stat_t) bool {
	return int(st.Uid) == os.Getuid() && st.Mode&0o077 == 0
}

// sharedStat is checkSharedDir's rule on an open folder.
func sharedStat(st *unix.Stat_t) bool {
	return int(st.Uid) == os.Getuid() && st.Mode&0o022 == 0
}

// RemoveStale unlinks path if it is a socket nobody listens on. It
// never touches a non-socket (regular file, symlink, directory, FIFO) and
// never removes a socket whose state it cannot establish.
func RemoveStale(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("unixsock: %w", err)
	}
	if fi.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("unixsock: %s exists and is not a socket", path)
	}
	// A socket someone still listens on belongs to a running instance:
	// never steal it. Only a stale socket (connection refused) is removed;
	// any other outcome of the probe fails closed.
	c, err := net.DialTimeout("unix", path, probeTimeout)
	switch {
	case err == nil:
		c.Close()
		return fmt.Errorf("unixsock: %s is in use by another process", path)
	case errors.Is(err, syscall.ECONNREFUSED):
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("unixsock: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("unixsock: cannot tell whether %s is in use: %w", path, err)
	}
}

// lockDir takes an exclusive advisory lock on the folder itself (no lock
// file is left behind) and returns the function that releases it. The folder
// is opened without following a final symlink and must be the one that
// the caller's check just approved: statOK is that check on the open folder.
func lockDir(dir string, statOK func(*unix.Stat_t) bool) (unlock func(), err error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("unixsock: open %s: %w", dir, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("unixsock: fstat %s: %w", dir, err)
	}
	if !statOK(&st) {
		unix.Close(fd)
		return nil, fmt.Errorf("unixsock: %s changed while opening it", dir)
	}
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("unixsock: lock %s: %w", dir, err)
	}
	return func() { unix.Close(fd) }, nil
}

// CheckPrivateDir fails unless dir is a real directory (not a symlink) owned
// by the current user with mode bits 0700 or stricter.
func CheckPrivateDir(dir string) error {
	return ownedDir(dir, 0o077, "want 0700")
}

// checkSharedDir fails unless dir is a real directory (not a symlink) owned
// by the current user that neither its group nor others can write.
func checkSharedDir(dir string) error {
	return ownedDir(dir, 0o022, "its group or others can write it")
}

// ownedDir fails unless dir is a real directory (not a symlink) owned by
// the current user with none of the mode bits in mask; complaint says what
// is wrong with a mode that has one.
func ownedDir(dir string, mask fs.FileMode, complaint string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("unixsock: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("unixsock: %s is not a directory", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("unixsock: cannot read owner of %s", dir)
	}
	if int(st.Uid) != os.Getuid() {
		return fmt.Errorf("unixsock: %s is owned by uid %d, not %d", dir, st.Uid, os.Getuid())
	}
	if fi.Mode().Perm()&mask != 0 {
		return fmt.Errorf("unixsock: %s has mode %o; %s", dir, fi.Mode().Perm(), complaint)
	}
	return nil
}

// WithFD runs fn with the connection's file descriptor, which stays valid
// for the duration of fn. On a closed connection fn does not run.
func WithFD(c *net.UnixConn, fn func(fd int) error) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var inner error
	if err := rc.Control(func(fd uintptr) { inner = fn(int(fd)) }); err != nil {
		return err
	}
	return inner
}

// PeerUID returns the effective UID of the process at the other end of c,
// as recorded by the kernel when it connected. On error the returned UID is
// -1, never a value that could pass a check.
func PeerUID(c *net.UnixConn) (int, error) {
	uid := -1
	err := WithFD(c, func(fd int) error {
		u, err := PeerUIDOf(fd)
		if err != nil {
			return err
		}
		uid = u
		return nil
	})
	if err != nil {
		return -1, err
	}
	return uid, nil
}

// RequireSameUser closes nothing; it returns an error unless the peer runs
// as the current user.
func RequireSameUser(c *net.UnixConn) error { return RequireUID(c, os.Getuid()) }

// RequireUID closes nothing; it returns an error unless the peer runs as
// uid. A peer whose uid can't be read is an error.
func RequireUID(c *net.UnixConn, uid int) error {
	got, err := PeerUID(c)
	if err != nil {
		return err
	}
	if got < 0 || got != uid {
		return fmt.Errorf("unixsock: peer uid %d is not %d", got, uid)
	}
	return nil
}

// CheckPeer runs the gate an accepted connection passes before a byte is
// read: the first of checks that is set, else RequireSameUser, which
// refuses a peer whose UID cannot be read. A server passes its test hook,
// then its own check.
func CheckPeer(c *net.UnixConn, checks ...func(*net.UnixConn) error) error {
	for _, check := range checks {
		if check != nil {
			return check(c)
		}
	}
	return RequireSameUser(c)
}

// acceptRetryMin and acceptRetryMax bound the back-off between retries of
// a failed accept (fd exhaustion, an aborted connection, ...), as in
// net/http.
const (
	acceptRetryMin = 5 * time.Millisecond
	acceptRetryMax = time.Second
)

// AcceptLoop accepts connections on l and calls handle with each until l
// is closed; that is the only way it returns, and it then returns nil.
// handle must not block: it starts the connection's goroutine. Any other
// accept error (EMFILE, ECONNABORTED, ...) is reported to onRetry with the
// delay before the next try, and retried with back-off: the socket stays
// bound while nobody accepts, so giving up would leave every later client
// hanging on it instead of being answered.
func AcceptLoop(l *net.UnixListener, onRetry func(err error, delay time.Duration), handle func(*net.UnixConn)) error {
	var delay time.Duration
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			if delay == 0 {
				delay = acceptRetryMin
			} else {
				delay = min(delay*2, acceptRetryMax)
			}
			onRetry(err, delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		handle(c)
	}
}
