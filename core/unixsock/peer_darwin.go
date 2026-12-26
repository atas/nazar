//go:build darwin

package unixsock

import "golang.org/x/sys/unix"

// PeerUIDOf is the effective UID of the peer of the connected socket fd,
// or -1 with the error. It reads the credentials the kernel recorded for
// the peer at connect time (LOCAL_PEERCRED); nothing the peer sends can
// change them.
func PeerUIDOf(fd int) (int, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return -1, err
	}
	return int(cred.Uid), nil
}
