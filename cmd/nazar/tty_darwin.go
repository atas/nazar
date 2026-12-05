//go:build darwin

package main

import "golang.org/x/sys/unix"

// The termios requests readHiddenFrom (tty_unix.go) makes on macOS.
const (
	tcGet      = unix.TIOCGETA
	tcSet      = unix.TIOCSETA
	tcSetFlush = unix.TIOCSETAF
	// inputPending is FIONREAD of <sys/filio.h>, _IOR('f', 127, int): the
	// bytes a terminal holds for the next read (x/sys/unix has no constant
	// for it on darwin).
	inputPending = 0x4004667f
)

// stdinIsTerminal reports whether stdin (fd 0) is a terminal: the kernel
// answers a termios request only for a terminal device, so a pipe, a file
// and /dev/null all say no.
func stdinIsTerminal() bool {
	_, err := unix.IoctlGetTermios(0, unix.TIOCGETA)
	return err == nil
}
