//go:build linux

package main

import (
	"errors"

	"golang.org/x/sys/unix"
)

// The termios requests readHiddenFrom (tty_unix.go) makes on Linux.
// TCSETSF, like TIOCSETAF on macOS, discards input not yet read.
// TIOCINQ is FIONREAD: in canonical mode it counts the bytes of whole
// lines the terminal holds, which is what a multi-line paste leaves.
const (
	tcGet        = unix.TCGETS
	tcSet        = unix.TCSETS
	tcSetFlush   = unix.TCSETSF
	inputPending = unix.TIOCINQ
)

// stdinIsTerminal reports whether stdin (fd 0) is a terminal.
func stdinIsTerminal() bool { return isTerminal(0) }

// isTerminal reports whether fd is a terminal: the kernel answers a
// termios request (TCGETS) only for a terminal device, so a pipe, a file
// and /dev/null (a character device, but not a terminal) all say no.
func isTerminal(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	return termiosAnswer(err, func() bool {
		var st unix.Stat_t
		return unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFCHR
	})
}

// termiosAnswer judges a TCGETS result. ENOTTY is the kernel saying this is
// no terminal. Any other failure says nothing about the device, so a
// character device still counts as a terminal: `secret add` then reads
// only with echo off (and refuses when it can't turn echo off), never a
// value that a real terminal would echo.
func termiosAnswer(err error, charDevice func() bool) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, unix.ENOTTY):
		return false
	}
	return charDevice()
}
