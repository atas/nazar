//go:build linux

// Package pty opens a pseudo-terminal for one test and reads what a
// hidden prompt did to it. Test-only code; nothing in it ships.
package pty

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/internal/testutil"
)

// Open opens a pty from /dev/ptmx (O_NOCTTY: never this process's
// terminal) and returns its controller and the terminal a program would
// have as stdin. Both are closed at cleanup; a test may close either
// sooner.
func Open(t testing.TB) (controller, terminal *os.File) {
	t.Helper()
	controller, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	t.Cleanup(func() { controller.Close() })
	fd := int(controller.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlock pty: %v", err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("pty number: %v", err)
	}
	terminal, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open the pty's terminal: %v", err)
	}
	t.Cleanup(func() { terminal.Close() })
	return controller, terminal
}

// Termios is the terminal's settings now.
func Termios(t testing.TB, terminal *os.File) *unix.Termios {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("TCGETS: %v", err)
	}
	return tio
}

// EchoOff waits until the terminal has echo off (the reader has started)
// and returns its settings then.
func EchoOff(t testing.TB, terminal *os.File) *unix.Termios {
	t.Helper()
	var tio *unix.Termios
	if !testutil.Poll(30*time.Second, 5*time.Millisecond, func() bool {
		tio = Termios(t, terminal)
		return tio.Lflag&unix.ECHO == 0
	}) {
		t.Fatal("echo never went off")
	}
	return tio
}

// Shown is everything the terminal showed up to now: a marker is written
// from the program's side and the controller is read up to it, so an echo
// of what was typed before, which the kernel puts out first, is in it.
func Shown(t testing.TB, controller, terminal *os.File) string {
	t.Helper()
	const marker = "--end-of-output--"
	if _, err := terminal.WriteString(marker); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		var out []byte
		buf := make([]byte, 4096)
		for !bytes.Contains(out, []byte(marker)) {
			n, err := controller.Read(buf)
			out = append(out, buf[:n]...)
			if err != nil {
				break
			}
		}
		got <- string(out)
	}()
	select {
	case s := <-got:
		return strings.ReplaceAll(s, marker, "")
	case <-time.After(30 * time.Second):
		t.Fatal("the terminal's output never reached the marker")
		return ""
	}
}
