//go:build darwin

package main

/*
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>

// nz_openpt opens a pty controller (O_NOCTTY: never this host's terminal)
// and writes its terminal's path to name; -1 on any failure.
static int nz_openpt(char *name, size_t n) {
	int fd = posix_openpt(O_RDWR | O_NOCTTY);
	if (fd < 0) return -1;
	char *p = (grantpt(fd) == 0 && unlockpt(fd) == 0) ? ptsname(fd) : NULL;
	if (p == NULL || strlen(p) >= n) return -1;
	strcpy(name, p);
	return fd;
}
*/
import "C"

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// openTerminal is proctest's Terminal seam on macOS: a pty from
// posix_openpt, its controller and its terminal side.
func openTerminal(t *testing.T) (ptmx, tty *os.File) {
	var name [128]C.char
	fd := C.nz_openpt(&name[0], C.size_t(len(name)))
	if fd < 0 {
		t.Fatal("no pty")
	}
	ptmx = os.NewFile(uintptr(fd), "ptmx")
	tty, err := os.OpenFile(C.GoString(&name[0]), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		ptmx.Close()
		t.Fatal(err)
	}
	return ptmx, tty
}
