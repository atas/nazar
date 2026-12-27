package testutil

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// LowerFDLimit lowers RLIMIT_NOFILE to spare above the lowest free fd
// number: with 0 the next descriptor fails with EMFILE. restore puts the
// limit back; it runs once, and at the test's end if the test did not call
// it.
func LowerFDLimit(t testing.TB, spare uint64) (restore func()) {
	t.Helper()
	var orig syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &orig); err != nil {
		t.Fatal(err)
	}
	probe, err := syscall.Open("/dev/null", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	syscall.Close(probe)
	low := orig
	low.Cur = uint64(probe) + spare
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &low); err != nil {
		t.Fatal(err)
	}
	restore = sync.OnceFunc(func() {
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &orig); err != nil {
			t.Errorf("restoring RLIMIT_NOFILE: %v", err)
		}
	})
	t.Cleanup(restore)
	return restore
}

// ExhaustFDs leaves the test's process exactly one free fd number: it
// lowers RLIMIT_NOFILE to just above the lowest free number, fills the table
// with /dev/null and closes one. A client's socket() then takes that number
// and the server's accept() fails with EMFILE. restore closes the filler
// and puts the limit back; it runs once, and at the test's end if the test
// did not call it.
func ExhaustFDs(t testing.TB) (restore func()) {
	t.Helper()
	restoreLimit := LowerFDLimit(t, 8)
	var fill []int
	restore = sync.OnceFunc(func() {
		for _, fd := range fill {
			syscall.Close(fd)
		}
		restoreLimit()
	})
	t.Cleanup(restore)
	for {
		fd, err := syscall.Open("/dev/null", syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err != nil {
			if !errors.Is(err, syscall.EMFILE) {
				restore()
				t.Fatal(err)
			}
			break
		}
		fill = append(fill, fd)
	}
	if len(fill) == 0 {
		restore()
		t.Fatal("could not use up the fd table")
	}
	// Exactly one fd number is free now: the client's socket.
	syscall.Close(fill[len(fill)-1])
	fill = fill[:len(fill)-1]
	return restore
}

// AcceptFailures returns a Logf for a server that also calls base (nil for
// none), and a wait that fails the test unless the server logs a line whose
// format starts with prefix ("agent: accept:") within 5 s. wait calls
// restore (ExhaustFDs's) once it has its answer.
func AcceptFailures(prefix string, base func(format string, args ...any)) (logf func(format string, args ...any), wait func(t testing.TB, restore func())) {
	failed := make(chan string, 16)
	logf = func(format string, args ...any) {
		if base != nil {
			base(format, args...)
		}
		if strings.HasPrefix(format, prefix) {
			select {
			case failed <- fmt.Sprintf(format, args...):
			default:
			}
		}
	}
	wait = func(t testing.TB, restore func()) {
		t.Helper()
		select {
		case msg := <-failed:
			if !strings.Contains(msg, "too many open files") {
				t.Logf("accept failed with %q (expected EMFILE, but any transient error will do)", msg)
			}
		case <-time.After(5 * time.Second):
			restore()
			t.Fatal("the server never reported an accept failure (or does not log one)")
		}
		restore()
	}
	return logf, wait
}
