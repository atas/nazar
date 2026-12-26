// Package testutil holds the small helpers nearly every test package needs.
// It imports nothing of nazar, so any package's tests can use it.
package testutil

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ShortDir is a fresh folder under /tmp, removed after the test. A unix
// socket path is bounded (sun_path: 104 bytes on macOS, 108 on Linux), and
// t.TempDir is too long for one.
func ShortDir(t testing.TB) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "nz")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// RealDir is t.TempDir with its symlinks resolved: on macOS it is under
// /var, a link to /private/var, and code that resolves a path gives the
// other spelling back.
func RealDir(t testing.TB) string {
	t.Helper()
	return realDir(t, t.TempDir())
}

// RealShortDir is ShortDir with its symlinks resolved (/tmp is a link on
// macOS).
func RealShortDir(t testing.TB) string {
	t.Helper()
	return realDir(t, ShortDir(t))
}

// OpenDir is RealShortDir with mode 0755: a folder another user can enter,
// as the agent of the Linux tests does to pin a program by its path.
func OpenDir(t testing.TB) string {
	t.Helper()
	dir := RealShortDir(t)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func realDir(t testing.TB, dir string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// Dial connects to the unix socket at path. The connection is closed after
// the test.
func Dial(t testing.TB, path string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// SelfConn is the dialled end of a unix socket connection whose other end
// this process accepted, so its peer is the test itself. All of it is
// closed after the test.
func SelfConn(t testing.TB) *net.UnixConn {
	t.Helper()
	l, err := net.Listen("unix", filepath.Join(ShortDir(t), "s"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	c := Dial(t, l.Addr().String())
	s, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return c.(*net.UnixConn)
}

// Poll asks cond every interval until it holds, and reports whether it did
// within timeout. cond is asked at least once, and once more after the
// timeout.
func Poll(timeout, interval time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(interval)
	}
	return true
}

// WaitFor polls cond until it holds, and fails the test when it does not
// within timeout.
func WaitFor(t testing.TB, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	if !Poll(timeout, 5*time.Millisecond, cond) {
		t.Fatalf("timed out waiting for %s", what)
	}
}

// SyncBuf is a bytes.Buffer that a writer on another goroutine (a command's
// copy goroutine, a logger) and the test share.
type SyncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *SyncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// Printf adds one line, as a logger does.
func (s *SyncBuf) Printf(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.WriteString(strings.TrimSpace(fmt.Sprintf(format, args...)) + "\n")
}

func (s *SyncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
