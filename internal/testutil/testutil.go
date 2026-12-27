// Package testutil holds the small helpers nearly every test package needs.
// It imports nothing of nazar, so any package's tests can use it.
package testutil

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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

// CountConns listens on a unix socket at path until the test ends, making
// the folder above it (0700), and counts the connections it gets. serve, if
// not nil, answers each one, which is then closed.
func CountConns(t testing.TB, path string, serve func(net.Conn)) *atomic.Int32 {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() {
				defer c.Close()
				if serve != nil {
					serve(c)
				}
			}()
		}
	}()
	return &n
}

// StaleSocket leaves a unix socket file at path that nobody listens on, as
// a program that was killed does.
func StaleSocket(t testing.TB, path string) {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	l.Close()
}

// RealDir is t.TempDir with its symlinks resolved: on macOS it is under
// /var, a link to /private/var, and code that resolves a path gives the
// other spelling back.
func RealDir(t testing.TB) string {
	t.Helper()
	return RealPath(t, t.TempDir())
}

// RealShortDir is ShortDir with its symlinks resolved (/tmp is a link on
// macOS).
func RealShortDir(t testing.TB) string {
	t.Helper()
	return RealPath(t, ShortDir(t))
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

// RealPath is path with its symlinks resolved.
func RealPath(t testing.TB, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// GoSources is the text of the Go files the globs match, by path, without
// the tests, for a test that checks what the source says. Each glob has to
// match something.
func GoSources(t testing.TB, globs ...string) map[string]string {
	t.Helper()
	srcs := map[string]string{}
	for _, g := range globs {
		files, err := filepath.Glob(g)
		if err != nil || len(files) == 0 {
			t.Fatalf("no Go files at %s (%v)", g, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			srcs[f] = string(b)
		}
	}
	return srcs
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

// WantClosedUnread sends req to the unix socket at path and fails unless
// the server closes the connection promptly without an answer, as it does
// for a peer its check refuses: EOF, or a reset because req was unread.
func WantClosedUnread(t testing.TB, path string, req []byte) {
	t.Helper()
	conn := Dial(t, path)
	conn.Write(req) // may fail when the server closed already
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, err := io.ReadAll(conn)
	if err != nil && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("%s: the server did not close a refused peer's connection promptly: %v", path, err)
	}
	if len(b) != 0 {
		t.Fatalf("%s: the server answered a refused peer: %q", path, b)
	}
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

// WantAll reports each of wants that got, the text what names, lacks.
func WantAll(t testing.TB, what, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("%s lacks %q:\n%s", what, want, got)
		}
	}
}

// Recv is the next value from ch (the zero value when ch is closed), and
// fails the test with msg when there is none within timeout.
func Recv[T any](t testing.TB, ch <-chan T, timeout time.Duration, msg string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(timeout):
		t.Fatal(msg)
		panic("unreachable")
	}
}

// NoRecv fails the test with msg when a value arrives on ch, or ch is
// closed, within wait.
func NoRecv[T any](t testing.TB, ch <-chan T, wait time.Duration, msg string) {
	t.Helper()
	select {
	case v := <-ch:
		t.Fatalf("%s (received %+v)", msg, v)
	case <-time.After(wait):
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
