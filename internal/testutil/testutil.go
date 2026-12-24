// Package testutil holds the two helpers nearly every test package needs.
package testutil

import (
	"os"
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

// WaitFor polls cond until it holds, and fails the test when it does not
// within ten seconds.
func WaitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
