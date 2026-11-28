//go:build linux

package mounts

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The mountinfo watch on this namespace with nothing mounted: no change
// through file writes, a rename and a process; a change once stopped (fail
// closed).
func TestWatchWithNothingMounted(t *testing.T) {
	m := New()
	if m == nil {
		t.Fatal("no mount watch on Linux: late-env would be refused")
	}
	changed, stop, err := m.WatchMounts()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "f"), filepath.Join(dir, "g")); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("true").Run(); err != nil {
		t.Fatal(err)
	}
	if changed() {
		t.Fatal("a change with nothing mounted (a volume the system mounted meanwhile fails this too: run again)")
	}
	stop()
	stop()
	if !changed() {
		t.Fatal("changed after stop must be true")
	}
}

// A real mount and a real unmount, each seen by every watch on and each
// staying seen; a mount from before the watch is not one. An unprivileged
// process can mount only in a namespace of its own, so the watches are on
// that namespace's mountinfo (the file New names, of another process).
func TestWatchSeesAMountAndAnUnmount(t *testing.T) {
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		notHere(t, "no unshare")
	}
	if out, err := exec.Command(unshare, "-rm", "true").CombinedOutput(); err != nil {
		notHere(t, fmt.Sprintf("unshare -rm is not permitted here: %v: %s", err, strings.TrimSpace(string(out))))
	}
	dir := t.TempDir()
	// One step per line on stdin: mount, unmount, mount and unmount at once.
	script := `echo ok
read x; mount -t tmpfs none "$0" && echo ok
read x; umount "$0" && echo ok
read x; mount -t tmpfs none "$0" && umount "$0" && echo ok
read x`
	cmd := exec.Command(unshare, "-rm", "sh", "-c", script, dir)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); cmd.Process.Kill(); cmd.Wait() })
	out := bufio.NewReader(outPipe)
	step := func(cue bool) {
		t.Helper()
		if cue {
			if _, err := in.Write([]byte("\n")); err != nil {
				t.Fatal(err)
			}
		}
		if line, err := out.ReadString('\n'); err != nil || line != "ok\n" {
			t.Fatalf("the child's step failed: %q, %v", line, err)
		}
	}
	step(false) // in its namespace
	m := mountinfo{fmt.Sprintf("/proc/%d/mountinfo", cmd.Process.Pid)}
	watch := func() func() bool {
		t.Helper()
		changed, stop, err := m.WatchMounts()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		return changed
	}
	a, b := watch(), watch()
	if a() || b() {
		t.Fatal("a change before anything was mounted")
	}
	step(true) // mount
	if !a() || !b() {
		t.Fatal("a mount during the watch was not seen by every watch")
	}
	if !a() {
		t.Fatal("changed forgot the mount on its second call")
	}
	c := watch()
	if c() {
		t.Fatal("a mount from before the watch began was reported")
	}
	step(true) // unmount
	if !c() || !c() {
		t.Fatal("an unmount during the watch was not seen, or was forgotten")
	}
	d := watch()
	step(true) // mounted and unmounted again before the watch looks
	if !d() {
		t.Fatal("a volume mounted and unmounted between two looks was not seen")
	}
}

// notHere skips the test for the reason given, except inside the Linux
// test image, where no test is ever skipped: there it fails.
func notHere(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv("NAZAR_LINUX_TEST_CONTAINER") == "1" {
		t.Fatalf("%s; in the test image this test must run: the container must allow unprivileged user and mount namespaces (docker run --security-opt seccomp=unconfined, and --security-opt apparmor=unconfined where AppArmor confines containers)", reason)
	}
	t.Skip(reason)
}
