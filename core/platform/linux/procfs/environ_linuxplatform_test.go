//go:build linux && linuxplatform

package procfs

// The startup environment as an agent with CAP_SYS_PTRACE and another uid
// can read it: from the process's memory, over the range /proc/<pid>/stat
// gives, not from /proc/<pid>/environ (design 15.3). The processes read
// are this test's own children, in the test container.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/internal/linuxtest/container"
	"github.com/atas/nazar/internal/testutil"
)

func inContainer(t *testing.T) {
	t.Helper()
	if err := container.Check(); err != nil {
		t.Fatal(err)
	}
}

// startWithEnv starts sleep with exactly env and waits until it runs.
func startWithEnv(t *testing.T, env []string) int {
	t.Helper()
	cmd := exec.Command(testutil.SleepPath(), "600")
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	waitExe(t, cmd.Process.Pid, testutil.SleepPath())
	return cmd.Process.Pid
}

// settled reads the environment of a process that has just exec'd. The
// kernel swaps the image in before it has laid the environment out, and
// for that moment there is none to read (the exec watch looks twice for
// the same reason), so this waits for one.
func settled(t *testing.T, pid int) []string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if env := environ(pid); env != nil || time.Now().After(deadline) {
			return env
		}
	}
}

// waitExe waits until pid runs the file at exe.
func waitExe(t *testing.T, pid int, exe string) {
	t.Helper()
	want, err := filepath.EvalSymlinks(exe)
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if got := readLink(Path(pid, "exe")); got == want {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("process %d runs %q, want %q", pid, got, want)
		}
	}
}

// What environ reads is what /proc/<pid>/environ shows: every variable,
// in order, byte for byte.
func TestEnvironIsReadExactly(t *testing.T) {
	inContainer(t)
	env := []string{"A=one", "B=two words", "C=ü=x", "EMPTY=", "noequals"}
	pid := startWithEnv(t, env)
	if got := settled(t, pid); !slices.Equal(got, env) {
		t.Fatalf("environ = %q, want %q", got, env)
	}
	file, err := os.ReadFile(Path(pid, "environ"))
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Split(strings.TrimSuffix(string(file), "\x00"), "\x00"); !slices.Equal(environ(pid), want) {
		t.Fatalf("environ = %q, /proc/<pid>/environ says %q", environ(pid), want)
	}
}

// A large environment, many pages long, is read whole and in order.
func TestEnvironLarge(t *testing.T) {
	inContainer(t)
	env := make([]string, 400)
	total := 0
	for i := range env {
		env[i] = fmt.Sprintf("VAR_%03d=%s", i, strings.Repeat(string(rune('a'+i%26)), 2000+i))
		total += len(env[i]) + 1
	}
	if total < 512<<10 || total > maxEnviron {
		t.Fatalf("the test's environment is %d bytes", total)
	}
	pid := startWithEnv(t, env)
	if got := settled(t, pid); !slices.Equal(got, env) {
		t.Fatalf("environ read %d variables, want the %d given (%d bytes)", len(got), len(env), total)
	}
}

// After an exec the environment is the new image's, not the one the
// process started with.
func TestEnvironAfterExecIsTheNewImages(t *testing.T) {
	inContainer(t)
	cmd := exec.Command("/usr/bin/env", "-i", "X=new", "Y=image", testutil.SleepPath(), "600")
	cmd.Env = []string{"OLD=1", "X=old"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	waitExe(t, cmd.Process.Pid, testutil.SleepPath())
	want := []string{"X=new", "Y=image"}
	if got := settled(t, cmd.Process.Pid); !slices.Equal(got, want) {
		t.Fatalf("environ after the exec = %q, want %q", got, want)
	}
}

// A process whose memory this user may not read, one that is gone and one
// with no environment are nil, never an empty list. PID 1 is root's in
// the container and the tests run as nazartest.
func TestEnvironUnreadableIsNil(t *testing.T) {
	inContainer(t)
	if os.Geteuid() == 0 {
		t.Fatal("the tests run as root")
	}
	if got := environ(1); got != nil {
		t.Fatalf("environ of PID 1 = %q, want nil", got)
	}
	if _, _, ok := envRange(1); ok {
		t.Fatal("envRange of PID 1 gave a range: the kernel hides it from another user")
	}
	gone := exec.Command("/bin/true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	if got := environ(gone.Process.Pid); got != nil {
		t.Fatalf("environ of an exited process = %q, want nil", got)
	}
	empty := startWithEnv(t, []string{})
	time.Sleep(100 * time.Millisecond) // past the moment settled waits out
	if got := environ(empty); got != nil {
		t.Fatalf("environ of a process with no environment = %#v, want nil", got)
	}
}

// The range is checked before a byte is read: no start, an empty or
// inverted range and one past the cap are unreadable, though the memory
// itself (this process's own) could be read.
func TestEnvironRefusesOddRanges(t *testing.T) {
	inContainer(t)
	pid := startWithEnv(t, []string{"A=one"})
	settled(t, pid)
	start, end, ok := envRange(pid)
	if !ok || end <= start {
		t.Fatalf("envRange = %d, %d, %v", start, end, ok)
	}
	if got := readEnviron(pid, start, end); !slices.Equal(got, []string{"A=one"}) {
		t.Fatalf("readEnviron over the real range = %q", got)
	}
	for name, r := range map[string][2]uint64{
		"no start":     {0, end},
		"empty":        {start, start},
		"inverted":     {end, start},
		"past the cap": {start, start + maxEnviron + 1},
		"not mapped":   {8, 16},
	} {
		if got := readEnviron(pid, r[0], r[1]); got != nil {
			t.Errorf("readEnviron(%s) = %q, want nil", name, got)
		}
	}
}

// The agent serves one user: only that user's `systemd --user` ends a
// chain. A manager of another user is just a parent.
func TestUserManagerIsTheServedUsers(t *testing.T) {
	inContainer(t)
	dir := t.TempDir()
	manager := filepath.Join(dir, "systemd")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	testutil.CopyFile(t, self, manager)
	cmd, line := startChild(t, manager, "manager", []string{"--user"})
	var sleepPID int
	if _, err := fmt.Sscan(line, &sleepPID); err != nil {
		t.Fatalf("manager printed %q", line)
	}
	t.Cleanup(func() { exec.Command("kill", "-9", fmt.Sprint(sleepPID)).Run() })
	ref := fullRef(t, sleepPID)

	mine := NewFor(os.Geteuid())
	mine.managerExes = []string{manager}
	if info, err := mine.Process(ref); err != nil || info.Parent.PID != 1 {
		t.Fatalf("Parent under the served user's manager = %v, %v; want {PID: 1}", info.Parent, err)
	}
	other := NewFor(os.Geteuid() + 1)
	other.managerExes = []string{manager}
	if info, err := other.Process(ref); err != nil || info.Parent.PID != cmd.Process.Pid {
		t.Fatalf("Parent under another user's manager = %v, %v; want PID-only %d", info.Parent, err, cmd.Process.Pid)
	}
}
