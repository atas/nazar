//go:build linux

package terminal

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/linux/procfs"
	"github.com/atas/nazar/internal/linuxtest/pty"
	"github.com/atas/nazar/internal/testutil"
)

func ref(t *testing.T, pid int) platform.ProcessRef {
	t.Helper()
	st, err := procfs.ReadStat(pid)
	if err != nil {
		t.Fatal(err)
	}
	return platform.ProcessRef{PID: pid, Generation: procfs.Generation(st.StartTicks)}
}

// Only a program in the foreground of its own terminal is asked in, and
// nobody else's terminal is touched. The prompt itself is tested with the
// real pkttyagent and polkit (test/linux/e2e, TestServer…).
func TestLoginRefusesWhereNobodyCanAnswer(t *testing.T) {
	sleep := func(attr *syscall.SysProcAttr) *exec.Cmd {
		c := exec.Command("/bin/sleep", "60")
		c.SysProcAttr = attr
		return c
	}
	_, tty := pty.Open(t)
	inTTY := sleep(&syscall.SysProcAttr{Setsid: true, Setctty: true})
	inTTY.Stdin = tty
	foreground := testutil.StartKilled(t, inTTY).Process.Pid
	none := testutil.StartKilled(t, sleep(&syscall.SysProcAttr{Setsid: true})).Process.Pid

	// job is a job that a shell starts with & and waits for, in front of its
	// own terminal.
	job := func(before string) int {
		_, tty := pty.Open(t)
		sh := exec.Command("/bin/bash", "-c", before+"/bin/sleep 60 & echo $!; wait")
		sh.ExtraFiles = []*os.File{tty}
		sh.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
		_, _, out := testutil.StartChild(t, sh)
		line, ok := testutil.ReadLine(out, 10*time.Second)
		if !ok {
			t.Fatal("the shell printed no pid")
		}
		pid, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { syscall.Kill(pid, syscall.SIGKILL) })
		testutil.WaitFor(t, 10*time.Second, "the job to run", func() bool {
			comm, _ := os.ReadFile(procfs.Path(pid, "comm"))
			return string(comm) == "sleep\n"
		})
		return pid
	}
	background := job("set -m; ") // job control: a process group of its own
	script := job("")             // a script's: the script's own group, the keys' signals ignored

	// A program that reads each key as it is typed: vim, or an ssh login.
	_, tty3 := pty.Open(t)
	raw := pty.Termios(t, tty3)
	raw.Lflag &^= unix.ICANON | unix.ECHO
	if err := unix.IoctlSetTermios(int(tty3.Fd()), unix.TCSETS, raw); err != nil {
		t.Fatal(err)
	}
	inRaw := sleep(&syscall.SysProcAttr{Setsid: true, Setctty: true})
	inRaw.Stdin = tty3
	reading := testutil.StartKilled(t, inRaw).Process.Pid

	stale := ref(t, foreground)
	stale.Generation++
	for name, c := range map[string]struct {
		caller platform.ProcessRef
		want   error
	}{
		"no terminal":       {ref(t, none), errNoTerminal},
		"in the background": {ref(t, background), errBackground},
		"a script's job":    {ref(t, script), errBackground},
		"keys being read":   {ref(t, reading), errReading},
		"another start":     {stale, platform.ErrNoProcess},
		"no such process":   {platform.ProcessRef{PID: 1 << 22, Generation: 2}, platform.ErrNoProcess},
	} {
		if _, err := New().Login(context.Background(), c.caller); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	dev, err := controlling(ref(t, foreground))
	if err != nil {
		t.Fatal(err)
	}
	f, err := openDevice(dev)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if f.Name() != tty.Name() {
		t.Errorf("opened %s, want %s", f.Name(), tty.Name())
	}
	var st unix.Stat_t
	if err := unix.Stat(tty.Name(), &st); err != nil || uint64(st.Rdev) != dev {
		t.Errorf("device %d, want %d (%v)", dev, st.Rdev, err)
	}
}

// An ssh that holds its terminal above fd 2 has a session open and sends
// the keys on. One that is still logging in is asked for, and so is any
// other program with such a descriptor.
func TestOpenRefusesAnSSHWithASession(t *testing.T) {
	sleep, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	ssh := filepath.Join(t.TempDir(), "ssh")
	testutil.WriteFile(t, ssh, string(sleep), 0o755)
	for name, c := range map[string]struct {
		program string
		copies  bool
		want    error
	}{
		"ssh logging in":      {ssh, false, nil},
		"ssh with a session":  {ssh, true, errReading},
		"another program too": {"/bin/sleep", true, nil},
	} {
		_, tty := pty.Open(t)
		cmd := exec.Command(c.program, "60")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
		if c.copies {
			cmd.ExtraFiles = []*os.File{tty}
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		s, err := open(ref(t, testutil.StartKilled(t, cmd).Process.Pid))
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if s != nil {
			s.close()
		}
	}
}
