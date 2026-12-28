//go:build linux

package terminal

import (
	"context"
	"errors"
	"os"
	"os/exec"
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

	// sh starts a job in the background of its terminal and stays in front.
	_, tty2 := pty.Open(t)
	sh := exec.Command("/bin/bash", "-c", "set -m; sleep 60 & echo $!; wait")
	sh.ExtraFiles = []*os.File{tty2}
	sh.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	_, _, out := testutil.StartChild(t, sh)
	line, ok := testutil.ReadLine(out, 10*time.Second)
	if !ok {
		t.Fatal("the shell printed no pid")
	}
	background, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(background, syscall.SIGKILL) })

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
