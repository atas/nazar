//go:build linux

package terminal

import (
	"context"
	"errors"
	"fmt"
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

// runsEnv has this binary stand for a Go program that runs another one: it
// prints its own pid and the other's, and waits.
const runsEnv = "NAZAR_TEST_RUNS_SLEEP"

func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "ssh" { // fakeSSH
		time.Sleep(time.Minute)
		return
	}
	if os.Getenv(runsEnv) == "" {
		os.Exit(m.Run())
	}
	c := exec.Command("/bin/sleep", "60")
	if err := c.Start(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(os.Getpid(), c.Process.Pid)
	c.Wait()
}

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

	// job runs script in a shell in front of its own terminal, and returns
	// the pids the script prints. The last is a sleep's.
	job := func(script string) []int {
		_, tty := pty.Open(t)
		sh := exec.Command("/bin/bash", "-c", script)
		sh.ExtraFiles = []*os.File{tty}
		sh.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
		_, _, out := testutil.StartChild(t, sh)
		line, ok := testutil.ReadLine(out, 10*time.Second)
		if !ok {
			t.Fatal("the shell printed no pid")
		}
		var pids []int
		for _, f := range strings.Fields(line) {
			pid, err := strconv.Atoi(f)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { syscall.Kill(pid, syscall.SIGKILL) })
			pids = append(pids, pid)
		}
		testutil.WaitFor(t, 10*time.Second, "the job to run", func() bool {
			comm, _ := os.ReadFile(procfs.Path(pids[len(pids)-1], "comm"))
			return string(comm) == "sleep\n"
		})
		return pids
	}
	background := job("set -m; /bin/sleep 60 & echo $!; wait")[0] // job control: a process group of its own
	script := job("/bin/sleep 60 & echo $!; wait")[0]             // a script's: the script's own group, the keys' signals ignored
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Go catches SIGQUIT whatever it inherits, and what it runs has the
	// default for it.
	goJob := job(runsEnv + "=1 '" + self + "' & wait")
	// The ssh of a sftp that Perl's system() runs: it ignores SIGINT, and
	// Perl, waiting for it, both. All of it is in the foreground.
	const sftp = `trap "" INT; echo $$; exec /bin/sleep 60`
	underSystem := job(`perl -e 'system("/bin/bash", "-c", $ARGV[0])' '` + sftp + `'; true`)[0]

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
		"a Go program's":    {ref(t, goJob[0]), errBackground},
		"what that runs":    {ref(t, goJob[1]), errBackground},
		"keys being read":   {ref(t, reading), errReading},
		"another start":     {stale, platform.ErrNoProcess},
		"no such process":   {platform.ProcessRef{PID: 1 << 22, Generation: 2}, platform.ErrNoProcess},
	} {
		if _, err := New().Login(context.Background(), c.caller); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if _, err := controlling(ref(t, underSystem)); err != nil {
		t.Errorf("a program that system() runs in the foreground: %v", err)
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
	// After su the terminal is still the first user's, and closed to this one.
	if err := os.Chmod(tty.Name(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := openDevice(dev); !errors.Is(err, errOthers) {
		t.Errorf("a terminal this user can't open: %v, want %v", err, errOthers)
	}
}

// fakeSSH is a program named ssh that only waits: this binary, by another
// name. A copy of sleep would not do: Ubuntu's looks at its own name.
func fakeSSH(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ssh := filepath.Join(t.TempDir(), "ssh")
	if err := os.Symlink(self, ssh); err != nil {
		t.Fatal(err)
	}
	return ssh
}

// An ssh that holds its terminal above fd 2 has a session open and sends
// the keys on. One that is still logging in is asked for, and so is any
// other program with such a descriptor.
func TestOpenRefusesAnSSHWithASession(t *testing.T) {
	ssh := fakeSSH(t)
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

// Another ssh in the same job whose standard input is the terminal takes
// part of what is typed: no prompt, and an open one ends. With another
// standard input it reads no key, and other programs are not looked at.
func TestAnotherSSHInTheJob(t *testing.T) {
	ssh := fakeSSH(t)
	for name, c := range map[string]struct {
		program, stdin string
		want           error
	}{
		"ssh on the terminal":         {ssh, "/dev/tty", errReading},
		"ssh on the terminal by name": {ssh, "$(readlink /proc/self/fd/3)", errReading},
		"ssh on /dev/null":            {ssh, "/dev/null", nil},
		"another program":             {"/bin/sleep", "/dev/tty", nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, tty := pty.Open(t)
			start := filepath.Join(t.TempDir(), "start")
			// The shell becomes the ssh that asks, and the other one starts
			// next to it when the test says so.
			sh := exec.Command("/bin/bash", "-c", `(until [ -e "$2" ]; do /bin/sleep 0.02; done; exec "$1" 61 <`+c.stdin+`) & exec "$0" 60`, ssh, c.program, start)
			sh.Stdin, sh.Stdout, sh.Stderr = tty, tty, tty
			sh.ExtraFiles = []*os.File{tty}
			sh.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			pid := testutil.StartKilled(t, sh).Process.Pid
			job := func(program, arg string) bool {
				pids, err := procfs.PIDs()
				if err != nil {
					t.Fatal(err)
				}
				for _, p := range pids {
					if pgrp, err := unix.Getpgid(p); err != nil || pgrp != pid {
						continue
					}
					if args, err := os.ReadFile(procfs.Path(p, "cmdline")); err == nil && string(args) == program+"\x00"+arg+"\x00" {
						return true
					}
				}
				return false
			}
			testutil.WaitFor(t, 10*time.Second, "the ssh that asks", func() bool { return job(ssh, "60") })
			caller := ref(t, pid)
			if anotherSSH(pid, tty.Name()) {
				t.Fatal("another ssh, before there is one")
			}
			ended := make(chan struct{})
			go func() { stillAlone(t.Context(), caller, tty.Name()); close(ended) }()
			testutil.NoRecv(t, ended, 3*lookEvery, "an open prompt ended with the ssh alone")
			testutil.WriteFile(t, start, "", 0o600)
			testutil.WaitFor(t, 10*time.Second, "the other program", func() bool { return job(c.program, "61") })
			if c.want != nil {
				testutil.Recv(t, ended, 5*time.Second, "an open prompt did not end")
			} else {
				testutil.NoRecv(t, ended, 3*lookEvery, "an open prompt ended")
			}
			if got := anotherSSH(pid, tty.Name()); got != (c.want != nil) {
				t.Fatalf("anotherSSH = %v, want %v", got, c.want != nil)
			}
		})
	}
}
