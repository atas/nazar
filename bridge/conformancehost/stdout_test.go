//go:build darwin

package main

// The Stdout hook sets up what each case says, as an independent
// observer sees it: lsof's record of the writer's fd 1 (its type, and for
// a pipe its peer end's kernel address) and of the fds this host holds.
// The suite's answers come from the platform's own query; this pins the
// ground truth they are judged against.

import (
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/atas/nazar/core/platform/conformance"
	"github.com/atas/nazar/core/platform/pipes"
	"golang.org/x/sys/unix"
)

// lsofFD is one fd of lsof -F ftdn: its number, type (PIPE, REG, CHR,
// unix, …), device (a pipe end's address) and name (a pipe's peer end, as
// ->0x…).
type lsofFD struct{ fd, typ, dev, name string }

func lsofFDs(t *testing.T, pid int) []lsofFD {
	t.Helper()
	out, err := exec.Command("/usr/sbin/lsof", "-n", "-P", "-p", strconv.Itoa(pid), "-F", "ftdn").Output()
	if err != nil && len(out) == 0 {
		t.Fatalf("lsof -p %d: %v", pid, err)
	}
	var fds []lsofFD
	for _, l := range strings.Split(string(out), "\n") {
		if l == "" {
			continue
		}
		switch v := l[1:]; l[0] {
		case 'f':
			fds = append(fds, lsofFD{fd: v})
		case 't':
			fds[len(fds)-1].typ = v
		case 'd':
			fds[len(fds)-1].dev = v
		case 'n':
			fds[len(fds)-1].name = v
		}
	}
	return fds
}

func fd1(t *testing.T, pid int) (lsofFD, bool) {
	for _, f := range lsofFDs(t, pid) {
		if f.fd == "1" {
			return f, true
		}
	}
	return lsofFD{}, false
}

// holdsPeer reports whether pid holds the other end of the pipe end p.
func holdsPeer(t *testing.T, pid int, p lsofFD) bool {
	_, ok := peerFD(t, pid, p)
	return ok
}

// peerFD is the fd through which pid holds the other end of the pipe end p.
func peerFD(t *testing.T, pid int, p lsofFD) (int, bool) {
	for _, f := range lsofFDs(t, pid) {
		if f.typ == "PIPE" && "->"+f.dev == p.name {
			fd, err := strconv.Atoi(strings.TrimRight(f.fd, "rwu"))
			return fd, err == nil
		}
	}
	return 0, false
}

// childrenNamed are the children of parent that run a program called
// name, as pgrep lists them.
func childrenNamed(t *testing.T, parent int, name string) []int {
	t.Helper()
	out, _ := exec.Command("/usr/bin/pgrep", "-P", strconv.Itoa(parent), "-x", name).Output()
	var pids []int
	for _, s := range strings.Fields(string(out)) {
		if pid, err := strconv.Atoi(s); err == nil {
			pids = append(pids, pid)
		}
	}
	return pids
}

// anyOther reports whether ok holds for one of pids that is not not.
func anyOther(pids []int, not int, ok func(pid int) bool) bool {
	return slices.ContainsFunc(pids, func(pid int) bool { return pid != not && ok(pid) })
}

// wantCloseOnExec: the read end this host holds of the pipe of the
// writer's fd 1, f, is close-on-exec, as a pipe it opened itself is, or
// is not (the inherited case).
func wantCloseOnExec(t *testing.T, f lsofFD, want bool) {
	t.Helper()
	fd, ok := peerFD(t, os.Getpid(), f)
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if !ok || err != nil || (flags&unix.FD_CLOEXEC != 0) != want {
		t.Fatalf("this host's fd %d of the pipe: flags %#x, %v", fd, flags, err)
	}
}

// wantReadEndShared: this host's other child, not writer, holds the read
// end too.
func wantReadEndShared(t *testing.T, writer int, f lsofFD) {
	t.Helper()
	sleeps := childrenNamed(t, os.Getpid(), "sleep")
	if !anyOther(sleeps, writer, func(pid int) bool { return holdsPeer(t, pid, f) }) {
		t.Fatalf("no other child of this host holds the other end of fd 1's pipe (%v)", sleeps)
	}
}

// wantWriteEndShared: this host's other child, not writer, holds the
// write end too, on its fd 1: the same end (lsof's address of it), not
// another pipe's.
func wantWriteEndShared(t *testing.T, writer int, f lsofFD) {
	t.Helper()
	sleeps := childrenNamed(t, os.Getpid(), "sleep")
	if !anyOther(sleeps, writer, func(pid int) bool {
		cf, ok := fd1(t, pid)
		return ok && cf.typ == "PIPE" && cf.dev == f.dev
	}) {
		t.Fatalf("no other child of this host holds fd 1's write end (%v)", sleeps)
	}
}

// wantCatHoldsOtherEnd: the other end of the pipe is held by cat, a child
// of parent, whose own stdout comes to this host.
func wantCatHoldsOtherEnd(t *testing.T, parent int, f lsofFD) {
	t.Helper()
	cats := childrenNamed(t, parent, "cat")
	if len(cats) == 0 || !holdsPeer(t, cats[0], f) {
		t.Fatalf("cat (%v) does not hold the other end of fd 1's pipe", cats)
	}
	if cf, ok := fd1(t, cats[0]); !ok || cf.typ != "PIPE" || !holdsPeer(t, os.Getpid(), cf) {
		t.Fatalf("cat's fd 1 = %+v: not a pipe this host reads", cf)
	}
}

func TestStdoutHookSetsUpEachCase(t *testing.T) {
	self := os.Getpid()
	for _, tc := range []struct {
		c        conformance.StdoutCase
		typ      string // lsof's type of the writer's fd 1; "" for no fd 1
		selfPeer bool   // this host holds the other end of that pipe
	}{
		{conformance.StdoutPiped, "PIPE", true},
		{conformance.StdoutPipedElsewhere, "PIPE", false},
		{conformance.StdoutSharedReadEnd, "PIPE", true},
		{conformance.StdoutSharedWriteEnd, "PIPE", true},
		{conformance.StdoutInheritedReadEnd, "PIPE", true},
		{conformance.StdoutRelayed, "PIPE", false},
		{conformance.StdoutFile, "REG", false},
		{conformance.StdoutTerminal, "CHR", false},
		{conformance.StdoutSocket, "unix", false},
		{conformance.StdoutReadEnd, "PIPE", true}, // the write end: lsof does not say which
		{conformance.StdoutClosed, "", false},
	} {
		t.Run(string(tc.c), func(t *testing.T) {
			c := newChildren(t)
			t.Cleanup(c.KillAll)
			w, r := c.Stdout(t, tc.c)
			if r.PID != self || r.Generation != generation(t, self) {
				t.Fatalf("reader %v, want this host", r)
			}
			if w.Generation != generation(t, w.PID) {
				t.Fatalf("writer %v is not a full live ref", w)
			}
			f, ok := fd1(t, w.PID)
			if tc.typ == "" {
				if ok {
					t.Fatalf("fd 1 is open: %+v", f)
				}
				return
			}
			if !ok || f.typ != tc.typ {
				t.Fatalf("fd 1 = %+v, want type %s", f, tc.typ)
			}
			if tc.typ == "PIPE" && holdsPeer(t, self, f) != tc.selfPeer {
				t.Fatalf("this host holds the other end of fd 1's pipe: %v, want %v", !tc.selfPeer, tc.selfPeer)
			}
			switch tc.c {
			case conformance.StdoutPiped:
				wantCloseOnExec(t, f, true)
			case conformance.StdoutInheritedReadEnd:
				wantCloseOnExec(t, f, false)
			case conformance.StdoutSharedReadEnd:
				wantCloseOnExec(t, f, true)
				wantReadEndShared(t, w.PID, f)
			case conformance.StdoutSharedWriteEnd:
				wantCloseOnExec(t, f, true)
				wantWriteEndShared(t, w.PID, f)
			case conformance.StdoutRelayed:
				wantCatHoldsOtherEnd(t, w.PID, f) // the relay's child
			case conformance.StdoutPipedElsewhere:
				wantCatHoldsOtherEnd(t, self, f) // this host's child
			}
		})
	}
	t.Run("gone", func(t *testing.T) {
		c := newChildren(t)
		t.Cleanup(c.KillAll)
		w, _ := c.Stdout(t, conformance.StdoutGone)
		if k, err := unix.SysctlKinfoProc("kern.proc.pid", w.PID); err == nil && int(k.Proc.P_pid) == w.PID &&
			pipes.Generation(k) == w.Generation {
			t.Fatalf("writer %v still live", w)
		}
	})
}
