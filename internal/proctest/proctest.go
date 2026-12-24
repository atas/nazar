// Package proctest starts and ends real processes for the platform
// conformance suite (core/platform/conformance), the same way on macOS
// and Linux: the children table behind the Spawn and Exit hooks, and the
// Stdout hook. What differs between the two systems is two seams, Ref and
// Terminal. Test-only code; nothing in it ships.
package proctest

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/conformance"
	"golang.org/x/sys/unix"
)

// Children is the processes one test started. KillAll ends them.
type Children struct {
	T *testing.T
	// Ref is the full ref of a live process, as the platform forms it.
	Ref func(t *testing.T, pid int) platform.ProcessRef
	// Terminal opens a pty (O_NOCTTY: never this process's terminal) and
	// returns its controller, which stays here, and its terminal side, for
	// a child's fd 1.
	Terminal func(t *testing.T) (ptmx, tty *os.File)

	mu    sync.Mutex
	cmds  map[int]*exec.Cmd
	close []func()
}

// Start starts cmd and tracks it until Exit or KillAll.
func (c *Children) Start(cmd *exec.Cmd) *exec.Cmd {
	if err := cmd.Start(); err != nil {
		c.T.Fatalf("start %s: %v", cmd.Path, err)
	}
	c.mu.Lock()
	if c.cmds == nil {
		c.cmds = map[int]*exec.Cmd{}
	}
	c.cmds[cmd.Process.Pid] = cmd
	c.mu.Unlock()
	return cmd
}

// Keep has f run at KillAll, after the children are gone.
func (c *Children) Keep(f func()) {
	c.mu.Lock()
	c.close = append(c.close, f)
	c.mu.Unlock()
}

// Spawn is the conformance Spawn hook: a /bin/sleep.
func (c *Children) Spawn() platform.ProcessRef {
	cmd := c.Start(exec.Command("/bin/sleep", "3600"))
	return c.Ref(c.T, cmd.Process.Pid)
}

// Exit is the conformance Exit hook: it kills and reaps the child.
func (c *Children) Exit(ref platform.ProcessRef) {
	c.mu.Lock()
	cmd := c.cmds[ref.PID]
	delete(c.cmds, ref.PID)
	c.mu.Unlock()
	if cmd == nil {
		c.T.Fatalf("Exit of %v, which the suite did not spawn", ref)
	}
	cmd.Process.Kill()
	cmd.Wait() // reaped: gone for the platform too
}

// Tracked reports whether pid is a child that neither Exit nor KillAll
// has ended.
func (c *Children) Tracked(pid int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cmds[pid] != nil
}

// KillAll ends every child still running and runs what Keep was given.
// The table can be used again afterwards.
func (c *Children) KillAll() {
	c.mu.Lock()
	cmds, closers := c.cmds, c.close
	c.cmds, c.close = nil, nil
	c.mu.Unlock()
	for _, cmd := range cmds {
		cmd.Process.Kill()
		cmd.Wait()
	}
	for _, f := range closers {
		f()
	}
}

// Stdout is the conformance Stdout hook over real processes: this process
// is the reader, as kubectl is for its exec plugin, and every writer is
// its child (/bin/sleep, or /bin/sh and /bin/bash that exec it). It
// returns the writer (the process whose fd 1 the case set up) and the
// reader, both as full refs. Nothing writes to any of the pipes; every
// end this process keeps is closed at KillAll. For StdoutGone the writer
// has exited and been reaped before Stdout returns.
func (c *Children) Stdout(t *testing.T, sc conformance.StdoutCase) (writer, reader platform.ProcessRef) {
	t.Helper()
	self := c.Ref(t, os.Getpid())
	keep := func(cl io.Closer) { c.Keep(func() { cl.Close() }) }
	ref := func(cmd *exec.Cmd) platform.ProcessRef { return c.Ref(t, cmd.Process.Pid) }
	sleep := func() *exec.Cmd { return exec.Command("/bin/sleep", "600") }
	pipe := func() (r, w *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		return r, w
	}
	// started starts cmd with its fd 1 set to f, which this process then
	// closes: the child holds the only copy.
	started := func(cmd *exec.Cmd, f *os.File) *exec.Cmd {
		cmd.Stdout = f
		c.Start(cmd)
		f.Close()
		return cmd
	}
	switch sc {
	case conformance.StdoutPiped, conformance.StdoutGone:
		cmd := sleep()
		out, err := cmd.StdoutPipe() // the read end stays here
		if err != nil {
			t.Fatal(err)
		}
		c.Start(cmd)
		keep(out)
		w := ref(cmd)
		if sc == conformance.StdoutGone {
			c.Exit(w)
		}
		return w, self
	case conformance.StdoutSharedReadEnd:
		// This process reads the writer's pipe, and its other child holds
		// a copy of the read end on fd 0.
		r, w := pipe()
		keep(r)
		holder := sleep()
		holder.Stdin = r
		c.Start(holder)
		return ref(started(sleep(), w)), self
	case conformance.StdoutSharedWriteEnd:
		// This process alone reads the writer's pipe, and its other child
		// holds a copy of the write end on fd 1, as a co-writer does.
		r, w := pipe()
		keep(r)
		cowriter := sleep()
		cowriter.Stdout = w
		c.Start(cowriter)
		return ref(started(sleep(), w)), self
	case conformance.StdoutInheritedReadEnd:
		// This process reads the writer's pipe through an fd that is not
		// close-on-exec, as a process holds a pipe it inherited. The flag
		// is cleared once the writer runs, and no other child starts while
		// this process keeps it, so the read end has no other reference.
		r, w := pipe()
		keep(r)
		cmd := started(sleep(), w)
		if _, err := unix.FcntlInt(r.Fd(), unix.F_SETFD, 0); err != nil {
			t.Fatal(err)
		}
		return ref(cmd), self
	case conformance.StdoutPipedElsewhere:
		r, w := pipe()
		cat := exec.Command("/bin/cat")
		cat.Stdin = r
		out, err := cat.StdoutPipe() // this process reads another pipe: cat's
		if err != nil {
			t.Fatal(err)
		}
		c.Start(cat)
		keep(out)
		r.Close()
		return ref(started(sleep(), w)), self
	case conformance.StdoutRelayed:
		cmd := exec.Command("/bin/bash", "-c", "exec > >(exec /bin/cat); echo ready >&2; exec /bin/sleep 600")
		return ref(c.whenReady(t, cmd, keep)), self
	case conformance.StdoutClosed:
		cmd := exec.Command("/bin/sh", "-c", "exec 1>&-; echo ready >&2; exec /bin/sleep 600")
		return ref(c.whenReady(t, cmd, keep)), self
	case conformance.StdoutFile:
		f, err := os.CreateTemp(t.TempDir(), "stdout")
		if err != nil {
			t.Fatal(err)
		}
		return ref(started(sleep(), f)), self
	case conformance.StdoutTerminal:
		ptmx, tty := c.Terminal(t)
		keep(ptmx)
		return ref(started(sleep(), tty)), self
	case conformance.StdoutSocket:
		// SOCK_CLOEXEC is Linux only, so the flag is set under the fork
		// lock: no child starts between the two calls.
		syscall.ForkLock.RLock()
		fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err == nil {
			unix.CloseOnExec(fds[0])
			unix.CloseOnExec(fds[1])
		}
		syscall.ForkLock.RUnlock()
		if err != nil {
			t.Fatal(err)
		}
		keep(os.NewFile(uintptr(fds[0]), "socket"))
		return ref(started(sleep(), os.NewFile(uintptr(fds[1]), "socket"))), self
	case conformance.StdoutReadEnd:
		r, w := pipe()
		keep(w)
		return ref(started(sleep(), r)), self
	}
	t.Fatalf("unknown stdout case %q", sc)
	return platform.ProcessRef{}, platform.ProcessRef{}
}

// whenReady starts a shell script with its stdout piped to this process
// and returns once it said "ready" on stderr, after its own redirection.
func (c *Children) whenReady(t *testing.T, cmd *exec.Cmd, keep func(io.Closer)) *exec.Cmd {
	t.Helper()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	errp, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	c.Start(cmd)
	keep(out)
	keep(errp)
	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(errp).ReadString('\n')
		ready <- line
	}()
	select {
	case line := <-ready:
		if strings.TrimSpace(line) != "ready" {
			t.Fatalf("%s: %q on stderr, want ready", cmd.Path, line)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not get ready", cmd.Path)
	}
	return cmd
}
