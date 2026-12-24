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
	var cmd *exec.Cmd
	switch sc {
	case conformance.StdoutPiped, conformance.StdoutGone:
		cmd = sleep()
		out, err := cmd.StdoutPipe() // the read end stays here
		if err != nil {
			t.Fatal(err)
		}
		c.Start(cmd)
		c.keep(out)
		if sc == conformance.StdoutGone {
			w := c.Ref(t, cmd.Process.Pid)
			c.Exit(w)
			return w, c.Ref(t, os.Getpid())
		}
	case conformance.StdoutSharedReadEnd:
		cmd = c.sharedPipe(t, true)
	case conformance.StdoutSharedWriteEnd:
		cmd = c.sharedPipe(t, false)
	case conformance.StdoutInheritedReadEnd:
		cmd = c.inheritedReadEnd(t)
	case conformance.StdoutPipedElsewhere:
		cmd = c.pipedElsewhere(t)
	case conformance.StdoutRelayed:
		cmd = c.whenReady(t, exec.Command("/bin/bash", "-c", "exec > >(exec /bin/cat); echo ready >&2; exec /bin/sleep 600"))
	case conformance.StdoutClosed:
		cmd = c.whenReady(t, exec.Command("/bin/sh", "-c", "exec 1>&-; echo ready >&2; exec /bin/sleep 600"))
	case conformance.StdoutFile:
		f, err := os.CreateTemp(t.TempDir(), "stdout")
		if err != nil {
			t.Fatal(err)
		}
		cmd = c.started(sleep(), f)
	case conformance.StdoutTerminal:
		ptmx, tty := c.Terminal(t)
		c.keep(ptmx)
		cmd = c.started(sleep(), tty)
	case conformance.StdoutSocket:
		cmd = c.socketPair(t)
	case conformance.StdoutReadEnd:
		r, w := pipe(t)
		c.keep(w)
		cmd = c.started(sleep(), r)
	default:
		t.Fatalf("unknown stdout case %q", sc)
	}
	return c.Ref(t, cmd.Process.Pid), c.Ref(t, os.Getpid())
}

// sleep is a writer that writes nothing.
func sleep() *exec.Cmd { return exec.Command("/bin/sleep", "600") }

func pipe(t *testing.T) (r, w *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	return r, w
}

// keep closes an end this process holds at KillAll.
func (c *Children) keep(cl io.Closer) { c.Keep(func() { cl.Close() }) }

// started starts cmd with its fd 1 set to f, which this process then
// closes: the child holds the only copy.
func (c *Children) started(cmd *exec.Cmd, f *os.File) *exec.Cmd {
	cmd.Stdout = f
	c.Start(cmd)
	f.Close()
	return cmd
}

// sharedPipe is a writer whose pipe this process reads, with an end of the
// pipe held by another child of this process too: a copy of the read end
// on its fd 0 (readEnd), or a copy of the write end on its fd 1, as a
// co-writer has it.
func (c *Children) sharedPipe(t *testing.T, readEnd bool) *exec.Cmd {
	t.Helper()
	r, w := pipe(t)
	c.keep(r)
	other := sleep()
	if readEnd {
		other.Stdin = r
	} else {
		other.Stdout = w
	}
	c.Start(other)
	return c.started(sleep(), w)
}

// inheritedReadEnd is a writer whose pipe this process reads through an fd
// that is not close-on-exec, as a process holds a pipe it inherited. The
// flag is cleared once the writer runs, and no other child starts while
// this process keeps it, so the read end has no other reference.
func (c *Children) inheritedReadEnd(t *testing.T) *exec.Cmd {
	t.Helper()
	r, w := pipe(t)
	c.keep(r)
	cmd := c.started(sleep(), w)
	if _, err := unix.FcntlInt(r.Fd(), unix.F_SETFD, 0); err != nil {
		t.Fatal(err)
	}
	return cmd
}

// pipedElsewhere is a writer whose pipe /bin/cat reads; this process reads
// another pipe, cat's.
func (c *Children) pipedElsewhere(t *testing.T) *exec.Cmd {
	t.Helper()
	r, w := pipe(t)
	cat := exec.Command("/bin/cat")
	cat.Stdin = r
	out, err := cat.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	c.Start(cat)
	c.keep(out)
	r.Close()
	return c.started(sleep(), w)
}

// socketPair is a writer whose fd 1 is one end of a socket pair; the other
// end stays here.
func (c *Children) socketPair(t *testing.T) *exec.Cmd {
	t.Helper()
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
	c.keep(os.NewFile(uintptr(fds[0]), "socket"))
	return c.started(sleep(), os.NewFile(uintptr(fds[1]), "socket"))
}

// whenReady starts a shell script with its stdout piped to this process
// and returns once it said "ready" on stderr, after its own redirection.
func (c *Children) whenReady(t *testing.T, cmd *exec.Cmd) *exec.Cmd {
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
	c.keep(out)
	c.keep(errp)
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
