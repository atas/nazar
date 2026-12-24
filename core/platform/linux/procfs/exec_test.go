//go:build linux

package procfs

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/internal/testutil"
)

// The exec watch (exec.go) on real processes. The platform contract's exec
// group runs against it too (core/platform/linux, the linuxplatform tag);
// these are the cases that group has no Execer for.

// execChild is the test binary as a child that execs on cue, in "/", with
// exactly the startup environment env (plus the mode variable).
type execChild struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	ref platform.ProcessRef
	env []string
}

func startExecChild(t *testing.T) *execChild {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := &execChild{env: []string{childEnv + "=execs", "A=one", "B=two words", "C=ü=x"}}
	c.cmd = exec.Command(exe)
	c.cmd.Env, c.cmd.Dir = c.env, "/"
	if c.in, err = c.cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	c.cmd.Stderr = os.Stderr
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.in.Close(); c.cmd.Process.Kill(); c.cmd.Wait() })
	if _, err := io.ReadFull(out, make([]byte, 3)); err != nil {
		t.Fatalf("the child did not start: %v", err)
	}
	c.ref = fullRef(t, c.cmd.Process.Pid)
	return c
}

func (c *execChild) cue(t *testing.T, b byte) {
	t.Helper()
	if _, err := c.in.Write([]byte{b}); err != nil {
		t.Fatal(err)
	}
}

// watch records every exec event of ref.
func watch(t *testing.T, p *Procs, ref platform.ProcessRef) chan platform.ProcessInfo {
	t.Helper()
	ch := make(chan platform.ProcessInfo, 16)
	cancel, err := p.OnProcessExec(ref, func(info platform.ProcessInfo) { ch <- info })
	if err != nil {
		t.Fatalf("OnProcessExec: %v", err)
	}
	t.Cleanup(cancel)
	return ch
}

func nextExec(t *testing.T, ch chan platform.ProcessInfo) platform.ProcessInfo {
	t.Helper()
	select {
	case info := <-ch:
		return info
	case <-time.After(10 * time.Second):
		t.Fatal("no exec event")
	}
	return platform.ProcessInfo{}
}

func noExec(t *testing.T, ch chan platform.ProcessInfo, what string) {
	t.Helper()
	select {
	case info := <-ch:
		t.Fatalf("%s: unexpected exec event %q %q", what, info.Path, info.Args)
	case <-time.After(200 * time.Millisecond):
	}
}

// An exec of the same file again is an exec: the event carries the new
// argv, the folder, the file's hash and the same ref, and the environment
// is exactly what the exec was given. A Go program execs from a thread
// that is not its first, which the kernel handles by another path.
func TestExecWatchSeesAnExecOfTheSameFile(t *testing.T) {
	p := New()
	c := startExecChild(t)
	ch := watch(t, p, c.ref)
	if env, err := p.Environment(c.ref); !errors.Is(err, platform.ErrUnreadable) {
		t.Fatalf("Environment before any exec = %q, %v; want ErrUnreadable", env, err)
	}
	noExec(t, ch, "before the cue")
	c.cue(t, 's')
	info := nextExec(t, ch)
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	want, err := p.CodeHash(self)
	if err != nil {
		t.Fatal(err)
	}
	if info.Ref != c.ref || info.Path != self || !slices.Equal(info.Args, []string{self, "again"}) || info.Cwd != "/" || !slices.Equal(info.Code.CDHash, want) {
		t.Fatalf("exec reported %v %q %q in %q, code %x; want %v %q in / with code %x", info.Ref, info.Path, info.Args, info.Cwd, info.Code.CDHash, c.ref, self, want)
	}
	if env, err := p.Environment(c.ref); err != nil || !slices.Equal(env, c.env) {
		t.Fatalf("Environment = %q, %v; want %q", env, err, c.env)
	}
	noExec(t, ch, "after the one exec")
}

// Two execs in one moment (env, which execs sleep at once) are never taken
// for none: at least one event, at most two, and the last is the image
// that runs, with its own argv. Once that event is in, Environment
// answers for that image.
func TestExecWatchNeverMissesAQuickSecondExec(t *testing.T) {
	sleep, err := filepath.EvalSymlinks(testutil.SleepPath())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		p := New()
		c := startExecChild(t)
		ch := watch(t, p, c.ref)
		c.cue(t, 'q')
		last := nextExec(t, ch)
		for n := 1; last.Path != sleep; n++ {
			if n == 2 {
				t.Fatalf("run %d: two events and the last is %q %q, not sleep", i, last.Path, last.Args)
			}
			last = nextExec(t, ch)
		}
		if len(last.Args) != 2 || filepath.Base(last.Args[0]) != "sleep" || last.Args[1] != "600" {
			t.Fatalf("run %d: the last exec reported %q", i, last.Args)
		}
		if env, err := p.Environment(c.ref); err != nil || !slices.Equal(env, c.env) {
			t.Fatalf("run %d: Environment = %q, %v", i, env, err)
		}
		noExec(t, ch, "after sleep")
	}
}

// An exec the poll has not looked at yet is seen by Environment itself:
// it never answers for an image without every fn having had its exec.
func TestEnvironmentLooksAtTheLatchItself(t *testing.T) {
	p := New()
	c := startExecChild(t)
	ch := watch(t, p, c.ref)
	c.cue(t, 's')
	nextExec(t, ch)
	// Hold the watch's lock so the poll can't step, exec, then ask.
	w := p.execs[c.ref]
	w.mu.Lock()
	// The first image reads another cue: it is the same binary again.
	if _, err := c.in.Write([]byte{'e'}); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); alive(w.latch); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the child did not exec")
		}
	}
	w.mu.Unlock()
	env, err := p.Environment(c.ref)
	select {
	case info := <-ch:
		if !strings.HasSuffix(info.Path, "/sleep") {
			t.Fatalf("the exec reported %q", info.Path)
		}
	default:
		t.Fatalf("Environment answered (%q, %v) for an exec no fn had seen", env, err)
	}
	// An empty startup environment is never a list.
	if !errors.Is(err, platform.ErrUnreadable) {
		t.Fatalf("Environment of an image with no environment = %q, %v; want ErrUnreadable", env, err)
	}
}

// A process that ends without an exec gives no event, and its environment
// is ErrNoProcess from then on.
func TestExecWatchExitIsNotAnExec(t *testing.T) {
	p := New()
	c := startExecChild(t)
	ch := watch(t, p, c.ref)
	c.cmd.Process.Kill()
	c.cmd.Wait()
	noExec(t, ch, "after the exit")
	if _, err := p.Environment(c.ref); !errors.Is(err, platform.ErrNoProcess) {
		t.Fatalf("Environment after the exit: %v, want ErrNoProcess", err)
	}
	// The first watch is still on; a second one of the ended process is refused.
	if cancel, err := p.OnProcessExec(c.ref, func(platform.ProcessInfo) {}); err == nil {
		cancel()
		t.Fatal("a process that ended was watched again")
	}
}

// A process in another mount namespace runs files this agent can't name:
// its exec is reported as an exec of nothing, which matches no plan.
func TestExecInAnotherMountNamespaceIsAnExecOfNothing(t *testing.T) {
	unshare := userNamespaces(t)
	sleep := testutil.SleepPath()
	cmd := exec.Command(unshare, "-rm", "sh", "-c", "echo ok; read x; exec "+sleep+" 600")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); cmd.Process.Kill(); cmd.Wait() })
	if _, err := io.ReadFull(out, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	p := New()
	ref := fullRef(t, cmd.Process.Pid)
	ch := watch(t, p, ref)
	in.Write([]byte("\n"))
	if info := nextExec(t, ch); !info.Ref.IsZero() || info.Path != "" || len(info.Args) != 0 {
		t.Fatalf("an exec in another mount namespace was reported as %v %q %q", info.Ref, info.Path, info.Args)
	}
}

// The same exec in this mount namespace is reported in full: the test
// above fails for the namespace and nothing else.
func TestExecInThisMountNamespaceIsReported(t *testing.T) {
	sleep := testutil.SleepPath()
	cmd := exec.Command("sh", "-c", "echo ok; read x; exec "+sleep+" 600")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); cmd.Process.Kill(); cmd.Wait() })
	if _, err := io.ReadFull(out, make([]byte, 3)); err != nil {
		t.Fatal(err)
	}
	p := New()
	ref := fullRef(t, cmd.Process.Pid)
	ch := watch(t, p, ref)
	in.Write([]byte("\n"))
	real, _ := filepath.EvalSymlinks(sleep)
	if info := nextExec(t, ch); info.Ref != ref || info.Path != real {
		t.Fatalf("exec reported %v %q, want %v %q", info.Ref, info.Path, ref, real)
	}
}

// Only a full ref of a live process is watched.
func TestExecWatchRefusesOtherRefs(t *testing.T) {
	p := New()
	c := startExecChild(t)
	for name, ref := range map[string]platform.ProcessRef{
		"zero":       {},
		"pid only":   {PID: c.ref.PID},
		"generation": {PID: c.ref.PID, Generation: c.ref.Generation + 1},
	} {
		if cancel, err := p.OnProcessExec(ref, func(platform.ProcessInfo) {}); err == nil {
			cancel()
			t.Errorf("OnProcessExec(%s) succeeded", name)
		}
		if _, err := p.Environment(ref); !errors.Is(err, platform.ErrNoProcess) {
			t.Errorf("Environment(%s): %v, want ErrNoProcess", name, err)
		}
	}
}
