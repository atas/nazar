//go:build linux

package procfs

import (
	"errors"
	"os"
	"sync"
	"time"

	"github.com/atas/nazar/core/platform"
	"golang.org/x/sys/unix"
)

// platform.Exec on Linux, without root: the exec watch nazar run's late-env
// handover needs (secrets design 6.3 step 6).
//
// Linux tells no one but root when a process execs (the proc connector
// needs CAP_NET_ADMIN), so the watch does not wait for an event. It holds a
// latch. An open /proc/<pid>/maps is bound to the memory image (the
// mm_struct) the process had when the file was opened, not to the PID: the
// kernel takes the image at open (proc_maps_open) and a read answers
// nothing once that image is gone. An exec is the only way a process gets
// another image, so "the latch reads empty and the process is still there"
// means it exec'd, however long ago and however briefly the image in
// between ran. Nothing is sampled that an exec could slip past: the latch is
// looked at every execPoll and again inside every Environment call, so the
// daemon never compares a process with its plan across an exec it has not
// been told of.
//
// What is read at an exec (the path, argv, folder, file hash and startup
// environment) is read under a new latch, opened first and found alive
// after the last read: every part then describes that one image. If the
// image was replaced meanwhile the exec is reported as an exec of nothing,
// which matches no plan, and the next one is read in turn.
//
// What this does not give (THREAT-MODEL 7.5): the process runs while it is
// read (as on macOS, where the event comes first by microseconds; here the
// read begins within execPoll); two execs between two looks of the latch
// are reported as one, read after the later; a program that shares its
// image with another process (clone with CLONE_VM, not what fork or
// posix_spawn do) keeps the latch alive across its own exec, which is then
// not seen until that process ends. Reading /proc/<pid>/maps needs no more
// than reading /proc/<pid>/exe does (the same user and a dumpable process,
// or CAP_SYS_PTRACE; Yama does not restrict it). Reading the environment
// needs more: process_vm_readv asks for the right to attach, which is
// CAP_SYS_PTRACE, or the same user where kernel.yama.ptrace_scope is 0.
// Without it the environment is unreadable and nazar run is refused.

const (
	// execPoll is how often a watch looks at its latch.
	execPoll = time.Millisecond
	// execSettle bounds the wait for a new image's argv: the kernel swaps
	// the image in before it lays the argv and the environment out.
	execSettle = 2 * time.Second
	// maxEnviron is the most of a startup environment that is read; a
	// larger one is unreadable, never cut.
	maxEnviron = 2 << 20
)

// execWatch is the watch of one process: one latch, any number of fns.
type execWatch struct {
	p   *Procs
	ref platform.ProcessRef

	// mu orders everything: a step, every fn call, a cancel. fn runs under
	// it, so no fn runs after the cancel that took it returned.
	mu      sync.Mutex
	latch   *os.File // maps of the image last seen; nil once blind or gone
	fns     map[int]func(platform.ProcessInfo)
	next    int
	execd   bool     // an exec was seen since the watch began
	env     []string // the startup environment read at the last exec; nil: unreadable
	gone    bool     // the process ended
	blind   bool     // an image that can't be read: no latch any more
	stopped bool     // the last fn was cancelled
	stop    chan struct{}
}

// alive reports whether the image f was opened on is still a live one.
func alive(f *os.File) bool {
	var b [1]byte
	n, _ := f.ReadAt(b[:], 0)
	return n == 1
}

// OnProcessExec watches the live process ref names (platform.Exec).
func (p *Procs) OnProcessExec(ref platform.ProcessRef, fn func(platform.ProcessInfo)) (func(), error) {
	if !ref.IsFull() {
		return nil, platform.ErrNoProcess
	}
	p.execMu.Lock()
	defer p.execMu.Unlock()
	w := p.execs[ref]
	if w == nil {
		var err error
		if w, err = p.arm(ref); err != nil {
			return nil, err
		}
	}
	w.mu.Lock()
	if w.gone {
		// A watch still on from before the process ended.
		w.mu.Unlock()
		return nil, platform.ErrNoProcess
	}
	id := w.next
	w.next++
	w.fns[id] = fn
	w.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { w.cancel(id) }) }, nil
}

// arm starts the watch of ref and its poll. execMu is held.
func (p *Procs) arm(ref platform.ProcessRef) (*execWatch, error) {
	// Armed first, checked second: the latch is on whatever holds the
	// PID now, and the check finds that to be the instance ref names.
	latch, err := os.Open(Path(ref.PID, "maps"))
	if err != nil {
		return nil, noProcess(err)
	}
	if _, err := check(ref); err != nil {
		latch.Close()
		return nil, err
	}
	if !alive(latch) {
		latch.Close()
		return nil, platform.ErrNoProcess // exiting, or no user process
	}
	w := &execWatch{p: p, ref: ref, latch: latch, fns: map[int]func(platform.ProcessInfo){}, stop: make(chan struct{})}
	if p.execs == nil {
		p.execs = map[platform.ProcessRef]*execWatch{}
	}
	p.execs[ref] = w
	go w.poll()
	return w, nil
}

// cancel takes the fn id away, and ends the watch with its last fn.
func (w *execWatch) cancel(id int) {
	w.p.execMu.Lock()
	defer w.p.execMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.fns, id)
	if len(w.fns) > 0 {
		return
	}
	w.stopped = true
	close(w.stop)
	if w.latch != nil {
		w.latch.Close()
		w.latch = nil
	}
	delete(w.p.execs, w.ref)
}

// Environment is the startup environment read at the last exec a watch of
// ref saw (platform.Exec). It looks at the latch first, so an exec that
// happened before the call has reached every fn before it answers.
func (p *Procs) Environment(ref platform.ProcessRef) ([]string, error) {
	if !ref.IsFull() {
		return nil, platform.ErrNoProcess
	}
	p.execMu.Lock()
	w := p.execs[ref]
	p.execMu.Unlock()
	if w == nil {
		if _, err := check(ref); err != nil {
			return nil, platform.ErrNoProcess
		}
		return nil, platform.ErrUnreadable
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.step()
	switch {
	case w.gone:
		return nil, platform.ErrNoProcess
	case w.stopped || w.blind || !w.execd || w.env == nil:
		return nil, platform.ErrUnreadable
	}
	return append([]string(nil), w.env...), nil
}

// poll looks at the latch every execPoll until the watch stops or the
// process ends.
func (w *execWatch) poll() {
	t := time.NewTicker(execPoll)
	defer t.Stop()
	for {
		select {
		case <-w.stop:
			return
		case <-t.C:
		}
		w.mu.Lock()
		w.step()
		done := w.gone || w.stopped
		w.mu.Unlock()
		if done {
			return
		}
	}
}

// step handles every image replaced since the last look. mu is held.
func (w *execWatch) step() {
	for !w.gone && !w.stopped {
		if w.blind {
			if _, err := check(w.ref); err != nil {
				w.gone = true
			}
			return
		}
		if alive(w.latch) {
			return
		}
		// The image the latch was opened on is gone: an exec, or the exit.
		w.latch.Close()
		w.latch = nil
		next, err := w.reopen()
		if w.gone {
			return
		}
		if err != nil {
			// The same process, but an image this user may not read (a
			// setuid or unreadable program): an exec of nothing, and no
			// latch from here on.
			w.blind = true
			w.report(platform.ProcessInfo{}, nil)
			return
		}
		info, env := w.read()
		if w.gone {
			next.Close()
			return
		}
		if !alive(next) {
			// Replaced again while it was read: what was read is of no one
			// image. The loop reads the next.
			info, env = platform.ProcessInfo{}, nil
		}
		w.latch = next
		w.report(info, env)
	}
}

// reopen opens a latch on the image the process holds now. It sets w.gone,
// and returns no latch, when the process ended; an error is an image that
// can't be read. mu is held.
func (w *execWatch) reopen() (*os.File, error) {
	for end := time.Now().Add(execSettle); ; time.Sleep(50 * time.Microsecond) {
		next, err := os.Open(Path(w.ref.PID, "maps"))
		if _, cerr := check(w.ref); cerr != nil {
			if err == nil {
				next.Close()
			}
			w.gone = true
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if alive(next) {
			return next, nil
		}
		// No image behind this open: the process is exiting, which check
		// says within moments, or it exec'd again between the open and
		// the look (env, which execs at once). Open again: an exec is
		// never taken for the exit.
		next.Close()
		if time.Now().After(end) {
			w.gone = true
			return nil, nil
		}
	}
}

// report records an exec and gives it to every fn, in the order they were
// added.
func (w *execWatch) report(info platform.ProcessInfo, env []string) {
	w.execd, w.env = true, env
	for id := 0; id < w.next; id++ {
		if fn := w.fns[id]; fn != nil {
			fn(info)
		}
	}
}

// read reads the process as it is right after an exec: the startup
// environment and platform.ProcessInfo, the argv first (a program may
// rewrite its own soon after: npm does within about 40 ms). A zero info is
// an exec that could not be read. It sets gone when the process ended.
func (w *execWatch) read() (platform.ProcessInfo, []string) {
	pid := w.ref.PID
	// The kernel swaps the image in, then lays out the argv, then the
	// environment. Wait for the argv (an exec has one).
	for end := time.Now().Add(execSettle); len(cmdline(pid)) == 0; time.Sleep(50 * time.Microsecond) {
		if _, err := check(w.ref); err != nil {
			w.gone = true
			return platform.ProcessInfo{}, nil
		}
		if time.Now().After(end) {
			return platform.ProcessInfo{}, nil
		}
	}
	env := environ(pid)
	if env == nil {
		// Empty: the kernel may be between the argv and the environment
		// (microseconds). Look once more before calling it unreadable.
		time.Sleep(execPoll)
		env = environ(pid)
	}
	info, err := w.p.Process(w.ref)
	switch {
	case errors.Is(err, platform.ErrNoProcess):
		w.gone = true
		return platform.ProcessInfo{}, nil
	case err != nil || !sameView(pid):
		// Another mount namespace or root folder: its paths are not this
		// agent's, so the files nazar pinned are not the files it runs.
		return platform.ProcessInfo{}, nil
	}
	return info, env
}

// environ is the startup environment of pid, NAME=VALUE in order; nil when
// it is empty, too large or can't be read. The kernel does not tell an
// empty environment from one it hides, so neither is ever a list.
//
// It is read from the process's memory with process_vm_readv, over the
// range /proc/<pid>/stat gives, which is what /proc/<pid>/environ shows.
// That file is mode 0400 and the process's own, so an agent that runs as
// another user with CAP_SYS_PTRACE can't open it (design 15.3). The read
// goes by PID, not by an open file, so it is only good under the exec
// latch: step checks the image is still the running one afterwards.
func environ(pid int) []string {
	start, end, ok := envRange(pid)
	if !ok {
		return nil
	}
	return readEnviron(pid, start, end)
}

// readEnviron reads [start, end) of pid's memory as an environment. A
// range with no start, an empty one and one larger than maxEnviron are
// unreadable, and so is a read that comes back short.
func readEnviron(pid int, start, end uint64) []string {
	if start == 0 || end <= start || end-start > maxEnviron {
		return nil
	}
	data := make([]byte, end-start)
	for n := 0; n < len(data); {
		local := []unix.Iovec{{Base: &data[n]}}
		local[0].SetLen(len(data) - n)
		remote := []unix.RemoteIovec{{Base: uintptr(start) + uintptr(n), Len: len(data) - n}}
		got, err := unix.ProcessVMReadv(pid, local, remote, 0)
		if err != nil || got <= 0 {
			return nil
		}
		n += got
	}
	return splitNUL(data)
}

// sameView reports whether pid sees the files this process sees: the same
// mount namespace and the same root folder. Unknown is no.
func sameView(pid int) bool {
	theirs := view(pid)
	return theirs != "" && theirs == view(os.Getpid())
}

// view names the mount namespace and root folder of pid; "" when either
// can't be read.
func view(pid int) string {
	ns, root := readLink(Path(pid, "ns/mnt")), readLink(Path(pid, "root"))
	if ns == "" || root == "" {
		return ""
	}
	return ns + " " + root
}
