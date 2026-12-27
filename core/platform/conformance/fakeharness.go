package conformance

import (
	"sync"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/fake"
)

// FakeHarness drives one fake through the Env hooks: the suite's answers
// script the fake's gates, and its processes are the fake's. The platform
// under test is the fake itself or anything in front of it (a broken
// variant, the C bridge).
type FakeHarness struct {
	F *fake.Fake

	mu     sync.Mutex
	queue  []bool
	nextFD int
}

// NewFakeHarness takes over f's gates: both answer from one queue, which
// Answer fills, and an unscripted prompt is denied.
func NewFakeHarness(f *fake.Fake) *FakeHarness {
	h := &FakeHarness{F: f, nextFD: 10}
	// One answer queue shared by both gates: Answer scripts "the next prompt".
	gate := func(platform.Prompt) fake.Answer {
		h.mu.Lock()
		defer h.mu.Unlock()
		if len(h.queue) == 0 {
			return fake.Answer{} // unscripted: deny
		}
		a := h.queue[0]
		h.queue = h.queue[1:]
		return fake.Answer{Allow: a}
	}
	f.SetGateFuncs(gate, gate)
	return h
}

// Answer is Env.Answer: the user's answer to the next prompt.
func (h *FakeHarness) Answer(allow bool) {
	h.mu.Lock()
	h.queue = append(h.queue, allow)
	h.mu.Unlock()
}

// Spawn is Env.Spawn: a sleep that launchd started.
func (h *FakeHarness) Spawn() platform.ProcessRef {
	return h.F.Launch(platform.ProcessRef{}, fake.Proc{Path: "/bin/sleep", Args: []string{"sleep", "60"}, Cwd: "/tmp"})
}

// Exit is Env.Exit.
func (h *FakeHarness) Exit(ref platform.ProcessRef) { h.F.Exit(ref) }

// Peer is Env.Peer: a new process as the peer of a new fd.
func (h *FakeHarness) Peer() (fd, pid int) {
	ref := h.Spawn()
	h.mu.Lock()
	fd = h.nextFD
	h.nextFD++
	h.mu.Unlock()
	h.F.SetPeer(fd, ref)
	return fd, ref.PID
}

// Execer is Env.Execer: a process in "/" that execs the next of three
// images on cue, as NazarExecProbe does on macOS: the probe, the probe
// again, then /bin/sleep, whose environment is hidden as an Apple platform
// binary's is. The probe's code hash is scripted, so CodeHash and the
// exec's record agree.
func (h *FakeHarness) Execer(env []string) Execer {
	const probe = "/opt/nazar-test/exec-probe"
	h.F.SetCodeHash(probe, []byte("exec-probe code hash"))
	ref := h.F.Launch(platform.ProcessRef{}, fake.Proc{Path: probe, Args: []string{probe, probe, probe, "/bin/sleep", "600"}, Cwd: "/"})
	steps := []Image{
		{Path: probe, Args: []string{probe, probe, "/bin/sleep", "600"}},
		{Path: probe, Args: []string{probe, "/bin/sleep", "600"}},
		{Path: "/bin/sleep", Args: []string{"/bin/sleep", "600"}, Hidden: true},
	}
	var mu sync.Mutex
	return Execer{Ref: ref, Next: func() Image {
		mu.Lock()
		s := steps[0]
		steps = steps[1:]
		mu.Unlock()
		code := platform.CodeIdentity{Signed: true, Apple: true, CDHash: []byte("sleep")}
		if !s.Hidden {
			ch, _ := h.F.CodeHash(s.Path)
			code = platform.CodeIdentity{AdHoc: true, CDHash: ch}
		}
		h.F.SetEnvironmentUnreadable(ref, s.Hidden)
		h.F.Exec(ref, fake.Proc{Path: s.Path, Args: s.Args, Cwd: "/", Code: code}, env)
		return s
	}}
}

// Env is the Env of the platform p in front of the fake, with every hook
// the harness has. Exec is p's own when it has one; a caller whose Exec is
// another value sets it.
func (h *FakeHarness) Env(p platform.Platform) Env {
	env := Env{P: p, Answer: h.Answer, Spawn: h.Spawn, Exit: h.Exit, Peer: h.Peer, Execer: h.Execer}
	if x, ok := p.(platform.Exec); ok {
		env.Exec = x
	}
	return env
}
