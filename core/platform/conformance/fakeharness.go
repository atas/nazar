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

// Execer is Env.Execer: the fake's ExecScript.
func (h *FakeHarness) Execer(env []string) Execer {
	ref, next := h.F.ExecScript(env)
	return Execer{Ref: ref, Next: func() Image { return Image(next()) }}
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
