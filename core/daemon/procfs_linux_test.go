package daemon

import (
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/fake"
	"github.com/atas/nazar/core/platform/linux/procfs"
)

// procPlatform is the fake platform with real processes: the seams nazar
// run uses (PeerOf, Process, CodeHash, OnProcessExit and platform.Exec) are
// the Linux agent's own (procfs.Procs), so the daemon judges the real CLI,
// npx, node and python3 through the exec watch that ships. Everything else
// (vault, keys, dialogs) stays the fake.
type procPlatform struct {
	*fake.Fake
	procs *procfs.Procs

	mu    sync.Mutex
	peers []int // every pid PeerOf named on a run socket, in order
}

func newProcPlatform(f *fake.Fake) *procPlatform {
	return &procPlatform{Fake: f, procs: procfs.New()}
}

func (p *procPlatform) PeerOf(fd int) (platform.ProcessRef, error) {
	ref, err := p.procs.PeerOf(fd)
	if err != nil {
		return ref, err
	}
	if sa, err := unix.Getsockname(fd); err == nil {
		if u, ok := sa.(*unix.SockaddrUnix); ok && strings.Contains(u.Name, "/.nazar/run/") && len(filepath.Base(u.Name)) == 37 { // <32 hex>.sock, not the agent's own
			p.mu.Lock()
			p.peers = append(p.peers, ref.PID)
			p.mu.Unlock()
		}
	}
	return ref, nil
}

// peerPIDs is every pid that connected to a run socket so far.
func (p *procPlatform) peerPIDs() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]int(nil), p.peers...)
}

func (p *procPlatform) Process(ref platform.ProcessRef) (platform.ProcessInfo, error) {
	return p.procs.Process(ref)
}

func (p *procPlatform) CodeHash(path string) ([]byte, error) { return p.procs.CodeHash(path) }

func (p *procPlatform) OnProcessExit(ref platform.ProcessRef, fn func()) {
	p.procs.OnProcessExit(ref, fn)
}

func (p *procPlatform) OnProcessExec(ref platform.ProcessRef, fn func(platform.ProcessInfo)) (func(), error) {
	return p.procs.OnProcessExec(ref, fn)
}

func (p *procPlatform) Environment(ref platform.ProcessRef) ([]string, error) {
	return p.procs.Environment(ref)
}

var _ platform.Exec = (*procPlatform)(nil)
