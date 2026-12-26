package daemon

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/atas/nazar/core/broker"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/secrets/run"
	"github.com/atas/nazar/core/unixsock"
)

// handover is one run's late-env handover (6.3 steps 5–7).
type handover struct {
	d        *Daemon
	name     string
	res      *run.Resolution
	resolver *run.Resolver
	plan     control.RunPlan
	cli      platform.ProcessRef
	sock     string
	loader   []run.File  // the loader's folder and file
	mounted  func() bool // a volume was mounted or unmounted since before the pins (D12)

	mu    sync.Mutex
	execs []platform.ProcessInfo // every exec of cli seen
	exec  chan struct{}          // a value per exec, never blocks
	gone  chan struct{}          // closed when cli exits
}

// runDenied is a refusal after the gate: decision=denied, and the approval
// the run went through is dropped (broker.DeniedError).
func runDenied(format string, args ...any) error {
	return &broker.DeniedError{Reason: fmt.Sprintf(format, args...)}
}

// errNeverConnected ends a run whose target did not connect: the deadline,
// or the process gone first.
var errNeverConnected = errors.New("target never connected")

// execCount is how many execs of the CLI were seen.
func (h *handover) execCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.execs)
}

// run is the broker's Do after the gate: it opens the value, listens,
// watches the CLI, emits the plan, checks the exec and serves one peer.
// Every refusal after the exec is a DeniedError: the approval goes.
func (h *handover) run(ref platform.ApprovalRef, emit func() error) error {
	d := h.d
	value, err := d.secrets.Open(h.name, ref)
	defer clear(value)
	if err != nil {
		return err
	}
	l, err := d.listen(h.sock)
	if err != nil {
		return err
	}
	defer l.Close() // unlinks the socket
	h.exec, h.gone = make(chan struct{}, 1), make(chan struct{})
	cancel, err := d.o.Exec.OnProcessExec(h.cli, func(p platform.ProcessInfo) {
		h.mu.Lock()
		h.execs = append(h.execs, p)
		h.mu.Unlock()
		select {
		case h.exec <- struct{}{}:
		default:
		}
	})
	if err != nil {
		return errors.New("the nazar CLI could not be watched")
	}
	defer cancel()
	d.o.Platform.OnProcessExit(h.cli, func() { close(h.gone) })
	if err := emit(); err != nil {
		return err
	}
	if err := h.waitExec(); err != nil {
		return err
	}
	if err := h.checkExec(); err != nil {
		return err
	}
	return h.serve(l, value)
}

// waitExec waits for the CLI's first exec. An exec seen together with the
// exit still counts as an exec.
func (h *handover) waitExec() error {
	t := time.NewTimer(h.d.o.RunExecTimeout)
	defer t.Stop()
	select {
	case <-h.exec:
		return nil
	case <-h.gone:
	case <-t.C:
	case <-h.d.stopping:
		return errors.New("nazar-agent stopped")
	}
	if h.execCount() > 0 {
		return nil
	}
	return errors.New("target never exec'd")
}

// checkExec compares the process as read at its exec with the plan (6.3
// step 6, D10): the image, its code, argv, directory, environment and
// every pinned file.
func (h *handover) checkExec() error {
	h.mu.Lock()
	p, n := h.execs[0], len(h.execs)
	h.mu.Unlock()
	switch {
	case n > 1:
		return runDenied("receiver changed at exec: it exec'd again")
	case p.Ref != h.cli:
		return runDenied("receiver changed at exec: another process")
	}
	if err := h.samePlan(p); err != nil {
		return err
	}
	if err := h.checkEnv(); err != nil {
		return err
	}
	return h.recheck()
}

// samePlan compares a read of the CLI's process with the plan: the image,
// its code, argv and directory.
func (h *handover) samePlan(p platform.ProcessInfo) error {
	switch {
	case p.Path != h.plan.ExecPath:
		return runDenied("receiver changed at exec: another executable")
	case !slices.Equal(p.Code.CDHash, h.res.ImageCode):
		return runDenied("receiver changed at exec: other code")
	case !slices.Equal(p.Args, h.plan.ExecArgv):
		return runDenied("receiver changed at exec: another command line")
	case p.Cwd != h.plan.Cwd:
		return runDenied("receiver changed at exec: cwd is not %s", h.plan.Cwd)
	}
	return nil
}

// recheck finds every pinned file unchanged (run.Resolver.Recheck), and
// nazar's loader and the folders it pinned too.
func (h *handover) recheck() error {
	if err := h.resolver.Recheck(h.res); err != nil {
		return runDenied("receiver changed at exec: %s", err.Error())
	}
	for _, f := range h.loader {
		if run.Repin(f) != nil {
			return runDenied("receiver changed at exec: nazar's loader changed")
		}
	}
	// Last, so a mount while the files were read is seen too (D12).
	if h.mounted() {
		return runDenied(errMounted)
	}
	return nil
}

// sameExec reports whether the CLI's process is still the one checked at
// its exec: its environment still the plan's and no other exec seen.
// Environment hands every exec the platform has taken to the watcher before
// it answers (platform.Exec), so one still queued is counted too.
func (h *handover) sameExec() error {
	if err := h.checkEnv(); err != nil {
		return err
	}
	if h.execCount() > 1 {
		return runDenied("receiver changed at exec: it exec'd again")
	}
	return nil
}

// checkEnv compares the CLI's startup environment with the plan's as a
// set: nothing extra, nothing missing, no other value (6.3.4). Only names
// are reported.
func (h *handover) checkEnv() error {
	env, err := h.d.o.Exec.Environment(h.cli)
	if errors.Is(err, platform.ErrNoProcess) {
		return errNeverConnected
	}
	if err != nil {
		return runDenied("unexpected environment: not readable")
	}
	if names := envDiff(h.plan.Env, env); len(names) > 0 {
		return runDenied("unexpected environment: %s", strings.Join(names, ", "))
	}
	return nil
}

// maxEnvDiffNames bounds the names an environment refusal lists.
const maxEnvDiffNames = 5

// envDiff names, sorted, every variable that is not in both lists with
// the same one value; past maxEnvDiffNames, how many more.
func envDiff(want, got []string) []string {
	count := func(env []string) map[string][]string {
		m := map[string][]string{}
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			m[k] = append(m[k], v)
		}
		return m
	}
	w, g := count(want), count(got)
	var out []string
	for k, gv := range g {
		if wv, ok := w[k]; !ok || !slices.Equal(wv, gv) {
			out = append(out, k)
		}
	}
	for k := range w {
		if _, ok := g[k]; !ok {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	if len(out) > maxEnvDiffNames {
		out = append(out[:maxEnvDiffNames], fmt.Sprintf("and %d more", len(out)-maxEnvDiffNames))
	}
	return out
}

// serve accepts connections until one peer passes, the CLI exits, a second
// exec of the CLI, or the deadline. A refused peer is closed unanswered
// and does not consume the handover; it is audited once per pid, for at
// most runMaxPeerLines pids, then once with the count.
func (h *handover) serve(l *net.UnixListener, value []byte) error {
	d := h.d
	done := make(chan struct{})
	defer close(done)
	conns := make(chan *net.UnixConn)
	go acceptInto(l, conns, done)
	t := time.NewTimer(d.o.RunHandoverTimeout)
	defer t.Stop()
	refused := refusedPeers{h: h, seen: map[int]bool{}}
	defer refused.flush()
	for {
		select {
		case c := <-conns:
			if !d.servedPeer(c) {
				c.Close()
				continue
			}
			if err := h.sameExec(); err != nil {
				c.Close()
				return err
			}
			if ok, who := h.peerOK(c); !ok {
				c.Close()
				refused.add(who)
				continue
			}
			err := h.deliver(c, value)
			c.Close()
			return err
		case <-h.exec:
			if h.execCount() > 1 {
				return runDenied("receiver changed at exec: it exec'd again")
			}
		case <-h.gone:
			return errNeverConnected
		case <-t.C:
			return errNeverConnected
		case <-d.stopping:
			return errors.New("nazar-agent stopped")
		}
	}
}

// acceptInto sends every connection l accepts to conns until l is closed;
// one accepted after done is closed is closed unserved.
func acceptInto(l *net.UnixListener, conns chan<- *net.UnixConn, done <-chan struct{}) {
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			return
		}
		select {
		case conns <- c:
		case <-done:
			c.Close()
			return
		}
	}
}

// refusedPeers audits the socket peers a handover refused: once per pid,
// for at most runMaxPeerLines pids, then (flush) once with the count of
// the rest.
type refusedPeers struct {
	h        *handover
	seen     map[int]bool
	unlogged int
}

func (r *refusedPeers) add(who platform.ProcessRef) {
	switch {
	case r.seen[who.PID]:
	case len(r.seen) >= runMaxPeerLines:
		r.seen[who.PID] = true
		r.unlogged++
	default:
		r.seen[who.PID] = true
		var chain *caller.Chain
		if !who.IsZero() {
			chain = r.h.d.resolver.Resolve(who)
		}
		r.h.refusePeer(chain, errUnexpectedPeer)
	}
}

func (r *refusedPeers) flush() {
	if r.unlogged > 0 {
		r.h.refusePeer(nil, fmt.Sprintf("%s: %d more processes refused", errUnexpectedPeer, r.unlogged))
	}
}

// deliver writes value to c, the peer that passed, after the last checks
// before the write (6.3.3 b, D12): a file swapped or a volume mounted while
// the interpreter started, or another exec while the peer was judged, is
// never served.
func (h *handover) deliver(c *net.UnixConn, value []byte) error {
	if err := h.recheck(); err != nil {
		return err
	}
	if err := h.sameExec(); err != nil {
		return err
	}
	return h.write(c, value)
}

// refusePeer is the audit line of a refused socket peer: the run's
// secret, delivery and operation, the peer's chain.
func (h *handover) refusePeer(chain *caller.Chain, reason string) {
	h.d.broker.Refuse(broker.Request{Entry: config.SecretEntry(h.name), Delivery: config.DeliverLateEnv, Chain: chain, Operation: "nazar run"}, reason)
}

// peerOK decides whether c's peer is the run's target: for an interpreter
// the exec'd process itself (sameInterpreter); for npx a process below it
// that runs a bin of the target package (targetBin).
func (h *handover) peerOK(c *net.UnixConn) (bool, platform.ProcessRef) {
	var who platform.ProcessRef
	if err := unixsock.WithFD(c, func(fd int) error {
		var err error
		who, err = h.d.o.Platform.PeerOf(fd)
		return err
	}); err != nil || who.IsZero() {
		return false, platform.ProcessRef{}
	}
	if h.res.Kind == run.KindInterpreter {
		return h.sameInterpreter(who), who
	}
	return h.targetBin(who), who
}

// sameInterpreter reports whether who is the exec'd process itself, read
// again now (a later image in its pid, an exec event not yet seen, must
// not pass) with its environment still the plan's.
func (h *handover) sameInterpreter(who platform.ProcessRef) bool {
	if who != h.cli {
		return false
	}
	p, err := h.d.o.Platform.Process(who)
	return err == nil && p.Ref == who && h.samePlan(p) == nil && h.checkEnv() == nil
}

// targetBin reports whether who is npx's target: a strict descendant of
// the exec'd process running the pinned image with a bin of the target
// package as its main module (D2, run.IsBinOf).
func (h *handover) targetBin(who platform.ProcessRef) bool {
	if who == h.cli {
		return false // the launcher itself
	}
	chain := h.d.resolver.Resolve(who)
	p, ok := chain.Peer()
	if !ok || p.Ref != who || p.Path != h.res.Image.Path || len(p.Args) < 2 || !filepath.IsAbs(p.Args[1]) {
		return false
	}
	below := slices.ContainsFunc(chain.Procs[1:], func(q platform.ProcessInfo) bool { return q.Ref == h.cli })
	return below && run.IsBinOf(p.Args[1], h.res.Target)
}

// write sends the one line, NAME\tbase64(value)\n, then EOF.
func (h *handover) write(c *net.UnixConn, value []byte) error {
	line := make([]byte, 0, len(h.name)+2+base64.StdEncoding.EncodedLen(len(value)))
	line = append(line, h.name...)
	line = append(line, '\t')
	line = base64.StdEncoding.AppendEncode(line, value)
	line = append(line, '\n')
	defer clear(line)
	_ = c.SetWriteDeadline(time.Now().Add(runWriteTimeout))
	if _, err := c.Write(line); err != nil {
		return fmt.Errorf("the handover failed: %w", err)
	}
	return nil
}
