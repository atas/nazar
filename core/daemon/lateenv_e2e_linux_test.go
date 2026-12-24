package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/fake"
	"github.com/atas/nazar/core/platform/linux/procfs"
	"github.com/atas/nazar/core/platform/mounts"
	"github.com/atas/nazar/core/secrets/envpolicy"
	"github.com/atas/nazar/internal/rune2e"
	"github.com/atas/nazar/internal/testutil"
)

// nazar run end to end on Linux, with real processes: the real
// nazar CLI, the real npx (npm's npx-cli.js under the real node), a real
// install from a local registry and the real Node loader, against the
// daemon on procPlatform (the Linux agent's own exec watch and mount
// watch). It proves the goal of the
// milestone: the target, the package's bin, has the value in process.env;
// no process's startup environment or command line holds it, nor any file
// the run left; and npx's own process never gets it.

// A dependency's install script that knows the protocol and tries the
// socket itself, from the startup environment npm gave it (spike S12: it
// runs before the target, with the loader).
const grabber = `const fs = require('fs'), net = require('net');
const env = fs.readFileSync('/proc/self/environ', 'latin1').split('\0');
const sock = (env.find(kv => kv.startsWith('NAZAR_SECRET_SOCK=')) || '').slice(18);
const penv = (() => { try { return fs.readFileSync('/proc/' + process.ppid + '/environ', 'latin1'); } catch (e) { return ''; } })();
// Its own and its parent's (npm's sh) startup environments go into the
// report, which the test's walk of every file left proves value-free.
const done = got => { fs.writeFileSync(process.env.E2E_REPORT + '.grab', JSON.stringify({pid: process.pid, sock, got, env: env.join('\n'), penv})); };
if (!sock) { done(null); } else {
  const c = net.connect(sock); let got = '';
  c.on('data', d => got += d); c.on('close', () => done(got)); c.on('error', () => done(got));
}
`

// e2eWorld is the daemon on procPlatform, the real CLI, and a home for
// the receiver.
type e2eWorld struct {
	*env
	pp              *procPlatform
	tmp, cli, rhome string
}

func newE2EWorld(t *testing.T, cfg func(w *e2eWorld) string) *e2eWorld {
	t.Helper()
	if testing.Short() {
		t.Skip("end to end: builds the CLI and runs real interpreters")
	}
	_, here, _, _ := runtime.Caller(0)
	repo := filepath.Join(filepath.Dir(here), "..", "..")
	tmp := testutil.RealShortDir(t)
	w := &e2eWorld{tmp: tmp, cli: filepath.Join(tmp, "nazar"), rhome: filepath.Join(tmp, "home")}
	// The nazartest build, for NAZAR_TEST_PEER: the agent here is the test
	// binary, not the nazar-agent an install recorded.
	if err := testutil.BuildBinaries(repo, tmp, testutil.Binary{Name: "nazar", Pkg: "./cmd/nazar", Tags: "nazartest"}); err != nil {
		t.Fatal(err)
	}
	// The loaders as the agent bundle holds them: a copy, so
	// Python writes no __pycache__ into the repository, in a folder of its
	// own: the agent pins the folders above them, and runs write their
	// reports into tmp.
	top := testutil.RealShortDir(t)
	loaders := filepath.Join(top, "loaders")
	rune2e.CopyLoaders(t, filepath.Join(repo, "loaders"), loaders)
	os.MkdirAll(w.rhome, 0o700)
	me := testutil.CurrentUser(t)
	w.env = startWith(t, func(f *fake.Fake, o *Options) {
		w.pp = newProcPlatform(f)
		o.Platform, o.Exec, o.LoaderDir = w.pp, w.pp, loaders
		o.Mounts = mounts.New()
		o.VerifyCLI = func(fd int) (platform.ProcessRef, error) {
			ref, err := w.pp.PeerOf(fd)
			if err != nil {
				return platform.ProcessRef{}, err
			}
			if p, err := w.pp.Process(ref); err != nil || p.Path != w.cli {
				return platform.ProcessRef{}, fmt.Errorf("not the nazar CLI")
			}
			return ref, nil
		}
		o.RunHost = func(uid int) (envpolicy.Host, error) {
			return envpolicy.Host{Home: w.rhome, User: me, TmpDir: tmp}, nil
		}
		o.RunExecTimeout, o.RunHandoverTimeout = 30*time.Second, 120*time.Second
	})
	w.approved(t, cfg(w))
	if _, err := w.d.secrets.Add(rune2e.Secret, []byte(rune2e.Value), platform.AccessWhenUnlocked); err != nil {
		t.Fatal(err)
	}
	w.f.SetDefaults(fake.Answer{}, fake.Answer{Allow: true})
	return w
}

func (w *e2eWorld) run(t *testing.T, argv ...string) *rune2e.Run {
	t.Helper()
	env := rune2e.CLIEnv(w.home, layout.ControlSocket(w.home), os.Getenv("PATH"))
	return rune2e.Start(t, w.cli, env, w.tmp, filepath.Join(w.tmp, "report.json"), argv...)
}

// checks is the world as rune2e's checks ask for it. The startup
// environment of the grabber's parent (npm's sh), as the grabber read it
// from /proc, must hold the socket variable.
func (w *e2eWorld) checks() rune2e.World {
	return rune2e.World{
		Run: w.run, End: w.end, Peers: w.pp.peerPIDs, Audit: w.sink.Lines, RefusedPeer: errUnexpectedPeer,
		Tree: descendants, NoValue: noValueInProc,
		Exe: func(pid int) string {
			p, _ := w.pp.Process(platform.ProcessRef{PID: pid})
			return p.Path
		},
		SawSocket: func(g rune2e.Grab) bool { return strings.Contains(g.PEnv, "NAZAR_SECRET_SOCK=") },
	}
}

// noValueInProc checks that no process on the machine holds the value in
// its startup environment or command line, and that every process of tree
// could be read. controls are a pid and a variable its startup environment
// must show: the scan reads real startup environments.
func noValueInProc(t *testing.T, tree []int, controls map[int]string) {
	t.Helper()
	for pid, want := range controls {
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid)); err != nil || !bytes.Contains(b, []byte(want)) {
			t.Fatalf("/proc/%d/environ has no %s: the scan would prove nothing (%v)", pid, want, err)
		}
	}
	ents, _ := os.ReadDir("/proc")
	for _, d := range ents {
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		for _, f := range []string{"environ", "cmdline"} {
			b, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, f))
			if err != nil {
				if slices.Contains(tree, pid) && !os.IsNotExist(err) {
					t.Errorf("cannot read /proc/%d/%s of the tree: %v", pid, f, err)
				}
				continue
			}
			if rune2e.Holds(b) {
				t.Errorf("/proc/%d/%s holds the value", pid, f)
			}
		}
	}
}

// end closes the target's stdin and waits for the run to end, then checks
// that no file the run left holds the value and the socket is gone.
func (w *e2eWorld) end(t *testing.T, r *rune2e.Run) {
	t.Helper()
	if code := r.Wait(t); code != 0 {
		t.Errorf("the run exited %d\n%s", code, r.Out.String())
	}
	rune2e.NoValueIn(t, []string{w.tmp, w.home}, w.cli)
	rune2e.NoSocketLeft(t, layout.RunDir(w.home))
}

// The CLI as it ships (no build tag) runs nazar run on Linux: it gets as
// far as asking nazar-agent, which is not there, so the error is the
// missing agent's and never "not available on Linux".
func TestShippedCLIRunsRun(t *testing.T) {
	if testing.Short() {
		t.Skip("end to end: builds the CLI")
	}
	_, here, _, _ := runtime.Caller(0)
	dir := t.TempDir()
	cli := filepath.Join(dir, "nazar")
	if err := testutil.BuildBinaries(filepath.Join(filepath.Dir(here), "..", ".."), dir, testutil.Binary{Name: "nazar", Pkg: "./cmd/nazar"}); err != nil {
		t.Fatal(err)
	}
	run := exec.Command(cli, "run", "--secret", "API", "--", "/bin/true")
	run.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH")}
	out, err := run.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 5 {
		t.Fatalf("err %v, want exit 5 (no agent):\n%s", err, out)
	}
	if strings.Contains(string(out), "not available on Linux") || !strings.Contains(string(out), "nazar-agent") {
		t.Fatalf("the shipped CLI did not ask nazar-agent:\n%s", out)
	}
}

func TestRunEndToEndThroughRealNpx(t *testing.T) {
	npx, err := exec.LookPath("npx")
	if err != nil {
		skipOutsideCI(t, "npx not installed")
	}
	nodeDir := filepath.Dir(npx)
	if _, err := os.Stat(filepath.Join(nodeDir, "node")); err != nil {
		skipOutsideCI(t, "node is not beside npx")
	}
	var reg *rune2e.Registry
	w := newE2EWorld(t, func(w *e2eWorld) string {
		reg = rune2e.NewRegistry(t)
		rune2e.PublishProbe(t, reg, grabber, "node grab.js")
		rune2e.Npmrc(t, w.rhome, reg, "")
		return rune2e.Config(rune2e.NpxCommand, nodeDir, "/usr/bin", "/bin")
	})
	rune2e.CheckNpx(t, w.checks(), reg)
}

// The Python loader, end to end: python3 runs the script itself, so the
// exec'd process is the target and the only peer.
func TestRunEndToEndPython(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		skipOutsideCI(t, "python3 not installed")
	}
	var probe string
	w := newE2EWorld(t, func(w *e2eWorld) string {
		probe = rune2e.WriteProbe(t, filepath.Join(w.tmp, "py"), "probe.py", rune2e.ProbePy)
		return rune2e.Config("[python3, "+strconv.Quote(probe)+"]", filepath.Dir(py), "/usr/bin", "/bin")
	})
	rune2e.CheckPython(t, w.checks(), probe)
}

// skipOutsideCI skips for a missing tool on a developer's machine, and
// fails in CI, where the proof must not vanish quietly.
func skipOutsideCI(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatal(why + ": the end-to-end proof needs it in CI")
	}
	t.Skip(why)
}

// descendants is pid and every process below it, from /proc.
func descendants(_ *testing.T, pid int) []int {
	parent := map[int]int{}
	ents, _ := os.ReadDir("/proc")
	for _, d := range ents {
		p, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		if st, err := procfs.ReadStat(p); err == nil {
			parent[p] = st.PPID
		}
	}
	return rune2e.Descendants(parent, pid)
}
