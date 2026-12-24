// Package rune2e is what the end-to-end tests of nazar run share (on
// Linux and on the Mac): the value, one run of the CLI and the checks of
// what it left, a local npm registry and the probe programs. Test support only: imported by core/daemon's Linux test
// and by the conformance host, never by a shipped binary.
package rune2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/internal/testutil"
)

// Secret is the name of the secret every end-to-end run asks for: the
// variable the probes read.
const Secret = "BRAVE_API_KEY"

// Value is the secret every end-to-end run hands over.
const Value = "BSA-e2e-7f3c1a9d2b6e4f08a5c7"

// B64 is the value as it crosses the run socket.
var B64 = base64.StdEncoding.EncodeToString([]byte(Value))

// Holds reports whether b holds the value or its base64.
func Holds(b []byte) bool {
	return bytes.Contains(b, []byte(Value)) || bytes.Contains(b, []byte(B64))
}

// Report is what a probe writes once it started.
type Report struct {
	PID      int      `json:"pid"`
	Hash     *string  `json:"hash"`
	Leftover []string `json:"leftover"`
}

// Got reports whether the probe had the value in its environment.
func (r Report) Got() bool {
	sum := sha256.Sum256([]byte(Value))
	return r.Hash != nil && *r.Hash == hex.EncodeToString(sum[:])
}

// Run is one `nazar run`, in its own process group so that nothing it
// started outlives the test.
type Run struct {
	Cmd        *exec.Cmd
	Out        *testutil.SyncBuf // stdout and stderr
	ReportPath string            // where the probe writes its Report
	stdin      io.WriteCloser
	waitErr    chan error
}

// Start runs `cli run --secret Secret -- argv...` in dir with env, the
// probe's report path and a caller's environment that is hostile where it
// can be: none of it may reach the receiver but E2E_REPORT (envAllow). The
// run's process group is killed at t's cleanup.
func Start(t testing.TB, cli string, env []string, dir, report string, argv ...string) *Run {
	t.Helper()
	r := &Run{Out: &testutil.SyncBuf{}, ReportPath: report, waitErr: make(chan error, 1)}
	r.Cmd = exec.Command(cli, append([]string{"run", "--secret", Secret, "--"}, argv...)...)
	r.Cmd.Env = append(slices.Clone(env), "E2E_REPORT="+report,
		"NODE_OPTIONS=--require /nonexistent/evil.cjs", "PYTHONPATH=/nonexistent", "npm_config_registry=http://127.0.0.1:1/")
	r.Cmd.Dir = dir
	r.Cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // the group survives the CLI's execve
	r.Cmd.WaitDelay = 5 * time.Second
	var err error
	if r.stdin, err = r.Cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	r.Cmd.Stdout, r.Cmd.Stderr = r.Out, r.Out
	if err := r.Cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { r.waitErr <- r.Cmd.Wait() }()
	t.Cleanup(func() {
		r.stdin.Close()
		syscall.Kill(-r.Cmd.Process.Pid, syscall.SIGKILL)
		<-r.waitErr
	})
	return r
}

// Report waits for the target's report.
func (r *Run) Report(t testing.TB) Report {
	t.Helper()
	var rep Report
	if !testutil.Poll(90*time.Second, 50*time.Millisecond, func() bool {
		var got Report
		b, err := os.ReadFile(r.ReportPath)
		if err != nil || json.Unmarshal(b, &got) != nil {
			return false
		}
		rep = got
		return true
	}) {
		t.Fatalf("the target never reported\noutput:\n%s", r.Out.String())
	}
	return rep
}

// Wait closes the run's stdin and returns its exit code.
func (r *Run) Wait(t testing.TB) int {
	t.Helper()
	r.stdin.Close()
	select {
	case err := <-r.waitErr:
		r.waitErr <- err // for the cleanup
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		if err != nil {
			t.Fatalf("the run: %v", err)
		}
		return 0
	case <-time.After(30 * time.Second):
		t.Fatalf("the run did not end with its stdin\n%s", r.Out.String())
	}
	return -1
}

// NoValueIn checks that no regular file under roots holds the value: npm's
// cache and logs, the homes, the reports. The files named in skip are not
// read.
func NoValueIn(t testing.TB, roots []string, skip ...string) {
	t.Helper()
	for _, root := range roots {
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() || slices.Contains(skip, p) {
				return nil
			}
			if b, err := os.ReadFile(p); err == nil && Holds(b) {
				t.Errorf("%s holds the value", p)
			}
			return nil
		})
	}
}

// NoSocketLeft checks that runDir holds no run socket, only the agent's own
// two.
func NoSocketLeft(t testing.TB, runDir string) {
	t.Helper()
	ents, _ := os.ReadDir(runDir)
	for _, e := range ents {
		if n := e.Name(); n != "agent.sock" && n != "control.sock" {
			t.Errorf("run socket left: %s", n)
		}
	}
}

// Audited counts, in the audit lines of the secret, the late-env deliveries
// approved and the socket peers refused with refusedReason.
func Audited(lines []string, refusedReason string) (approved, refused int) {
	for _, l := range lines {
		m, err := audit.ParseLine(l)
		if err != nil || m["target"] != "secret:"+Secret {
			continue
		}
		switch {
		case m["decision"] == string(audit.Approved) && m["delivery"] == "late-env":
			approved++
		case m["reason"] == refusedReason:
			refused++
		}
	}
	return approved, refused
}

// CopyLoaders copies nazar run's two loaders from the folder from to the
// folder to, which it makes: a copy a test may change, and one Python can
// write its __pycache__ next to.
func CopyLoaders(t testing.TB, from, to string) {
	t.Helper()
	for _, f := range []string{"node/env.cjs", "python/sitecustomize.py"} {
		body, err := os.ReadFile(filepath.Join(from, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(to, f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, f), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// Config is the one config of these tests: command is the probe's command
// line, and trustedPath the folders of its interpreter and of sh, each
// written once.
func Config(command string, trustedPath ...string) string {
	var dirs []string
	for _, d := range trustedPath {
		if q := strconv.Quote(d); !slices.Contains(dirs, q) {
			dirs = append(dirs, q)
		}
	}
	return "apiVersion: nazar/v1\nkind: Config\napps:\n  probe: {command: " + command + "}\n" +
		"defaults:\n  trustedPath: [" + strings.Join(dirs, ", ") + "]\n" +
		"secrets:\n  " + Secret + ":\n    deliver: [late-env]\n    envAllow: [E2E_REPORT]\n    rules:\n" +
		"      - apps: [any]\n        to: [probe]\n        scope: use\n        gate: dialog\n"
}

// CLIEnv is the CLI's environment: its home, the agent's control socket
// and PATH path.
func CLIEnv(home, sock, path string) []string {
	return []string{"HOME=" + home, "PATH=" + path, "NAZAR_TEST_PEER=same-user", "NAZAR_CONTROL_SOCKET=" + sock}
}

// Npmrc writes the receiver's ~/.npmrc in rhome: npm reads its registry
// and cache from the receiver's home, as the agent knows it, never from
// the caller. more is lines of the caller's own.
func Npmrc(t testing.TB, rhome string, reg *Registry, more string) {
	t.Helper()
	rc := "registry=" + reg.URL() + "/\ncache=" + filepath.Join(rhome, ".npm") +
		"\naudit=false\nfund=false\nupdate-notifier=false\n" + more
	if err := os.WriteFile(filepath.Join(rhome, ".npmrc"), []byte(rc), 0o600); err != nil {
		t.Fatal(err)
	}
}

// WriteProbe writes the probe program body as dir/name, makes dir, and
// returns the file's path.
func WriteProbe(t testing.TB, dir, name, body string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// Descendants is pid and every process below it; parents holds each
// process's parent.
func Descendants(parents map[int]int, pid int) []int {
	out := []int{pid}
	for changed := true; changed; {
		changed = false
		for p, pp := range parents {
			if slices.Contains(out, pp) && !slices.Contains(out, p) {
				out = append(out, p)
				changed = true
			}
		}
	}
	return out
}

// NpxCommand is the command line of the npx run, as config.yaml writes it.
const NpxCommand = `[npx, -y, "@nazar-e2e/probe-server"]`

// PublishProbe publishes the npx run's two packages: the probe server,
// and its dependency, whose install script postinstall runs grabber (the
// OS's own script, which knows the protocol and tries the socket itself).
func PublishProbe(t testing.TB, reg *Registry, grabber, postinstall string) {
	t.Helper()
	reg.Publish(t, "nazar-e2e-dep", map[string]any{"scripts": map[string]string{"postinstall": postinstall}},
		[]File{{Name: "grab.js", Body: grabber, Mode: 0o644}})
	reg.Publish(t, "@nazar-e2e/probe-server", map[string]any{"bin": map[string]string{"probe-server": "bin/server.js"},
		"dependencies": map[string]string{"nazar-e2e-dep": "1.0.0"}}, []File{{Name: "bin/server.js", Body: ProbeServer, Mode: 0o755}})
}

// Grab is what the grabber reports: the socket it found, what the socket
// answered, and its own and its parent's startup environments.
type Grab struct {
	PID  int     `json:"pid"`
	Sock string  `json:"sock"`
	Got  *string `json:"got"`
	Env  string  `json:"env"`
	PEnv string  `json:"penv"`
}

// World is what CheckNpx and CheckPython ask of the test's daemon and of
// the OS.
type World struct {
	Run         func(t *testing.T, argv ...string) *Run // one nazar run of the probe
	End         func(t *testing.T, r *Run)              // waits for a run that must succeed and checks what it left
	Peers       func() []int                            // every pid the daemon saw on a run socket, in order
	Audit       func() []string                         // the audit lines so far
	RefusedPeer string                                  // the audit reason of a refused socket peer
	Tree        func(t *testing.T, pid int) []int       // pid and every process below it
	Exe         func(pid int) string                    // the executable of pid, "" when unknown
	// NoValue checks that no process of tree holds the value in what any
	// program of the user can read of it. controls are a pid and a
	// variable its startup environment must show, so an empty or
	// unreadable read can't pass.
	NoValue func(t *testing.T, tree []int, controls map[int]string)
	// SawSocket reports whether the grabber's reading of the process
	// environments showed the socket variable.
	SawSocket func(g Grab) bool
}

// target waits for the target's report: it has the value in its
// environment, and nothing of nazar's.
func (w World) target(t *testing.T, r *Run) Report {
	t.Helper()
	rep := r.Report(t)
	if !rep.Got() {
		t.Fatalf("the target did not get the value: %+v\noutput:\n%s\naudit:\n%s", rep, r.Out.String(), strings.Join(w.Audit(), "\n"))
	}
	if len(rep.Leftover) != 0 {
		t.Errorf("the target still has %q", rep.Leftover)
	}
	return rep
}

// audited waits for the run's approved line, then checks that the audit
// log holds one of them and refused refused peers.
func (w World) audited(t *testing.T, refused int) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		a, r := Audited(w.Audit(), w.RefusedPeer)
		if a == 1 && r == refused {
			return
		}
		if a == 1 || time.Now().After(deadline) {
			t.Errorf("audit: %d approved, %d refused peers, want 1 and %d:\n%s", a, r, refused, strings.Join(w.Audit(), "\n"))
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// CheckNpx runs the probe server through the real npx, installing from
// reg (PublishProbe, Npmrc), and proves the goal of nazar run: the target,
// the package's bin, has the value in process.env; no process's startup
// environment or command line holds it, nor any file the run left; and
// npx's own process never gets it.
func CheckNpx(t *testing.T, w World, reg *Registry) {
	r := w.Run(t, "npx", "-y", "@nazar-e2e/probe-server")
	runPID := r.Cmd.Process.Pid

	// 1. The target has the value in process.env, and nothing of nazar's.
	rep := w.target(t, r)
	// 2. The tree, all alive now: npx (the run's pid: the CLI exec'd in
	// place), the shell npm started and the target. No process of it has
	// the value in its startup environment or command line, npx's included.
	tree := w.Tree(t, runPID)
	if !slices.Contains(tree, rep.PID) || len(tree) < 2 {
		t.Fatalf("tree %v does not hold the target %d", tree, rep.PID)
	}
	if exe := w.Exe(runPID); filepath.Base(exe) != "node" {
		t.Fatalf("the run's pid is not npx's node: %q", exe)
	}
	w.NoValue(t, tree, map[int]string{runPID: "NAZAR_SECRET_SOCK=", rep.PID: "NODE_OPTIONS="})
	// 3. npx's own process never connected; the only peer served is the
	// target; the install script that connected first was refused,
	// audited, got nothing and did not consume the handover.
	if peers := w.Peers(); slices.Contains(peers, runPID) || !slices.Contains(peers, rep.PID) {
		t.Errorf("peers %v: npx is %d, the target %d", peers, runPID, rep.PID)
	}
	var grab Grab
	if b, err := os.ReadFile(r.ReportPath + ".grab"); err != nil || json.Unmarshal(b, &grab) != nil {
		t.Errorf("the install script did not run: %v", err)
	} else if grab.Sock == "" || grab.Got == nil || *grab.Got != "" || !w.SawSocket(grab) {
		t.Errorf("the install script got sock %q, answer %v, and saw the socket variable: %v", grab.Sock, grab.Got, w.SawSocket(grab))
	}
	w.audited(t, 1)
	// npm used this test's registry only (the caller's
	// npm_config_registry never reached it).
	if got := reg.Tarballs(); len(got) != 2 {
		t.Errorf("tarballs served: %v", got)
	}
	// 4. Nothing the run left on disk holds it (npm's cache and logs, the
	// install script's report of its own and npm's environment).
	w.End(t, r)
}

// CheckPython runs the Python probe (WriteProbe of ProbePy) under python3:
// python3 runs the script itself, so the exec'd process is the target and
// the only peer.
func CheckPython(t *testing.T, w World, probe string) {
	r := w.Run(t, "python3", probe)
	rep := w.target(t, r)
	if rep.PID != r.Cmd.Process.Pid {
		t.Fatalf("the target is pid %d, the run %d: python3 must be the exec'd process", rep.PID, r.Cmd.Process.Pid)
	}
	w.NoValue(t, w.Tree(t, rep.PID), map[int]string{rep.PID: "PYTHONPATH="})
	if peers := w.Peers(); !slices.Equal(peers, []int{rep.PID}) {
		t.Errorf("peers %v, want only the target %d", peers, rep.PID)
	}
	w.audited(t, 0)
	w.End(t, r)
}

// File is one file of a package tarball.
type File struct {
	Name, Body string
	Mode       int64
}

// tgz packs files under package/, as npm pack does.
func tgz(t testing.TB, files []File) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "package/" + f.Name, Mode: f.Mode, Size: int64(len(f.Body)), ModTime: time.Unix(1700000000, 0), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(f.Body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// Registry serves packages as an npm registry does, on 127.0.0.1: the
// packument at /<name> (a scoped name with its slash escaped) and the
// tarball. Every package is built by the test from strings.
type Registry struct {
	srv  *httptest.Server
	docs map[string][]byte
	tars map[string][]byte

	mu     sync.Mutex
	served []string // tarballs served
}

// NewRegistry starts an empty registry, closed at t's cleanup.
func NewRegistry(t testing.TB) *Registry {
	r := &Registry{docs: map[string][]byte{}, tars: map[string][]byte{}}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		p := strings.Replace(strings.TrimPrefix(q.URL.EscapedPath(), "/"), "%2f", "/", 1)
		p = strings.Replace(p, "%2F", "/", 1)
		if b, ok := r.tars[p]; ok {
			r.mu.Lock()
			r.served = append(r.served, p)
			r.mu.Unlock()
			w.Write(b)
			return
		}
		if b, ok := r.docs[p]; ok {
			w.Header().Set("Content-Type", "application/json")
			w.Write(b)
			return
		}
		http.NotFound(w, q)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

// URL is the registry's address, http://127.0.0.1:<port>.
func (r *Registry) URL() string { return r.srv.URL }

// Tarballs is every tarball served so far, in order.
func (r *Registry) Tarballs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.served)
}

// Publish adds name at version 1.0.0 with manifest and files. Call it
// before anything asks the registry.
func (r *Registry) Publish(t testing.TB, name string, manifest map[string]any, files []File) {
	t.Helper()
	manifest["name"], manifest["version"] = name, "1.0.0"
	pj, _ := json.Marshal(manifest)
	tar := tgz(t, append([]File{{"package.json", string(pj), 0o644}}, files...))
	tarPath := name + "/-/" + filepath.Base(name) + "-1.0.0.tgz"
	r.tars[tarPath] = tar
	s1 := sha1.Sum(tar)
	s512 := sha512.Sum512(tar)
	v := map[string]any{}
	for k, x := range manifest {
		v[k] = x
	}
	v["dist"] = map[string]any{"tarball": r.srv.URL + "/" + tarPath, "shasum": hex.EncodeToString(s1[:]),
		"integrity": "sha512-" + base64.StdEncoding.EncodeToString(s512[:])}
	doc, _ := json.Marshal(map[string]any{"name": name, "dist-tags": map[string]string{"latest": "1.0.0"}, "versions": map[string]any{"1.0.0": v}})
	r.docs[name] = doc
}

// ProbeServer is the Node target, a package's bin as an MCP server is
// one: it reports what it has and waits on stdin.
const ProbeServer = `#!/usr/bin/env node
const fs = require('fs'), crypto = require('crypto');
const v = process.env.BRAVE_API_KEY;
const report = {pid: process.pid, hash: v === undefined ? null : crypto.createHash('sha256').update(v).digest('hex'),
  leftover: Object.keys(process.env).filter(k => k.startsWith('NAZAR_') || k === 'NODE_OPTIONS')};
fs.writeFileSync(process.env.E2E_REPORT + '.tmp', JSON.stringify(report));
fs.renameSync(process.env.E2E_REPORT + '.tmp', process.env.E2E_REPORT);
process.stdin.resume();
process.stdin.on('end', () => process.exit(0));
`

// ProbePy is the Python target: a script run by python3 itself (an
// interpreter: the exec'd process is the target).
const ProbePy = `import hashlib, json, os, sys
v = os.environ.get("BRAVE_API_KEY")
rep = {"pid": os.getpid(), "hash": None if v is None else hashlib.sha256(v.encode()).hexdigest(),
       "leftover": [k for k in os.environ if k.startswith("NAZAR_") or k == "PYTHONPATH"]}
with open(os.environ["E2E_REPORT"] + ".tmp", "w") as f:
    json.dump(rep, f)
os.rename(os.environ["E2E_REPORT"] + ".tmp", os.environ["E2E_REPORT"])
sys.stdin.read()
`
