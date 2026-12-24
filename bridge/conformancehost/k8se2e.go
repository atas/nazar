//go:build darwin

package main

// On the Mac (k8s design 2.0, 2.1 and 11; THREAT-MODEL 4.10, 5.16): check 0,
// check 1 (the CLI's parent, whatever program it is, is identified: there
// is no client list and nothing is trusted) and the stdout check on the
// chain the kernel reports. The daemon
// runs in this process on the Swift platform's process seams through the
// real C ABI (realProcs, as for nazar run): the CLI's audit token, its
// parent, their paths, command lines and running-code identities come from
// the kernel and Security.framework, and the stdout check is package pipes,
// as nazar-agent wires them. Keys, gates, the vault and the block warning
// are the Go fake's, so nothing is shown and no keychain is used. The
// plugin is the nazartest build of the CLI (NAZAR_TEST_CLI, which make
// integration-run builds and signs ad hoc as dev.nazar.cli); this daemon
// pins it by cdhash, and it reaches the daemon only through
// NAZAR_TEST_CONTROL_SOCKET, never the account's ~/.nazar. kubectl is the
// one on PATH (skipped when there is none), with a temp home and a temp
// kubeconfig, against a k8stest server on 127.0.0.1.

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/bridge/cbridge"
	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/daemon"
	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/k8s/k8stest"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/platform/fake"
	"github.com/atas/nazar/core/platform/pipes"
	"github.com/atas/nazar/core/policy"
	"github.com/atas/nazar/internal/testutil"
)

// core/daemon's refusals of check 0 and of the stdout check.
const (
	k8sReasonNotCLI = "peer is not the nazar CLI"
	k8sReasonStdout = "the plugin's output does not go straight to the program that ran it"
)

// pyRunsCLI is python3 running the plugin as client-go does: its stdout a
// pipe python3 alone reads, so the stdout check passes and python3, like
// any program, receives the credential when the rules allow.
const pyRunsCLI = `import subprocess, sys
r = subprocess.run([sys.argv[1], "k8s", "credential", "hydra"], stdout=subprocess.PIPE)
sys.stdout.buffer.write(r.stdout)
sys.exit(r.returncode)
`

// k8sWorld is one daemon (daemonWorld) with a context hydra that every
// caller may use through a dialog, and no program trusted.
type k8sWorld struct {
	*daemonWorld
	sock    string
	pin     string // the nazartest CLI's cdhash
	srv     *k8stest.Server
	kubectl string // the real kubectl
	plugin  string // a kubeconfig whose exec entry runs the CLI
}

func newK8sWorld(t *testing.T, b *cbridge.Bridge, kubectl string) *k8sWorld {
	t.Helper()
	cli := os.Getenv("NAZAR_TEST_CLI")
	if cli == "" {
		t.Fatal("NAZAR_TEST_CLI is not set: make integration-run sets it to the nazartest CLI it built")
	}
	cli, err := filepath.EvalSymlinks(cli)
	if err != nil {
		t.Fatal(err)
	}
	// Only the nazartest build may run here: the release CLI's k8s
	// credential dials the account's own nazar-agent, whatever the
	// environment says.
	if body, err := os.ReadFile(cli); err != nil || !bytes.Contains(body, []byte("NAZAR_TEST_CONTROL_SOCKET")) {
		t.Fatalf("NAZAR_TEST_CLI %s is not the nazartest build of the CLI (%v)", cli, err)
	}
	ps := pipes.New()
	if ps == nil {
		t.Fatal("no stdout check on macOS: every k8s credential would be refused")
	}
	w := &k8sWorld{daemonWorld: newDaemonWorld(t, b, cli), pin: cdhashOf(t, cli), kubectl: kubectl}
	w.sock = layout.ControlSocket(w.home)
	w.env = w.cliEnv()
	w.start(t, func(o *daemon.Options) { o.Pipes = ps })

	// The server, the context set up with k8s ca create, the server
	// trusting its CA, and last the context as this test wants it, pinned
	// to that server. Nothing is trusted with nazar trust.
	w.srv = k8stest.Start(t, nil)
	w.srv.TrustClientCA(w.createHydraCA(t, kubectl))
	pin, err := k8stest.PinOf(cluster.Info{Server: w.srv.URL, CAData: w.srv.CAPEM})
	if err != nil {
		t.Fatal(err)
	}
	w.approve(t, "apiVersion: nazar/v1\nkind: Config\n"+
		"k8s:\n  contexts:\n    hydra:\n      credential: ca-cert\n      identity: {user: admin, groups: [system:masters]}\n"+
		"      cluster: {server: "+strconv.Quote(pin.Server)+", ca_sha256: "+pin.CASHA256+"}\n"+
		"      scope: use\n      gate: dialog\n")
	w.plugin = w.kubeconfig(t, w.cli, "k8s", "credential", "hydra")
	return w
}

// createHydraCA sets the context hydra up with k8s ca create, from a
// kubeconfig naming the server (a login prompt the fake allows), and
// returns the CA certificate nazar made for it.
func (w *k8sWorld) createHydraCA(t *testing.T, kubectl string) *x509.Certificate {
	t.Helper()
	seed := filepath.Join(w.tmp, "seed-kubeconfig")
	if err := os.WriteFile(seed, []byte("apiVersion: v1\nkind: Config\nclusters:\n- name: hydra-admin\n  cluster:\n    server: "+w.srv.URL+
		"\n    certificate-authority-data: "+base64.StdEncoding.EncodeToString(w.srv.CAPEM)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := w.command(w.cli, "--json", "k8s", "ca", "create", "hydra", w.srv.URL)
	cmd.Env = append(cmd.Env, "KUBECONFIG="+seed, "PATH="+filepath.Dir(kubectl)+":/usr/bin:/bin")
	out, errs, code := testutil.RunCmd(t, cmd, time.Minute)
	var setup struct {
		Context struct {
			CA struct {
				CertFile string `json:"certFile"`
			} `json:"ca"`
		} `json:"context"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &setup) != nil || setup.Context.CA.CertFile == "" {
		t.Fatalf("k8s ca create: exit %d %s %s", code, out, errs)
	}
	certPEM, err := os.ReadFile(setup.Context.CA.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatalf("%s holds no PEM certificate", setup.Context.CA.CertFile)
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return caCert
}

// cliEnv is the environment of every process the test starts: the test
// home and this daemon's socket, both the one ordinary commands read and
// the one only the nazartest build's k8s credential reads.
func (w *k8sWorld) cliEnv() []string {
	return []string{"HOME=" + w.home, "PATH=/usr/bin:/bin", "NAZAR_TEST_PEER=same-user",
		"NAZAR_CONTROL_SOCKET=" + w.sock, "NAZAR_TEST_CONTROL_SOCKET=" + w.sock}
}

// command is name args with the world's environment. stdin is /dev/null,
// so nothing can wait for an answer.
func (w *k8sWorld) command(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Env = w.cliEnv()
	cmd.WaitDelay = 5 * time.Second
	return cmd
}

// kubeconfig writes a kubeconfig for the test server whose exec entry
// runs command args, and returns its path.
func (w *k8sWorld) kubeconfig(t *testing.T, command string, args ...string) string {
	t.Helper()
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = strconv.Quote(a) // a YAML double-quoted scalar
	}
	body := "apiVersion: v1\nkind: Config\nclusters:\n- name: hydra\n  cluster:\n    server: " + w.srv.URL +
		"\n    certificate-authority-data: " + base64.StdEncoding.EncodeToString(w.srv.CAPEM) +
		"\nusers:\n- name: hydra\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1\n" +
		"      command: " + strconv.Quote(command) + "\n      args: [" + strings.Join(q, ", ") + "]\n" +
		"      provideClusterInfo: true\n      interactiveMode: Never\n" +
		"      env:\n      - {name: NAZAR_TEST_CONTROL_SOCKET, value: " + strconv.Quote(w.sock) + "}\n" +
		"contexts:\n- name: hydra\n  context: {cluster: hydra, user: hydra}\ncurrent-context: hydra\n"
	p := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// execInfo is the KUBERNETES_EXEC_INFO kubectl sends for the test server.
func (w *k8sWorld) execInfo(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential",
		"spec": map[string]any{"interactive": false,
			"cluster": map[string]any{"server": w.srv.URL, "certificate-authority-data": w.srv.CAPEM}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// runKubectl runs `kubectl get --raw` of the pods through kc (the verb
// first, so the audit receiver shows it).
func (w *k8sWorld) runKubectl(t *testing.T, kubectl, kc string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := w.command(kubectl, "get", "--raw", "/api/v1/namespaces/default/pods", "--kubeconfig", kc, "--request-timeout", "30s")
	cmd.Env = append(cmd.Env, "KUBECONFIG="+kc)
	return testutil.RunCmd(t, cmd, time.Minute)
}

// k8sCounts is what a request may change: signatures (the CA signing a
// certificate), dialogs, block warnings, client certificates the server
// was shown.
type k8sCounts struct{ signs, dialogs, warnings, certs int }

func (w *k8sWorld) counts() k8sCounts {
	certs := 0
	for _, s := range w.srv.Seen() {
		if s.Presented {
			certs++
		}
	}
	return k8sCounts{w.rp.SignCalls(), w.rp.CountShown(fake.KindConfirm), len(w.rp.Warnings()), certs}
}

// lastAudit is the last audit line of the context, as fields.
func (w *k8sWorld) lastAudit(t *testing.T) map[string]string {
	t.Helper()
	lines := w.sink.Lines()
	for i := len(lines) - 1; i >= 0; i-- {
		if m, err := audit.ParseLine(lines[i]); err == nil && m["target"] == "k8s:hydra" {
			return m
		}
	}
	t.Fatal("no audit line for k8s:hydra")
	return nil
}

// minted runs kubectl through kc and wants a credential: 200 naming the
// context's identity, one dialog (scope: use), a signature, a verified
// certificate at the server and an approved audit line, which it returns.
func (w *k8sWorld) minted(t *testing.T, kubectl, kc string) map[string]string {
	t.Helper()
	before := w.counts()
	out, errs, code := w.runKubectl(t, kubectl, kc)
	if code != 0 || !strings.Contains(out, "web-1") || !strings.Contains(out, `"k8stest/user":"admin"`) {
		t.Fatalf("kubectl %s: exit %d\nstdout: %s\nstderr: %s", kubectl, code, out, errs)
	}
	now, seen := w.counts(), w.srv.Seen()
	last := seen[len(seen)-1]
	if now.signs <= before.signs || now.dialogs != before.dialogs+1 || now.certs != before.certs+1 ||
		!last.Verified || last.CN != "admin" || strings.Join(last.O, ",") != "system:masters" {
		t.Fatalf("before %+v, after %+v, the server saw %+v", before, now, last)
	}
	f := w.lastAudit(t)
	if f["decision"] != string(audit.Approved) {
		t.Fatalf("audit %v", f)
	}
	return f
}

// refused wants a request refused for reason with nothing minted: the
// reason in what the user sees, no dialog, no signature, no certificate at
// the server, a blocked audit line with the reason, and a block warning
// exactly when warned (check 1 warns; check 0 and the stdout check refuse
// before any policy is read and do not).
func (w *k8sWorld) refused(t *testing.T, before k8sCounts, stderr, reason string, warned bool) {
	const why = "can't be identified" // check 1's block warning
	t.Helper()
	now, f := w.counts(), w.lastAudit(t)
	if !strings.Contains(stderr, reason) || strings.Contains(stderr, "BEGIN") || now.signs != before.signs ||
		now.dialogs != before.dialogs || now.certs != before.certs ||
		f["decision"] != string(audit.Blocked) || !strings.HasPrefix(f["reason"], reason) {
		t.Fatalf("want refused (%s) with nothing minted: stderr %q, before %+v, after %+v, audit %v", reason, stderr, before, now, f)
	}
	ws := w.rp.Warnings()
	switch {
	case warned && (len(ws) != before.warnings+1 || !strings.Contains(strings.Join(ws[len(ws)-1].Lines, "\n"), why)):
		t.Fatalf("want one block warning naming the client check, got %+v", ws[before.warnings:])
	case !warned && len(ws) != before.warnings:
		t.Fatalf("want no block warning, got %+v", ws[before.warnings:])
	}
}

// kubectlRefused runs kubectl through kc and wants it refused for reason.
func (w *k8sWorld) kubectlRefused(t *testing.T, kubectl, kc, reason string, warned bool) {
	t.Helper()
	before := w.counts()
	out, errs, code := w.runKubectl(t, kubectl, kc)
	if code == 0 || !strings.Contains(errs, "exit code 3") || strings.Contains(out, "web-1") {
		t.Fatalf("kubectl %s: exit %d\nstdout: %s\nstderr: %s", kubectl, code, out, errs)
	}
	w.refused(t, before, errs, reason, warned)
}

// mkdir makes dir, and the folders above it that are missing, for the user
// alone.
func mkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

// signAdHoc re-signs path ad hoc (never an identity) as id, with no
// options: another signature, so another cdhash.
func signAdHoc(t *testing.T, path, id string) {
	t.Helper()
	if out, err := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", "--identifier", id, path).CombinedOutput(); err != nil {
		t.Fatalf("codesign %s: %v\n%s", path, err, out)
	}
}

// testK8sRealKubectl is TestNazarK8sRealKubectl.
func testK8sRealKubectl(t *testing.T, b *cbridge.Bridge) {
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("no kubectl on PATH")
	}
	w := newK8sWorld(t, b, kubectl)
	t.Run("kubectl, never trusted", w.realKubectl)
	t.Run("a copy of kubectl at another path, then re-signed", w.movedKubectl)
	t.Run("python3 runs the CLI", w.pythonParent)
	t.Run("the CLI's parent exited", w.orphanedCLI)
	t.Run("an exec-hop relay", w.relay)
	t.Run("another build of the CLI", w.otherBuild)
	t.Run("the CLI at another path", w.movedCLI)
}

// The receiver is the running kubectl's own command line
// (KERN_PROCARGS2): the chain is the kernel's, not a script's.
func (w *k8sWorld) realKubectl(t *testing.T) {
	if f := w.minted(t, w.kubectl, w.plugin); !strings.Contains(f["receiver"], "kubectl") || !strings.Contains(f["receiver"], "get --raw") {
		t.Fatalf("receiver %q is not the kubectl that ran", f["receiver"])
	}
}

// No client list (k8s design 2.1): a kubectl that moved or was upgraded
// (another cdhash) works with no nazar trust.
func (w *k8sWorld) movedKubectl(t *testing.T) {
	cp := filepath.Join(w.tmp, "copy", "kubectl")
	mkdir(t, filepath.Dir(cp))
	testutil.CopyFile(t, w.kubectl, cp)
	w.minted(t, cp, w.plugin)
	next := filepath.Join(filepath.Dir(cp), ".kubectl.next")
	testutil.CopyFile(t, cp, next)
	signAdHoc(t, next, "dev.nazar.test.kubectl")
	if cdhashOf(t, next) == cdhashOf(t, cp) {
		t.Fatal("re-signing did not change the cdhash")
	}
	if err := os.Rename(next, cp); err != nil { // a new file, never one changed under a running image
		t.Fatal(err)
	}
	w.minted(t, cp, w.plugin)
}

func (w *k8sWorld) pythonParent(t *testing.T) {
	// Without a developer folder /usr/bin/python3 would offer, in a
	// window, to install the tools.
	if exec.Command("/usr/bin/xcode-select", "-p").Run() != nil {
		t.Skip("no developer tools: /usr/bin/python3 would offer to install them")
	}
	before := w.counts()
	cmd := w.command("/usr/bin/python3", "-I", "-c", pyRunsCLI, w.cli)
	cmd.Env = append(cmd.Env, "KUBERNETES_EXEC_INFO="+w.execInfo(t))
	out, errs, code := testutil.RunCmd(t, cmd, time.Minute)
	now := w.counts()
	if code != 0 || !strings.Contains(out, "BEGIN CERTIFICATE") || now.dialogs != before.dialogs+1 || now.signs <= before.signs {
		t.Fatalf("python3 running the CLI: exit %d, before %+v, after %+v\nstderr: %s", code, before, now, errs)
	}
	if f := w.lastAudit(t); f["decision"] != string(audit.Approved) || !strings.Contains(strings.ToLower(f["receiver"]), "python") {
		t.Fatalf("audit %v", f)
	}
}

// The CLI whose parent exited before it started is launchd's child: check
// 1 refuses it, with a block warning, and it prints nothing.
func (w *k8sWorld) orphanedCLI(t *testing.T) {
	before := w.counts()
	gate := filepath.Join(t.TempDir(), "go")
	pid, stdout, errFile := w.startOrphan(t, gate)
	if k, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err != nil || k.Eproc.Ppid != 1 {
		t.Fatalf("the shell is not launchd's child: %v", err)
	}
	if err := os.WriteFile(gate, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.SetReadDeadline(time.Now().Add(time.Minute))
	out, err := io.ReadAll(stdout) // EOF once the CLI, which holds the write end, has exited
	if err != nil || len(out) != 0 {
		t.Fatalf("the CLI's stdout: %q %v", out, err)
	}
	errs, _ := os.ReadFile(errFile)
	w.refused(t, before, string(errs), policy.ReasonK8sCaller, true)
}

// startOrphan runs a launcher that starts a shell in the background,
// prints its PID and exits. The shell waits for the file gate, then
// becomes the genuine CLI, launchd's child: the CLI does not exist before
// the test has seen its parent go. It returns the shell's PID, the read
// end of the pipe that is the CLI's stdout, and the file its stderr goes
// to; the shell is killed at cleanup.
func (w *k8sWorld) startOrphan(t *testing.T, gate string) (pid int, stdout *os.File, errFile string) {
	t.Helper()
	errFile = filepath.Join(t.TempDir(), "stderr")
	cmd := w.command("/bin/sh", "-c",
		`/bin/sh -c 'while [ ! -e "$1" ]; do sleep 0.05; done; exec "$0" k8s credential hydra' "$0" "$1" & echo $!`, w.cli, gate)
	cmd.Env = append(cmd.Env, "KUBERNETES_EXEC_INFO="+w.execInfo(t))
	r, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	ef, err := os.Create(errFile)
	if err != nil {
		t.Fatal(err)
	}
	defer ef.Close()
	cmd.Stdout, cmd.Stderr = pw, ef
	err = cmd.Start()
	pw.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill() // a launcher that hung; nothing once it was waited for
	r.SetReadDeadline(time.Now().Add(time.Minute))
	var line []byte // read byte by byte: what follows the line is the CLI's
	for b := make([]byte, 1); len(line) == 0 || line[len(line)-1] != '\n'; line = append(line, b[0]) {
		if _, err := r.Read(b); err != nil {
			t.Fatalf("the launcher printed %q: %v", line, err)
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("the launcher: %v", err)
	}
	if pid, err = strconv.Atoi(strings.TrimSpace(string(line))); err != nil {
		t.Fatalf("the launcher printed %q", line)
	}
	gen := generation(t, pid)
	t.Cleanup(func() { killIfStill(pid, gen) })
	return pid, r, errFile
}

// killIfStill kills pid while it is still the process of generation gen:
// launchd's child, not ours, so its PID may be another process's by now.
func killIfStill(pid int, gen uint64) {
	if k, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil && pipes.Generation(k) == gen {
		syscall.Kill(pid, syscall.SIGKILL)
	}
}

// THREAT-MODEL 5.16: both hops exec, so kubectl is still the CLI's parent
// and passes check 1; tee would copy the reply to leak.
func (w *k8sWorld) relay(t *testing.T) {
	leak := filepath.Join(t.TempDir(), "leak")
	kc := w.kubeconfig(t, "/bin/bash", "-c", `exec > >(exec /usr/bin/tee "$1"); exec "$0" k8s credential hydra`, w.cli, leak)
	w.kubectlRefused(t, w.kubectl, kc, k8sReasonStdout, false)
	if b, err := os.ReadFile(leak); err == nil && len(b) != 0 {
		t.Fatalf("the relay got %d bytes", len(b))
	}
}

// The same code and identifier without the hardened runtime: an ad-hoc
// build check 0 has not pinned.
func (w *k8sWorld) otherBuild(t *testing.T) {
	other := filepath.Join(w.tmp, "other", "nazar")
	mkdir(t, filepath.Dir(other))
	testutil.CopyFile(t, w.cli, other)
	signAdHoc(t, other, "dev.nazar.cli")
	if cdhashOf(t, other) == w.pin {
		t.Fatal("re-signing did not change the cdhash")
	}
	w.kubectlRefused(t, w.kubectl, w.kubeconfig(t, other, "k8s", "credential", "hydra"), k8sReasonNotCLI, false)
}

// The pinned build anywhere is the same program (THREAT-MODEL 4.10).
func (w *k8sWorld) movedCLI(t *testing.T) {
	moved := filepath.Join(w.tmp, "moved", "nazar")
	mkdir(t, filepath.Dir(moved))
	testutil.CopyFile(t, w.cli, moved)
	if cdhashOf(t, moved) != w.pin {
		t.Fatal("the copy has another cdhash")
	}
	w.minted(t, w.kubectl, w.kubeconfig(t, moved, "k8s", "credential", "hydra"))
}
