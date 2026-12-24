//go:build integration

// Package integration drives real /usr/bin/ssh, /usr/sbin/sshd, ssh-add,
// ssh-keygen and git against nazar-testd (the core on the fake platform with
// a software P-256 key). Every ssh runs with -F /dev/null and throwaway files
// in a temp dir; nothing reads or writes ~/.ssh, ~/.gitconfig or the
// Keychain, and nothing can raise an authentication, Keychain or TCC prompt.
//
// The CLI is the nazartest build: its k8s credential dials
// NAZAR_TEST_CONTROL_SOCKET, which env sets to the world's socket, so no
// test can reach the account's nazar-agent through it (the release
// build's dials the passwd home's socket whatever the environment says).
package integration

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/internal/linuxtest/container"
	"github.com/atas/nazar/internal/testd"
	"github.com/atas/nazar/internal/testutil"
)

var bin string // directory with nazar, nazar-testd and the nazar-sign-git link

var repo string // the repository's root, where says reads the docs

// started records every long-running process the tests start (nazar-testd,
// sshd) and every temp home, so TestMain can prove
// that nothing is left behind.
var started struct {
	sync.Mutex
	procs []*exec.Cmd
	dirs  []string
}

func track(cmd *exec.Cmd) {
	started.Lock()
	started.procs = append(started.procs, cmd)
	started.Unlock()
}

func trackDir(d string) {
	started.Lock()
	started.dirs = append(started.dirs, d)
	started.Unlock()
}

func TestMain(m *testing.M) {
	if why := skipReason(runtime.GOOS, container.Check); why != "" {
		fmt.Println(why)
		os.Exit(0)
	}
	dir, err := os.MkdirTemp("/tmp", "nzbin")
	if err != nil {
		panic(err)
	}
	_, here, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(here), "..", "..")
	repo = root
	if err := testutil.BuildBinaries(root, dir,
		testutil.Binary{Name: "nazar", Pkg: "./cmd/nazar", Tags: "nazartest"},
		testutil.Binary{Name: "nazar-testd", Pkg: "./internal/cmd/nazar-testd"}); err != nil {
		fmt.Println(err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	if err := os.Symlink(filepath.Join(dir, "nazar"), filepath.Join(dir, "nazar-sign-git")); err != nil {
		fmt.Printf("symlink nazar-sign-git: %v\n", err)
		os.RemoveAll(dir)
		os.Exit(1)
	}
	bin = dir
	code := m.Run()
	os.RemoveAll(dir)

	// Nothing the tests started may outlive them.
	started.Lock()
	defer started.Unlock()
	for _, c := range started.procs {
		if c.Process != nil && c.ProcessState == nil {
			fmt.Printf("process %d (%s) was never waited for\n", c.Process.Pid, c.Path)
			c.Process.Kill()
			code = 1
		}
	}
	for _, d := range started.dirs {
		if _, err := os.Lstat(d); err == nil {
			fmt.Printf("temp dir %s was left behind\n", d)
			os.RemoveAll(d)
			code = 1
		}
	}
	os.Exit(code)
}

// skipReason says why the suite does not run on goos, or "" when it does:
// on macOS always, on Linux only inside nazar's test container (check is
// container.Check), where sshd, ssh and git are the image's and nothing
// reaches the host. Anywhere else the suite prints the reason and exits 0,
// as it always has. nazar-testd's fake platform has macOS traits on Linux
// too (signed: rules pass, say), so a Linux run covers real ssh, sshd and
// git, not Linux gating or wording.
func skipReason(goos string, check func() error) string {
	switch goos {
	case "darwin":
		return ""
	case "linux":
		if err := check(); err != nil {
			return "integration tests need macOS, or Linux in the test container: " + err.Error()
		}
		return ""
	}
	return "integration tests need macOS"
}

// world is one test's home directory, nazar-testd and (optionally) sshd.
type world struct {
	t       *testing.T
	home    string
	script  string
	audit   string
	kh      string // the known_hosts file nazar names destinations from
	sock    string // agent socket
	ctlSock string
	daemon  *exec.Cmd
}

// allowAll is the script of most worlds: the caller is an iTerm tab and both
// gates say yes.
var allowAll = testd.Script{Chain: "iterm", Auth: "allow", Confirm: "allow"}

func newWorld(t *testing.T, script testd.Script) *world {
	t.Helper()
	w := newHome(t, "nzit")
	w.script, w.audit = filepath.Join(w.home, "script.json"), filepath.Join(w.home, "audit.log")
	w.setScript(script)
	w.startDaemon(exec.Command(filepath.Join(bin, "nazar-testd"), "-home", w.home, "-script", w.script, "-audit", w.audit, "-known-hosts", w.kh, "-timeout", "3s"),
		"testd.log", 3*time.Second, nil)
	return w
}

// newHome makes a world's home under /tmp (short: sun_path is 104 bytes)
// with an empty known_hosts. It has no daemon yet.
func newHome(t *testing.T, prefix string) *world {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", prefix)
	if err != nil {
		t.Fatal(err)
	}
	trackDir(home)
	w := &world{t: t, home: home, kh: filepath.Join(home, "known_hosts"), sock: layout.AgentSocket(home), ctlSock: layout.ControlSocket(home)}
	if err := os.WriteFile(w.kh, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return w
}

// startDaemon starts cmd as the world's daemon, with the world's
// environment and its output in the home's logName, and waits for both
// sockets. At cleanup it is interrupted, killed if still there after
// grace, and after (if any) runs; a failed test prints the log and the
// audit file, and the home is removed.
func (w *world) startDaemon(cmd *exec.Cmd, logName string, grace time.Duration, after func()) {
	t := w.t
	t.Helper()
	w.daemon = cmd
	cmd.Env = w.env()
	logf, err := os.Create(filepath.Join(w.home, logName))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	track(cmd)
	t.Cleanup(func() {
		cmd.Process.Signal(os.Interrupt)
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(grace):
			cmd.Process.Kill()
			<-done
		}
		logf.Close()
		if after != nil {
			after()
		}
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(w.home, logName))
			t.Logf("%s:\n%s", logName, b)
			if w.audit != "" {
				a, _ := os.ReadFile(w.audit)
				t.Logf("audit:\n%s", a)
			}
		}
		os.RemoveAll(w.home)
	})
	w.waitFor(func() bool { _, err := os.Stat(w.sock); return err == nil })
	w.waitFor(func() bool { _, err := os.Stat(w.ctlSock); return err == nil })
}

func (w *world) setScript(s testd.Script) {
	b, err := json.Marshal(s)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(w.script, b, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// keyWorld is a world with key `key` and the given config approved, under
// allowAll. It returns the world and the key's .pub path.
func keyWorld(t *testing.T, key, config string) (*world, string) {
	t.Helper()
	w := newWorld(t, allowAll)
	pub := w.createKey(key)
	w.approveConfig(config)
	return w, pub
}

func (w *world) waitFor(cond func() bool) {
	w.t.Helper()
	testutil.WaitFor(w.t, 10*time.Second, "the condition", cond)
}

// worldPath is the PATH of a world's commands. The test image keeps kubectl
// in /usr/local/bin (test/linux/Dockerfile), where a Mac's PATH here does not
// look.
func worldPath(goos string) string {
	if goos == "linux" {
		return "/usr/bin:/bin:/usr/sbin:/usr/local/bin"
	}
	return "/usr/bin:/bin:/usr/sbin:/opt/homebrew/bin"
}

// findKubectl is the kubectl a world with this PATH runs, or "".
func findKubectl(path string) string {
	for _, d := range filepath.SplitList(path) {
		if fi, err := os.Stat(filepath.Join(d, "kubectl")); err == nil && fi.Mode().IsRegular() {
			return filepath.Join(d, "kubectl")
		}
	}
	return ""
}

// noKubectlFails says whether a run with no kubectl is a failure rather than
// an untested step: a Mac may not have it, but on Linux the suite runs only in
// the test image, which installs it (skipReason).
func noKubectlFails(goos string) bool { return goos == "linux" }

// env is a minimal environment: HOME is the test home, no SSH_AUTH_SOCK,
// git ignores the user's global and system config, both control sockets
// are the world's and KUBECONFIG is in the world's home, never ~/.kube.
//
// On Linux the CLI looks for the agent's files in the system layout
// (/var/lib/nazar, /run/nazar, /usr/lib/nazar). nazar-testd keeps this
// world's under the test home, so the nazartest CLI is given those three
// folders there. On macOS the variables are read by nothing.
func (w *world) env(extra ...string) []string {
	root := layout.Root(w.home)
	return append([]string{"HOME=" + w.home, "PATH=" + worldPath(runtime.GOOS), "NAZAR_CONTROL_SOCKET=" + w.ctlSock,
		"NAZAR_TEST_CONTROL_SOCKET=" + w.ctlSock, "KUBECONFIG=" + filepath.Join(w.home, "kubeconfig"),
		"NAZAR_TEST_STATE=" + root, "NAZAR_TEST_RUN=" + layout.RunDir(w.home), "NAZAR_TEST_LIB=" + root,
		"NAZAR_TEST_PEER=same-user", // nazar-testd is not Nazar.app
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "LC_ALL=C"}, extra...)
}

// nazar runs the CLI and returns stdout+stderr and the exit code. stdin is
// a pipe that is never written, so any attempt to prompt would hang the
// test.
func (w *world) nazar(args ...string) (string, int) {
	w.t.Helper()
	cmd := exec.Command(filepath.Join(bin, "nazar"), args...)
	cmd.Env = w.env()
	stdin, _ := cmd.StdinPipe()
	defer stdin.Close()
	out, errb, code := testutil.RunCmd(w.t, cmd, 20*time.Second)
	return out + errb, code
}

// nazartestCLI is the CLI the worlds run, which must be the nazartest
// build: the release build's credential commands would dial the account's
// nazar-agent.
func nazartestCLI(t *testing.T) string {
	t.Helper()
	cli := filepath.Join(bin, "nazar")
	if body, err := os.ReadFile(cli); err != nil || !strings.Contains(string(body), "NAZAR_TEST_CONTROL_SOCKET") {
		t.Fatalf("%s is not the nazartest build (%v): its credential commands would dial the account's nazar-agent", cli, err)
	}
	return cli
}

// mustNazar runs the CLI with extraEnv added to the world's environment,
// fails the test unless it exits with want, and returns its output.
func (w *world) mustNazar(want int, extraEnv []string, args ...string) string {
	w.t.Helper()
	out, code := w.run(extraEnv, filepath.Join(bin, "nazar"), args...)
	if code != want {
		w.t.Fatalf("nazar %s: exit %d, want %d\n%s", strings.Join(args, " "), code, want, out)
	}
	return out
}

func (w *world) configPath() string {
	return layout.ConfigFile(w.home)
}

func (w *world) writeConfig(body string) {
	p := w.configPath()
	os.MkdirAll(filepath.Dir(p), 0o700)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) readConfig() string {
	b, _ := os.ReadFile(w.configPath())
	return string(b)
}

// auditLines returns the audit lines so far.
func (w *world) auditLines() []string {
	b, _ := os.ReadFile(w.audit)
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

func lineHas(l string, parts []string) bool {
	for _, p := range parts {
		if !strings.Contains(l, p) {
			return false
		}
	}
	return true
}

func (w *world) auditHas(parts ...string) bool {
	return w.auditCount(parts...) > 0
}

// auditCount is the number of audit lines containing every part.
func (w *world) auditCount(parts ...string) int {
	n := 0
	for _, l := range w.auditLines() {
		if lineHas(l, parts) {
			n++
		}
	}
	return n
}

func (w *world) auditDump() string {
	return strings.Join(w.auditLines(), "\n")
}

// createKey makes key `name` through the CLI (the login gate is allowed by
// the script) and returns the .pub path. With no entry in config.yaml the
// agent writes one for the scripted chain's app (iTerm2 or Terminal: a
// login rule with scope session) or, for the unknown chain, gate block
// alone; tests that need other rules approve a config next.
func (w *world) createKey(name string) string {
	w.t.Helper()
	out, code := w.nazar("--json", "ssh-key", "create", name)
	if code != 0 {
		w.t.Fatalf("create: exit %d %s", code, out)
	}
	var k map[string]any
	if err := json.Unmarshal([]byte(out), &k); err != nil || k["kind"] != "SSHKey" || k["apiVersion"] != "nazar/v1" {
		w.t.Fatalf("create output %q", out)
	}
	return filepath.Join(layout.KeysDir(w.home), name+".pub")
}

// activeHash is the hash of the config Nazar is enforcing now. The world's
// status has no client-side finding: its HOME is not the account's, so
// ssh (which reads the account's ~/.ssh/config, whatever HOME says) is
// never run, and git and SSH_AUTH_SOCK are the world's own (env). A
// finding here is the developer's own setup leaking into the test.
func (w *world) activeHash() string {
	w.t.Helper()
	out, code := w.nazar("--json", "status")
	if code != 0 {
		w.t.Fatalf("status: exit %d %s", code, out)
	}
	var st struct {
		ActiveHash string            `json:"activeHash"`
		Setup      []json.RawMessage `json:"setup"`
	}
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		w.t.Fatalf("status output %q: %v", out, err)
	}
	if len(st.Setup) != 0 {
		w.t.Fatalf("status reports the developer's setup, not the test world's: %s", out)
	}
	return st.ActiveHash
}

// approveConfig writes body and waits until Nazar enforces it: the active
// config changed and nothing is staged (the script must allow the login
// gate). Waiting for the active hash to move avoids passing before the
// daemon has even noticed the new file.
func (w *world) approveConfig(body string) {
	w.t.Helper()
	before := w.activeHash()
	w.writeConfig(body)
	w.waitFor(func() bool {
		out, code := w.nazar("--json", "config", "check")
		return code == 0 && !strings.Contains(out, `"staged"`) && w.activeHash() != before
	})
}

// sshd is a user-level sshd on 127.0.0.1 that trusts pubFile.
type sshd = testutil.SSHD

func (w *world) startSSHD(pubFile string) *sshd {
	w.t.Helper()
	if _, err := os.Stat("/usr/sbin/sshd"); err != nil {
		w.t.Skip("no /usr/sbin/sshd")
	}
	s := testutil.StartSSHD(w.t, filepath.Join(w.home, "sshd"), pubFile, w.kh, true)
	track(s.Cmd)
	return s
}

// hostFingerprint is the SHA256 fingerprint of the sshd's host key, as
// ssh-keygen -l prints it.
func hostFingerprint(t *testing.T, s *sshd) string {
	t.Helper()
	out, err := exec.Command("/usr/bin/ssh-keygen", "-l", "-E", "sha256", "-f", s.HostPub).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -l: %v %s", err, out)
	}
	f := strings.Fields(string(out))
	if len(f) < 2 || !strings.HasPrefix(f[1], "SHA256:") {
		t.Fatalf("ssh-keygen -l output %q", out)
	}
	return f[1]
}

// sshOpts changes one ssh invocation.
type sshOpts struct {
	knownHosts string   // UserKnownHostsFile; default w.kh
	agent      string   // IdentityAgent; default w.sock
	extra      []string // more options before the destination
}

// sshArgs are the /usr/bin/ssh arguments for logging in to s with only the
// nazar key: -F /dev/null, throwaway known_hosts, never interactive.
func (w *world) sshArgs(s *sshd, pubFile string, o sshOpts) []string {
	kh := o.knownHosts
	if kh == "" {
		kh = w.kh
	}
	agent := o.agent
	if agent == "" {
		agent = w.sock
	}
	return append(testutil.SSHArgs(s.Port, pubFile, agent, kh), o.extra...)
}

// ssh runs /usr/bin/ssh -F /dev/null against the test sshd with only the
// nazar key and returns combined output and exit code.
func (w *world) ssh(s *sshd, pubFile string, command string) (string, int) {
	w.t.Helper()
	return w.sshWith(s, pubFile, sshOpts{}, command)
}

func (w *world) sshWith(s *sshd, pubFile string, o sshOpts, command string) (string, int) {
	w.t.Helper()
	cmd := exec.Command("/usr/bin/ssh", append(w.sshArgs(s, pubFile, o), testutil.CurrentUser(w.t)+"@127.0.0.1", command)...)
	cmd.Env = w.env()
	return testutil.RunCombined(w.t, cmd, 30*time.Second)
}

// run runs a program with the world's environment plus extra and returns
// combined output and exit code. stdin is empty, so nothing can prompt.
func (w *world) run(extra []string, name string, args ...string) (string, int) {
	w.t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = w.env(extra...)
	return testutil.RunCombined(w.t, cmd, 30*time.Second)
}
