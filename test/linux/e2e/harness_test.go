//go:build linux && linuxe2e

// Package e2e drives nazar on Linux end to end in the test image
// (test/linux), with two users, as an install has them (design 15).
//
// nazar-agent runs as the system user nazar, with CAP_SYS_PTRACE and
// nothing else: the image's root-owned launcher starts it that way through
// sudo, which is what the systemd unit does. It is the nazartest build,
// which takes its folders and its outside things from NAZAR_TEST_*
// variables: a software TPM, the image's polkitd answered by the test
// polkit agent, a fake logind on a private bus.
//
// Everything else runs as the test user nazartest, the user the agent
// serves: the session helper (`nazar-agent session`) with fakedialog in
// place of zenity and a fake notification server, the real nazar CLI
// (nazartest build: it takes the same folders from NAZAR_TEST_*), and the
// image's ssh, sshd, git and kubectl.
//
// Each test has its own home, folders, agent, helper, TPM, bus and queue
// of answers, and nothing reaches the host: container.Require fails the
// run anywhere but the image.
package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/peertrust"
	"github.com/atas/nazar/core/platform/linux/polkit"
	"github.com/atas/nazar/core/platform/linux/procfs"
	"github.com/atas/nazar/internal/linuxtest/answers"
	"github.com/atas/nazar/internal/linuxtest/container"
	"github.com/atas/nazar/internal/linuxtest/dbustest"
	"github.com/atas/nazar/internal/linuxtest/fakelogind"
	"github.com/atas/nazar/internal/linuxtest/fakenotify"
	"github.com/atas/nazar/internal/linuxtest/polkitagent"
	"github.com/atas/nazar/internal/linuxtest/pty"
	"github.com/atas/nazar/internal/linuxtest/swtpm"
	"github.com/atas/nazar/internal/testutil"
	"github.com/atas/nazar/loaders"
)

// The system user the agent runs as.
const agentUser = "nazar"

// The programs under test and the image's, by absolute path.
const (
	sshPath     = "/usr/bin/ssh"
	sshAddPath  = "/usr/bin/ssh-add"
	gitPath     = "/usr/bin/git"
	kubectlPath = "/usr/local/bin/kubectl"
	sudoPath    = "/usr/bin/sudo"
	// The image's two root-owned scripts, the only things sudo lets the
	// test user run: the launcher that starts a program as the nazar user
	// with CAP_SYS_PTRACE alone, and the one that makes a test's folders.
	asAgentPath = "/usr/local/bin/nazar-test-as-agent"
	worldPath   = "/usr/local/bin/nazar-test-world"
	// worldBase is where nazar-test-world makes them.
	worldBase = "/var/lib/nazar-test"
	// policyFile is nazar's polkit action as installed in the image.
	policyFile = "/usr/share/polkit-1/actions/dev.nazar.authenticate.policy"
)

// envReexec marks the test program's second run, from the copy the nazar
// user can reach (testMain).
const envReexec = "NAZAR_E2E_REEXEC"

// termAppID is the desktop app id of the test's terminal app (installTerminalApp).
const termAppID = "dev.nazar.E2ETerm"

// bin holds what an install would put in /usr/lib/nazar, built once in
// TestMain: nazar, nazar-agent, the loaders and the install record, and
// beside them nazar-sign-git and git-credential-nazar (links to nazar),
// fakedialog and peerprobe. nazar-test-world copies the first four into
// each test's root-owned lib folder.
var bin string

// agentUID is the uid of the nazar user.
var agentUID int

func TestMain(m *testing.M) {
	if err := container.Check(); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
	os.Exit(testMain(m))
}

func testMain(m *testing.M) int {
	fail := func(err error) int {
		fmt.Println(err)
		return 1
	}
	if err := lookupAgentUser(); err != nil {
		return fail(err)
	}
	dir, err := os.MkdirTemp("/tmp", "nzbin")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(dir)
	// The nazar user runs peerprobe from here.
	if err := os.Chmod(dir, 0o755); err != nil {
		return fail(err)
	}
	if os.Getenv(envReexec) == "" {
		code, err := reexecFromReachable(dir)
		if err != nil {
			return fail(err)
		}
		return code
	}
	if err := buildInstall(filepath.Join(dir, "bin")); err != nil {
		return fail(err)
	}
	code, err := withRealOwner(func() int { return container.Require(m) })
	if err != nil {
		return fail(err)
	}
	return code
}

// lookupAgentUser sets agentUID, the uid of the image's nazar user.
func lookupAgentUser() error {
	u, err := user.Lookup(agentUser)
	if err != nil {
		return fmt.Errorf("the image has no nazar user: %v", err)
	}
	if agentUID, err = strconv.Atoi(u.Uid); err != nil || agentUID == 0 || agentUID == os.Getuid() {
		return fmt.Errorf("the nazar user's uid: %s %v", u.Uid, err)
	}
	return nil
}

// reexecFromReachable runs this test program again from a copy in dir and
// returns its exit code. go test builds the test program in a folder only
// the test user can enter. The agent, another user, gives a program an
// identity only when it can reach its file by path (design 15.5), and
// some tests here are the program that runs nazar. So the test program
// runs again from a copy the nazar user can reach, as a user's own
// program would be after `setfacl -m u:nazar:x` on its folder.
func reexecFromReachable(dir string) (int, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, err
	}
	body, err := os.ReadFile(self)
	if err != nil {
		return 0, err
	}
	again := filepath.Join(dir, "e2e.test")
	if err := os.WriteFile(again, body, 0o755); err != nil {
		return 0, err
	}
	cmd := exec.Command(again, os.Args[1:]...)
	cmd.Env = append(os.Environ(), envReexec+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return testutil.ExitCode(cmd.Run())
}

// buildInstall makes dir and builds into it what an install would put in
// /usr/lib/nazar, and the test's own programs beside it; bin is dir from
// then on.
func buildInstall(dir string) error {
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	if err := testutil.BuildBinaries(testutil.RepoRoot(), dir,
		testutil.Binary{Name: "nazar", Pkg: "./cmd/nazar", Tags: "nazartest"},
		testutil.Binary{Name: "nazar-agent", Pkg: "./cmd/nazar-agent", Tags: "nazartest"},
		testutil.Binary{Name: "fakedialog", Pkg: "./internal/linuxtest/fakedialog"},
		testutil.Binary{Name: "peerprobe", Pkg: "./internal/linuxtest/peerprobe"}); err != nil {
		return err
	}
	// The links nazar install makes: git's signing program and its
	// credential helper, both the CLI under another name.
	for _, link := range []string{"nazar-sign-git", "git-credential-nazar"} {
		if err := os.Symlink(filepath.Join(dir, "nazar"), filepath.Join(dir, link)); err != nil {
			return err
		}
	}
	if err := finishInstall(dir); err != nil {
		return err
	}
	bin = dir
	return nil
}

// withRealOwner runs the suite with the action's real owner, the nazar
// user alone, and returns its exit code. The image starts with the test
// user as an owner too, for the platform tests, and gets that back
// afterwards.
func withRealOwner(suite func() int) (int, error) {
	if out, err := exec.Command(sudoPath, "-n", worldPath, "policy", "nazar").CombinedOutput(); err != nil {
		return 0, fmt.Errorf("policy: %v\n%s", err, out)
	}
	defer exec.Command(sudoPath, "-n", worldPath, "policy", "both").Run()
	if err := waitForOwners("unix-user:" + agentUser); err != nil {
		return 0, err
	}
	return suite(), nil
}

// finishInstall writes into dir the loaders (dir/loaders) and the install
// record for dir/nazar and dir/nazar-agent, as the system install writes
// them.
func finishInstall(dir string) error {
	if err := loaders.Install(filepath.Join(dir, "loaders")); err != nil {
		return err
	}
	rec := peertrust.Record{AgentUID: agentUID}
	for _, b := range []struct {
		path string
		bin  *peertrust.Binary
	}{{filepath.Join(dir, "nazar"), &rec.CLI}, {filepath.Join(dir, "nazar-agent"), &rec.Agent}} {
		sum, err := peertrust.HashFile(b.path)
		if err != nil {
			return err
		}
		*b.bin = peertrust.Binary{Path: filepath.Join(layout.SystemLib, filepath.Base(b.path)), SHA256: sum}
	}
	return peertrust.Write(dir, rec)
}

// actionOwners asks polkitd who owns nazar's action.
func actionOwners() (string, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return "", err
	}
	defer conn.Close()
	a, err := polkitagent.FindAction(conn, polkit.ActionID)
	if err != nil {
		return "", err
	}
	return a.Annotations[polkit.OwnerAnnotation], nil
}

// waitForOwners waits until polkitd has read the action with these owners.
func waitForOwners(want string) error {
	var got string
	var err error
	if testutil.Poll(30*time.Second, 50*time.Millisecond, func() bool {
		got, err = actionOwners()
		return err == nil && got == want
	}) {
		return nil
	}
	return fmt.Errorf("polkitd says the action's owners are %q (%v), want %q", got, err, want)
}

// world is one test's nazar: a home, the agent's folders, the agent as the
// nazar user on its own TPM and bus, the session helper and the scripted
// user.
type world struct {
	t         *testing.T
	home      string
	name      string        // the folders' name under worldBase
	sys       layout.System // the state, run and lib folders
	kh        string        // ~/.ssh/known_hosts of the test's ssh runs, which the helper hands to the agent
	dialogLog string        // fakedialog's record of every window it stood for
	q         *answers.Queue
	logind    *fakelogind.Logind
	notify    *fakenotify.Server
	pk        *polkitagent.Agent
	subject   polkit.Subject // the polkit subject the agent asks about: a process of the test user
	tpm       string         // the swtpm socket
	bus       string         // the private bus address
	agentLog  string
	helperLog string
	// helper is the session helper startHelper or spawnHelper started
	// last, and agent the agent startAgent started last.
	helper *testutil.Proc
	agent  *testutil.Proc
	// sessionPID is the process the agent asks polkit about.
	sessionPID int
	// agentEnv is what a setup function adds to the agent's environment
	// (a NAZAR_TEST_* variable of its own) before the agent starts.
	agentEnv []string
	// noHelper is set by a setup function for a world with no session
	// helper: the user is not logged in to a desktop.
	noHelper bool
}

// noHelper is a setup function for newWorld.
func noHelper(w *world) { w.noHelper = true }

// sudo runs one of the image's two root-owned scripts.
func sudo(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(sudoPath, append([]string{"-n"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("sudo %v: %v\n%s", args, err, out)
	}
	return string(out)
}

// asNazar runs a program as the nazar user, with CAP_SYS_PTRACE alone, and
// returns its output and exit code.
func asNazar(t *testing.T, args ...string) (string, int) {
	t.Helper()
	return testutil.RunCombined(t, exec.Command(sudoPath, append([]string{"-n", asAgentPath, "PATH=/usr/bin:/bin"}, args...)...), 60*time.Second)
}

// newWorld makes the home, the folders and the fakes, runs setup (anything
// that must be in place before the agent starts), then starts the agent
// and the helper and waits for both.
func newWorld(t *testing.T, setup ...func(w *world)) *world {
	t.Helper()
	w := newHome(t)
	w.installWorld()
	w.q = answers.NewQueue(t)
	w.tpm = swtpm.StartShared(t)
	w.bus = dbustest.StartShared(t)
	w.logind = fakelogind.Serve(t, w.connect(), os.Getuid())
	w.notify = fakenotify.Serve(t, w.connect())
	w.writeDialog()
	for _, f := range setup {
		f(w)
	}
	w.startSessionProcess()
	w.startAgent()
	if !w.noHelper {
		w.startHelper()
	}
	return w
}

// newHome is a world with its home, an empty known_hosts in it, and the
// names of its folders and logs. Nothing runs yet.
func newHome(t *testing.T) *world {
	t.Helper()
	// Others may pass through the home, as `setfacl -m u:nazar:x ~` lets
	// the nazar user: the agent pins the programs nazar run starts and
	// reads the test's desktop entries by path (design 15.5).
	home := testutil.OpenDir(t)
	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		t.Fatal(err)
	}
	name := "w" + hex.EncodeToString(rnd[:])
	base := filepath.Join(worldBase, name)
	w := &world{t: t, home: home, name: name,
		sys:       layout.System{State: filepath.Join(base, "state"), Run: filepath.Join(base, "run"), Lib: filepath.Join(base, "lib")},
		kh:        filepath.Join(home, ".ssh", "known_hosts"),
		dialogLog: filepath.Join(home, "dialogs.log"), agentLog: filepath.Join(home, "agent.log"), helperLog: filepath.Join(home, "helper.log")}
	if err := os.Mkdir(filepath.Dir(w.kh), 0o700); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, w.kh, "", 0o600)
	return w
}

// installWorld does what `sudo nazar install --system` does: root's lib
// folder with the programs, the loaders and the record, the user's state
// folders and the run folder. They are removed at cleanup.
func (w *world) installWorld() {
	w.t.Helper()
	sudo(w.t, worldPath, "make", w.name, bin)
	w.t.Cleanup(func() { sudo(w.t, worldPath, "rm", w.name) })
}

// writeDialog writes fakedialog as zenity: a wrapper gives it the queue's
// socket and the log, which the dialog gate's allowlist would strip from
// the environment.
func (w *world) writeDialog() {
	w.t.Helper()
	script := "#!/bin/sh\nexport NAZAR_TEST_ANSWERS='" + w.q.Socket() + "'\nexport NAZAR_TEST_DIALOG_LOG='" + w.dialogLog + "'\nexec '" + filepath.Join(bin, "fakedialog") + "' \"$@\"\n"
	testutil.WriteFile(w.t, filepath.Join(w.home, "dialog"), script, 0o700)
}

// startSessionProcess starts the polkit subject: a process of the test
// user, standing for the user's session. The agent asks polkit about it,
// and the test polkit agent, registered here, answers for it from the
// queue with the test user's password.
func (w *world) startSessionProcess() {
	t := w.t
	t.Helper()
	session := exec.Command("/bin/sleep", "86400")
	p, err := testutil.Start(session)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Stop(os.Kill, 0) })
	system, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Fatalf("system bus: %v", err)
	}
	t.Cleanup(func() { system.Close() })
	st, err := procfs.ReadStat(session.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	w.subject = polkit.ProcessSubject(session.Process.Pid, st.StartTicks, os.Getuid())
	w.pk = polkitagent.Register(t, system, w.subject, container.TestUser, container.TestPassword, w.q)
	w.sessionPID = session.Process.Pid
}

// folders are the three variables that name this world's state, run and
// lib folders for the nazartest builds of the agent, the helper and the
// CLI.
func (w *world) folders() []string {
	return []string{"NAZAR_TEST_STATE=" + w.sys.State, "NAZAR_TEST_RUN=" + w.sys.Run, "NAZAR_TEST_LIB=" + w.sys.Lib}
}

// startAgent starts the agent as the nazar user, with every outside thing
// named for it, and waits for its sockets. It ends when its stdin closes:
// the test can't signal another user's process. newWorld calls it; a test
// that stopped the agent (stopAgent) calls it again, as the agent's unit
// does after a crash.
func (w *world) startAgent() {
	t := w.t
	t.Helper()
	logf, err := os.OpenFile(w.agentLog, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{"-n", asAgentPath,
		"PATH=/usr/bin:/bin", "LANG=C.UTF-8",
		"NAZAR_TEST_HOME=" + w.home,
		"NAZAR_TEST_SWTPM=" + w.tpm,
		"NAZAR_TEST_LOGIND_BUS=" + w.bus,
		"NAZAR_TEST_POLKIT_PID=" + strconv.Itoa(w.sessionPID),
		"NAZAR_TEST_APPS=" + filepath.Join(w.home, ".local", "share"),
	}, w.folders()...)
	args = append(args, w.agentEnv...)
	agent := exec.Command(sudoPath, append(args, filepath.Join(w.sys.Lib, "nazar-agent"), strconv.Itoa(os.Getuid()))...)
	stdin, err := agent.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	agent.Stdout, agent.Stderr = logf, logf
	p, err := testutil.Start(agent)
	if err != nil {
		t.Fatal(err)
	}
	p.Stdin = stdin
	w.agent = p
	t.Cleanup(func() {
		// Not Stop: the test can't kill another user's process.
		stdin.Close()
		if !p.ExitedWithin(10 * time.Second) {
			t.Errorf("nazar-agent did not stop when its stdin closed")
			sudo(t, worldPath, "rm", w.name) // kills it
			<-p.Exited
		}
		logf.Close()
		if t.Failed() {
			t.Logf("nazar-agent log:\n%s", w.read(w.agentLog))
			t.Logf("helper log:\n%s", w.read(w.helperLog))
			t.Logf("audit log:\n%s", w.read(w.sys.AuditLog()))
			t.Logf("config.yaml:\n%s", w.read(w.sys.ConfigFile()))
		}
	})
	w.waitFor("the agent's sockets", func() bool {
		if p.Gone() {
			t.Fatalf("nazar-agent exited: %v\n%s", agent.ProcessState, w.read(w.agentLog))
		}
		for _, p := range []string{w.sys.ControlSocket(), w.sys.AgentSocket(), w.sys.SessionSocket()} {
			if _, err := os.Stat(p); err != nil {
				return false
			}
		}
		return true
	})
}

// stopAgent ends the agent and waits until it is gone. Every link to it is
// lost, as when it crashes.
func (w *world) stopAgent() {
	w.t.Helper()
	w.agent.Stdin.Close()
	if !w.agent.ExitedWithin(10 * time.Second) {
		w.t.Fatal("nazar-agent did not stop when its stdin closed")
	}
}

// startHelper starts the session helper as the test user, as the user unit
// nazar-session.service does at desktop login, and waits until the agent
// has taken it.
func (w *world) startHelper() {
	w.t.Helper()
	before := w.helperConnections()
	w.spawnHelper()
	w.waitForHelper(before)
}

// waitForHelper waits until the agent has taken the helper: until it has
// taken more helpers than before.
func (w *world) waitForHelper(before int) {
	w.t.Helper()
	h := w.helper
	w.waitFor("the agent to take the session helper", func() bool {
		if h.Gone() {
			w.t.Fatalf("the session helper exited: %v\n%s", h.Cmd.ProcessState, w.read(w.helperLog))
		}
		return w.helperConnections() > before
	})
}

// helperConnections is how many times the agent has taken a helper.
func (w *world) helperConnections() int {
	return strings.Count(w.read(w.agentLog), "session: a helper connected")
}

// spawnHelper starts the session helper and does not wait for the agent
// to take it.
func (w *world) spawnHelper() {
	w.t.Helper()
	logf, err := os.OpenFile(w.helperLog, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		w.t.Fatal(err)
	}
	h := exec.Command(filepath.Join(bin, "nazar-agent"), "session")
	h.Env = append([]string{
		"HOME=" + w.home, "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "DISPLAY=:0",
		"NAZAR_TEST_HOME=" + w.home,
		"NAZAR_TEST_SESSION_BUS=" + w.bus,
		"NAZAR_TEST_DIALOG=" + filepath.Join(w.home, "dialog"),
	}, w.folders()...)
	h.Stdout, h.Stderr = logf, logf
	p, err := testutil.Start(h)
	if err != nil {
		w.t.Fatal(err)
	}
	w.helper = p
	w.t.Cleanup(func() {
		p.Stop(os.Kill, 0)
		logf.Close()
	})
}

// connect opens one connection to the private bus, closed at cleanup.
func (w *world) connect() *dbus.Conn {
	w.t.Helper()
	return dbustest.Connect(w.t, w.bus)
}

func (w *world) read(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func (w *world) waitFor(what string, cond func() bool) {
	w.t.Helper()
	if !testutil.Poll(30*time.Second, 50*time.Millisecond, cond) {
		w.t.Fatalf("timed out waiting for %s\nnazar-agent log:\n%s", what, w.read(w.agentLog))
	}
}

// env is the environment of every program the test runs as the user: the
// test home, the folders of this world's agent (the nazartest CLI finds
// its sockets, config and record there, where a release CLI goes to
// /run/nazar, /var/lib/nazar and /usr/lib/nazar), no SSH_AUTH_SOCK, git
// without the user's config and the world's kubeconfig. No
// NAZAR_TEST_PEER: the CLI checks the agent as shipped.
func (w *world) env(extra ...string) []string {
	base := append([]string{"HOME=" + w.home, "PATH=/usr/bin:/bin:/usr/local/bin", "LC_ALL=C",
		"KUBECONFIG=" + filepath.Join(w.home, "kubeconfig"),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}, w.folders()...)
	return append(base, extra...)
}

// run runs name args with the world's environment and stdin, bounded, and
// returns stdout+stderr and the exit code. An empty stdin means nothing
// can prompt.
func (w *world) run(stdin string, extra []string, name string, args ...string) (string, int) {
	w.t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = w.env(extra...)
	cmd.Stdin = strings.NewReader(stdin)
	return testutil.RunCombined(w.t, cmd, 60*time.Second)
}

// nazar runs the CLI.
func (w *world) nazar(args ...string) (string, int) {
	w.t.Helper()
	return w.run("", nil, filepath.Join(bin, "nazar"), args...)
}

// createKey makes key name through the CLI, the login gate allowed, and
// returns its .pub path. The CLI's chain has no desktop app, so the entry
// the agent writes is the key's own gate block alone.
func (w *world) createKey(name string, flags ...string) string {
	w.t.Helper()
	w.q.Push(true)
	out, code := w.nazar(append([]string{"ssh-key", "create", name}, flags...)...)
	if code != 0 {
		w.t.Fatalf("ssh-key create %s: exit %d\n%s", name, code, out)
	}
	pub := filepath.Join(w.sys.KeysDir(), name+".pub")
	if _, err := os.Stat(pub); err != nil {
		w.t.Fatalf("no public key file after create: %v\n%s", err, out)
	}
	return pub
}

// configCheck is `nazar --json config check`.
func (w *world) configCheck() control.ConfigCheck {
	w.t.Helper()
	out, code := w.nazar("--json", "config", "check")
	var c control.ConfigCheck
	if err := json.Unmarshal([]byte(out), &c); err != nil && code == 0 {
		w.t.Fatalf("config check: %v\n%s", err, out)
	}
	return c
}

// editConfig is `nazar config edit` at a terminal, with an editor that
// replaces the file's content with body: the one way a person changes
// config.yaml by hand, since the file is the agent's to write (design
// 15.6). It returns the command's output and exit code.
func (w *world) editConfig(body string) (string, int) {
	w.t.Helper()
	src := filepath.Join(w.home, "edit-body.yaml")
	testutil.WriteFile(w.t, src, body, 0o600)
	ptmx, pts := pty.Open(w.t)
	defer pts.Close()
	defer ptmx.Close()
	cmd := exec.Command(filepath.Join(bin, "nazar"), "config", "edit")
	// The editor is run by the shell with the copy as its argument.
	cmd.Env = w.env("EDITOR=cp "+shellQuote([]string{src}), "XDG_RUNTIME_DIR="+w.home)
	cmd.Stdin = pts
	return testutil.RunCombined(w.t, cmd, 60*time.Second)
}

// approveConfig makes body the config with `nazar config edit` and waits
// until the agent enforces it: the edit stages the change, the daemon asks
// on the login gate, and the test polkit agent allows it.
func (w *world) approveConfig(body string) {
	w.t.Helper()
	before := w.configCheck().ActiveHash
	w.q.Push(true)
	if out, code := w.editConfig(body); code != control.ExitOK && code != control.ExitStaged {
		w.t.Fatalf("nazar config edit: exit %d\n%s", code, out)
	}
	if got := w.read(w.sys.ConfigFile()); got != body {
		w.t.Fatalf("config.yaml after the edit:\n%s\nwant:\n%s", got, body)
	}
	w.waitFor("the config in force", func() bool {
		c := w.configCheck()
		if !c.Valid && len(c.Problems) > 0 {
			w.t.Fatalf("config.yaml is not valid: %+v", c.Problems)
		}
		return c.Valid && c.Staged == nil && c.ActiveHash != "" && c.ActiveHash != before
	})
}

// keyConfig is a config with one rule for key name, whose apps are the
// programs at the given paths (each defined under apps: by its base name,
// as config.yaml wants).
func keyConfig(name, gate, scope string, paths ...string) string {
	var apps, names []string
	for _, p := range paths {
		n := strings.ReplaceAll(filepath.Base(p), "-", "")
		apps = append(apps, "  "+n+": {path: "+p+"}\n")
		names = append(names, n)
	}
	return "apiVersion: nazar/v1\nkind: Config\napps:\n" + strings.Join(apps, "") +
		"ssh_agent:\n  keys:\n    " + name + ":\n      rules:\n        - apps: [" + strings.Join(names, ", ") + "]\n          gate: " + gate + "\n          scope: " + scope + "\n"
}

// dialogs is how many windows fakedialog has stood for so far.
func (w *world) dialogs() int {
	return strings.Count(w.read(w.dialogLog), "\n")
}

// log is `nazar log --since 1m` with the given filters.
func (w *world) log(filters ...string) string {
	w.t.Helper()
	out, code := w.nazar(append([]string{"log", "--since", "1m"}, filters...)...)
	if code != 0 {
		w.t.Fatalf("nazar log: exit %d\n%s", code, out)
	}
	return out
}

// sshd is a user-level sshd on 127.0.0.1 that trusts one key.
type sshd = testutil.SSHD

func (w *world) startSSHD(pubFile string) *sshd {
	w.t.Helper()
	return testutil.StartSSHD(w.t, filepath.Join(w.home, "sshd"), pubFile, w.kh, false)
}

// sshArgs are the ssh arguments for logging in to s with only the nazar
// key through this agent: -F /dev/null, the world's known_hosts, never
// interactive, and stdin from /dev/null (-n), so an ssh run from a shell
// that reads its commands from a pipe does not eat the shell's next line.
func (w *world) sshArgs(s *sshd, pubFile string) []string {
	return append(testutil.SSHArgs(s.Port, pubFile, w.sys.AgentSocket(), w.kh), "-n", testutil.CurrentUser(w.t)+"@127.0.0.1")
}

// ssh runs /usr/bin/ssh against s and returns the output and exit code.
func (w *world) ssh(s *sshd, pubFile, command string) (string, int) {
	w.t.Helper()
	return w.run("", nil, sshPath, append(w.sshArgs(s, pubFile), command)...)
}

// wantLogin fails the test unless an ssh login to s with the key works.
func (w *world) wantLogin(s *sshd, pub string) {
	w.t.Helper()
	testutil.WantLogin(w.t, func(command string) (string, int) { return w.ssh(s, pub, command) }, func() string { return w.log() })
}

// wantRefused fails the test if an ssh login to s with the key works.
func (w *world) wantRefused(s *sshd, pub string) {
	w.t.Helper()
	testutil.WantRefused(w.t, func(command string) (string, int) { return w.ssh(s, pub, command) }, func() string { return w.log() })
}

// wantDialogs fails the test unless fakedialog has stood for n windows so
// far.
func (w *world) wantDialogs(n int) {
	w.t.Helper()
	if got := w.dialogs(); got != n {
		w.t.Fatalf("%d dialogs shown, want %d\n%s", got, n, w.read(w.dialogLog))
	}
}

// loginPrompts is how many login prompts polkit has raised so far.
func (w *world) loginPrompts() int { return len(w.pk.Messages()) }

// wantLoginPrompts fails the test unless n login prompts were raised since
// the count was since.
func (w *world) wantLoginPrompts(since, n int) {
	w.t.Helper()
	if msgs := w.pk.Messages()[since:]; len(msgs) != n {
		w.t.Fatalf("%d login prompts, want %d:\n%s", len(msgs), n, strings.Join(msgs, "\n---\n"))
	}
}

// wantNoPrompt takes back the answer the test queued before a request that
// must be refused before any prompt, and fails the test if a prompt took
// it. what names the request.
func (w *world) wantNoPrompt(what string) {
	w.t.Helper()
	if allow, ok := w.q.Pop(0); !ok || !allow {
		w.t.Fatalf("%s consumed the queued answer: a prompt was shown", what)
	}
}

// addSecret stores value as the secret name through the CLI, from stdin,
// the login gate allowed.
func (w *world) addSecret(name, value string) {
	w.t.Helper()
	w.q.Push(true)
	if out, code := w.run(value, nil, filepath.Join(bin, "nazar"), "secret", "add", name); code != 0 {
		w.t.Fatalf("secret add %s: exit %d\n%s", name, code, out)
	}
}

// wantLog fails the test unless `nazar log` with the given filters shows
// every part.
func (w *world) wantLog(filters []string, parts ...string) {
	w.t.Helper()
	out := w.log(filters...)
	for _, p := range parts {
		if !strings.Contains(out, p) {
			w.t.Fatalf("nazar log %v does not show %q:\n%s\nall:\n%s", filters, p, out, w.log())
		}
	}
}
