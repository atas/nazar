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
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/k8s/k8stest"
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
	"github.com/atas/nazar/internal/linuxtest/swtpm"
	"github.com/atas/nazar/loaders"
)

// The image's test user (test/linux/Dockerfile), whose password the test
// polkit agent gives PAM on an allow, and the system user the agent runs as.
const (
	testUser     = "nazartest"
	testPassword = "nazar-test-password"
	agentUser    = "nazar"
)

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
	fail := func(args ...any) int {
		fmt.Println(args...)
		return 1
	}
	u, err := user.Lookup(agentUser)
	if err != nil {
		return fail("the image has no nazar user:", err)
	}
	if agentUID, err = strconv.Atoi(u.Uid); err != nil || agentUID == 0 || agentUID == os.Getuid() {
		return fail("the nazar user's uid:", u.Uid, err)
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
	// go test builds this test program in a folder only the test user can
	// enter. The agent, another user, gives a program an identity only
	// when it can reach its file by path (design 15.5), and some tests
	// here are the program that runs nazar. So the test program runs
	// again from a copy the nazar user can reach, as a user's own program
	// would be after `setfacl -m u:nazar:x` on its folder.
	if os.Getenv(envReexec) == "" {
		self, err := os.Executable()
		if err != nil {
			return fail(err)
		}
		body, err := os.ReadFile(self)
		if err != nil {
			return fail(err)
		}
		again := filepath.Join(dir, "e2e.test")
		if err := os.WriteFile(again, body, 0o755); err != nil {
			return fail(err)
		}
		cmd := exec.Command(again, os.Args[1:]...)
		cmd.Env = append(os.Environ(), envReexec+"=1")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		err = cmd.Run()
		var ee *exec.ExitError
		switch {
		case errors.As(err, &ee):
			return ee.ExitCode()
		case err != nil:
			return fail(err)
		}
		return 0
	}
	dir = filepath.Join(dir, "bin")
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fail(err)
	}
	_, here, _, _ := runtime.Caller(0)
	repo := filepath.Join(filepath.Dir(here), "..", "..", "..")
	for _, b := range [][3]string{
		{"nazar", "./cmd/nazar", "nazartest"},
		{"nazar-agent", "./cmd/nazar-agent", "nazartest"},
		{"fakedialog", "./internal/linuxtest/fakedialog", ""},
		{"peerprobe", "./internal/linuxtest/peerprobe", ""},
	} {
		args := []string{"build", "-o", filepath.Join(dir, b[0])}
		if b[2] != "" {
			args = append(args, "-tags", b[2])
		}
		cmd := exec.Command("go", append(args, b[1])...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			return fail(fmt.Sprintf("build %s: %v\n%s", b[0], err, out))
		}
	}
	// The links nazar install makes: git's signing program and its
	// credential helper, both the CLI under another name.
	for _, link := range []string{"nazar-sign-git", "git-credential-nazar"} {
		if err := os.Symlink(filepath.Join(dir, "nazar"), filepath.Join(dir, link)); err != nil {
			return fail(err)
		}
	}
	// The loaders and the record, as the system install writes them.
	if err := loaders.Install(filepath.Join(dir, "loaders")); err != nil {
		return fail(err)
	}
	if err := writeRecord(dir, filepath.Join(dir, "nazar"), filepath.Join(dir, "nazar-agent")); err != nil {
		return fail(err)
	}
	bin = dir

	// The suite runs with the action's real owner, the nazar user alone.
	// The image starts with the test user as an owner too, for the
	// platform tests, and gets that back afterwards.
	if out, err := exec.Command(sudoPath, "-n", worldPath, "policy", "nazar").CombinedOutput(); err != nil {
		return fail(fmt.Sprintf("policy: %v\n%s", err, out))
	}
	defer exec.Command(sudoPath, "-n", worldPath, "policy", "both").Run()
	if err := waitForOwners("unix-user:" + agentUser); err != nil {
		return fail(err)
	}
	return container.Require(m)
}

// writeRecord writes the install record for the programs at cli and agent
// into dir.
func writeRecord(dir, cli, agent string) error {
	rec := peertrust.Record{AgentUID: agentUID}
	for _, b := range []struct {
		path string
		bin  *peertrust.Binary
	}{{cli, &rec.CLI}, {agent, &rec.Agent}} {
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
	var actions []struct {
		ID, Description, Message, Vendor, VendorURL, Icon string
		ImplicitAny, ImplicitInactive, ImplicitActive     uint32
		Annotations                                       map[string]string
	}
	obj := conn.Object("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority")
	if err := obj.Call("org.freedesktop.PolicyKit1.Authority.EnumerateActions", 0, "").Store(&actions); err != nil {
		return "", err
	}
	for _, a := range actions {
		if a.ID == polkit.ActionID {
			return a.Annotations[polkit.OwnerAnnotation], nil
		}
	}
	return "", errors.New("polkitd does not know " + polkit.ActionID)
}

// waitForOwners waits until polkitd has read the action with these owners.
func waitForOwners(want string) error {
	var got string
	var err error
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if got, err = actionOwners(); err == nil && got == want {
			return nil
		}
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
	helper    *exec.Cmd
	helperLog string
	// helperDone closes when the helper of the last startHelper or
	// spawnHelper has exited.
	helperDone chan struct{}
	// sessionPID is the process the agent asks polkit about; agentStdin
	// and agentExited are of the agent startAgent started last.
	sessionPID  int
	agentStdin  io.Closer
	agentExited chan struct{}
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
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, sudoPath, append([]string{"-n", asAgentPath, "PATH=/usr/bin:/bin"}, args...)...).CombinedOutput()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return string(out), ee.ExitCode()
	case err != nil:
		t.Fatalf("as nazar %v: %v\n%s", args, err, out)
	}
	return string(out), 0
}

// newWorld makes the home, the folders and the fakes, runs setup (anything
// that must be in place before the agent starts), then starts the agent
// and the helper and waits for both.
func newWorld(t *testing.T, setup ...func(w *world)) *world {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "nze") // short: sun_path is 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	if home, err = filepath.EvalSymlinks(home); err != nil {
		t.Fatal(err)
	}
	// Others may pass through the home, as `setfacl -m u:nazar:x ~` lets
	// the nazar user: the agent pins the programs nazar run starts and
	// reads the test's desktop entries by path (design 15.5).
	if err := os.Chmod(home, 0o755); err != nil {
		t.Fatal(err)
	}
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
	if err := os.WriteFile(w.kh, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// What `sudo nazar install --system` does: root's lib folder with the
	// programs, the loaders and the record, the user's state folders and
	// the run folder.
	sudo(t, worldPath, "make", name, bin)
	t.Cleanup(func() { sudo(t, worldPath, "rm", name) })

	w.q = answers.NewQueue(t)
	w.tpm = swtpm.StartShared(t)
	w.bus = dbustest.StartShared(t)
	uid := os.Getuid()
	w.logind = fakelogind.Serve(t, w.connect(), uid)
	w.notify = fakenotify.Serve(t, w.connect())

	// fakedialog as zenity: a wrapper gives it the queue's socket and the
	// log, which the dialog gate's allowlist would strip from the environment.
	dialog := filepath.Join(home, "dialog")
	script := "#!/bin/sh\nexport NAZAR_TEST_ANSWERS='" + w.q.Socket() + "'\nexport NAZAR_TEST_DIALOG_LOG='" + w.dialogLog + "'\nexec '" + filepath.Join(bin, "fakedialog") + "' \"$@\"\n"
	if err := os.WriteFile(dialog, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	for _, f := range setup {
		f(w)
	}

	// The polkit subject: a process of the test user, standing for the
	// user's session. The agent asks polkit about it, and the test polkit
	// agent answers for it from the queue with the test user's password.
	session := exec.Command("/bin/sleep", "86400")
	if err := session.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Process.Kill(); session.Wait() })
	system, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Fatalf("system bus: %v", err)
	}
	t.Cleanup(func() { system.Close() })
	st, err := procfs.ReadStat(session.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	w.subject = polkit.ProcessSubject(session.Process.Pid, st.StartTicks, uid)
	w.pk = polkitagent.Register(t, system, w.subject, testUser, testPassword, w.q)

	w.sessionPID = session.Process.Pid
	w.startAgent()
	if !w.noHelper {
		w.startHelper()
	}
	return w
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
	agent := exec.Command(sudoPath, append(append([]string{"-n", asAgentPath,
		"PATH=/usr/bin:/bin", "LANG=C.UTF-8",
		"NAZAR_TEST_HOME=" + w.home,
		"NAZAR_TEST_STATE=" + w.sys.State, "NAZAR_TEST_RUN=" + w.sys.Run, "NAZAR_TEST_LIB=" + w.sys.Lib,
		"NAZAR_TEST_SWTPM=" + w.tpm,
		"NAZAR_TEST_LOGIND_BUS=" + w.bus,
		"NAZAR_TEST_POLKIT_PID=" + strconv.Itoa(w.sessionPID),
		"NAZAR_TEST_APPS=" + filepath.Join(w.home, ".local", "share"),
	}, w.agentEnv...), filepath.Join(w.sys.Lib, "nazar-agent"), strconv.Itoa(os.Getuid()))...)
	stdin, err := agent.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	agent.Stdout, agent.Stderr = logf, logf
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { agent.Wait(); close(exited) }()
	w.agentStdin, w.agentExited = stdin, exited
	t.Cleanup(func() {
		stdin.Close()
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			t.Errorf("nazar-agent did not stop when its stdin closed")
			sudo(t, worldPath, "rm", w.name) // kills it
			<-exited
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
		select {
		case <-exited:
			t.Fatalf("nazar-agent exited: %v\n%s", agent.ProcessState, w.read(w.agentLog))
		default:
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
	w.agentStdin.Close()
	select {
	case <-w.agentExited:
	case <-time.After(10 * time.Second):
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
	h, done := w.helper, w.helperDone
	w.waitFor("the session helper", func() bool {
		select {
		case <-done:
			w.t.Fatalf("the session helper exited: %v\n%s", h.ProcessState, w.read(w.helperLog))
		default:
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
	h.Env = []string{
		"HOME=" + w.home, "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "DISPLAY=:0",
		"NAZAR_TEST_HOME=" + w.home,
		"NAZAR_TEST_STATE=" + w.sys.State, "NAZAR_TEST_RUN=" + w.sys.Run, "NAZAR_TEST_LIB=" + w.sys.Lib,
		"NAZAR_TEST_SESSION_BUS=" + w.bus,
		"NAZAR_TEST_DIALOG=" + filepath.Join(w.home, "dialog"),
	}
	h.Stdout, h.Stderr = logf, logf
	if err := h.Start(); err != nil {
		w.t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { h.Wait(); close(done) }()
	w.helper, w.helperDone = h, done
	w.t.Cleanup(func() {
		h.Process.Kill()
		<-done
		logf.Close()
	})
}

// connect opens one connection to the private bus, closed at cleanup.
func (w *world) connect() *dbus.Conn {
	w.t.Helper()
	conn, err := dbus.Connect(w.bus)
	if err != nil {
		w.t.Fatalf("connect %s: %v", w.bus, err)
	}
	w.t.Cleanup(func() { conn.Close() })
	return conn
}

func (w *world) read(path string) string {
	b, _ := os.ReadFile(path)
	return string(b)
}

func (w *world) waitFor(what string, cond func() bool) {
	w.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			w.t.Fatalf("timed out waiting for %s\nnazar-agent log:\n%s", what, w.read(w.agentLog))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// env is the environment of every program the test runs as the user: the
// test home, the folders of this world's agent (the nazartest CLI finds
// its sockets, config and record there, where a release CLI goes to
// /run/nazar, /var/lib/nazar and /usr/lib/nazar), no SSH_AUTH_SOCK, git
// without the user's config and the world's kubeconfig. No
// NAZAR_TEST_PEER: the CLI checks the agent as shipped.
func (w *world) env(extra ...string) []string {
	return append([]string{"HOME=" + w.home, "PATH=/usr/bin:/bin:/usr/local/bin", "LC_ALL=C",
		"NAZAR_TEST_STATE=" + w.sys.State, "NAZAR_TEST_RUN=" + w.sys.Run, "NAZAR_TEST_LIB=" + w.sys.Lib,
		"KUBECONFIG=" + filepath.Join(w.home, "kubeconfig"),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}, extra...)
}

// run runs name args with the world's environment and stdin, bounded, and
// returns stdout+stderr and the exit code. An empty stdin means nothing
// can prompt.
func (w *world) run(stdin string, extra []string, name string, args ...string) (string, int) {
	w.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = w.env(extra...)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if ctx.Err() != nil {
		w.t.Fatalf("%s %v hung: %s", name, args, out.String())
	}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return out.String(), ee.ExitCode()
	case err != nil:
		w.t.Fatal(err)
	}
	return out.String(), 0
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

// pty is a terminal for one command: the test holds the master, the
// command gets the other end as its stdin.
type pty struct {
	master, slave *os.File
}

func openPTY(t *testing.T) *pty {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ptmx.Close() })
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pts.Close() })
	return &pty{master: ptmx, slave: pts}
}

// editConfig is `nazar config edit` at a terminal, with an editor that
// replaces the file's content with body: the one way a person changes
// config.yaml by hand, since the file is the agent's to write (design
// 15.6). It returns the command's output and exit code.
func (w *world) editConfig(body string) (string, int) {
	w.t.Helper()
	src := filepath.Join(w.home, "edit-body.yaml")
	if err := os.WriteFile(src, []byte(body), 0o600); err != nil {
		w.t.Fatal(err)
	}
	p := openPTY(w.t)
	defer p.slave.Close()
	defer p.master.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(bin, "nazar"), "config", "edit")
	// The editor is run by the shell with the copy as its argument.
	cmd.Env = w.env("EDITOR=cp "+shellQuote([]string{src}), "XDG_RUNTIME_DIR="+w.home)
	cmd.Stdin = p.slave
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if ctx.Err() != nil {
		w.t.Fatalf("nazar config edit hung: %s", out.String())
	}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return out.String(), ee.ExitCode()
	case err != nil:
		w.t.Fatal(err)
	}
	return out.String(), 0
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
type sshd struct {
	port    int
	hostPub string
}

func (w *world) startSSHD(pubFile string) *sshd {
	w.t.Helper()
	d := filepath.Join(w.home, "sshd")
	if err := os.MkdirAll(d, 0o700); err != nil {
		w.t.Fatal(err)
	}
	hostKey := filepath.Join(d, "host_ed25519")
	if out, err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		w.t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	pub, err := os.ReadFile(pubFile)
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "authorized_keys"), pub, 0o600); err != nil {
		w.t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		w.t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nMaxStartups 100\n",
		port, hostKey, filepath.Join(d, "authorized_keys"), filepath.Join(d, "sshd.pid"))
	if err := os.WriteFile(filepath.Join(d, "sshd_config"), []byte(cfg), 0o600); err != nil {
		w.t.Fatal(err)
	}
	cmd := exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", filepath.Join(d, "sshd_config"))
	logf, err := os.Create(filepath.Join(d, "sshd.log"))
	if err != nil {
		w.t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		logf.Close()
		if w.t.Failed() {
			w.t.Logf("sshd log:\n%s", w.read(filepath.Join(d, "sshd.log")))
		}
	})
	w.waitFor("sshd", func() bool {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	hostPub, err := os.ReadFile(hostKey + ".pub")
	if err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(w.kh, []byte(fmt.Sprintf("[127.0.0.1]:%d %s", port, hostPub)), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return &sshd{port: port, hostPub: hostKey + ".pub"}
}

// sshArgs are the ssh arguments for logging in to s with only the nazar
// key through this agent: -F /dev/null, the world's known_hosts, never
// interactive, and stdin from /dev/null (-n), so an ssh run from a shell
// that reads its commands from a pipe does not eat the shell's next line.
func (w *world) sshArgs(s *sshd, pubFile string) []string {
	return []string{"-F", "/dev/null", "-T", "-n",
		"-o", "IdentityAgent=" + w.sys.AgentSocket(), "-o", "IdentitiesOnly=yes", "-i", pubFile,
		"-o", "UserKnownHostsFile=" + w.kh, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes",
		"-o", "BatchMode=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=10",
		"-p", fmt.Sprint(s.port), currentUser(w.t) + "@127.0.0.1"}
}

// ssh runs /usr/bin/ssh against s and returns the output and exit code.
func (w *world) ssh(s *sshd, pubFile, command string) (string, int) {
	w.t.Helper()
	return w.run("", nil, sshPath, append(w.sshArgs(s, pubFile), command)...)
}

func currentUser(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

// TestSSHKeyCreateAndUse: a key is made in the TPM behind the login gate,
// listed to ssh-add once a rule allows it, and used by ssh behind the
// dialog gate: an allow logs in, a deny does not, and the log shows it.
func TestSSHKeyCreateAndUse(t *testing.T) {
	w := newWorld(t)
	pub := w.createKey("github")
	w.approveConfig(keyConfig("github", "dialog", "use", sshPath, sshAddPath))

	pubLine, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	blob := strings.Fields(string(pubLine))[1]
	out, code := w.run("", []string{"SSH_AUTH_SOCK=" + w.sys.AgentSocket()}, sshAddPath, "-L")
	if code != 0 || !strings.Contains(out, blob) {
		t.Fatalf("ssh-add -L: exit %d\n%s\nwant the key %s", code, out, blob)
	}

	s := w.startSSHD(pub)
	w.q.Push(true)
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code != 0 || !strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh after an allow: exit %d\n%s", code, out)
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown, want 1", n)
	}
	w.q.Push(false)
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code == 0 || strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh after a deny logged in: exit %d\n%s", code, out)
	}
	if n := w.dialogs(); n != 2 {
		t.Fatalf("%d dialogs shown, want 2", n)
	}
	denied := w.log("--decision", "denied")
	if !strings.Contains(denied, "decision=denied") || !strings.Contains(denied, "target=ssh:github") {
		t.Fatalf("nazar log --decision denied does not show the denial:\n%s\nall:\n%s", denied, w.log())
	}
	if all := w.log(); !strings.Contains(all, "decision=approved") || !strings.Contains(all, "ssh(") {
		t.Fatalf("nazar log does not show the approved login with its chain:\n%s", all)
	}
}

// TestGitSigning: a commit signed through nazar-sign-git, the key's rule
// naming git, verifies with git itself.
func TestGitSigning(t *testing.T) {
	w := newWorld(t)
	pub := w.createKey("gitsign")
	w.approveConfig(keyConfig("gitsign", "dialog", "use", gitPath))
	repo := filepath.Join(w.home, "repo")
	if out, code := w.run("", nil, gitPath, "init", "-q", repo); code != 0 {
		t.Fatalf("git init: %d %s", code, out)
	}
	git := func(args ...string) (string, int) {
		t.Helper()
		base := []string{"-C", repo,
			"-c", "user.name=nazar test", "-c", "user.email=test@example.invalid",
			"-c", "gpg.format=ssh", "-c", "user.signingkey=" + pub,
			"-c", "gpg.ssh.program=" + filepath.Join(bin, "nazar-sign-git")}
		return w.run("", nil, gitPath, append(base, args...)...)
	}
	w.q.Push(true)
	if out, code := git("commit", "-q", "-S", "--allow-empty", "-m", "signed by nazar"); code != 0 {
		t.Fatalf("signed commit: %d\n%s", code, out)
	}
	key, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(w.home, "allowed_signers")
	if err := os.WriteFile(allowed, []byte("test@example.invalid "+string(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := git("-c", "gpg.ssh.allowedSignersFile="+allowed, "verify-commit", "HEAD"); code != 0 || !strings.Contains(out, `Good "git" signature`) {
		t.Fatalf("verify-commit: %d\n%s", code, out)
	}
	if all := w.log(); !strings.Contains(all, "decision=approved") || !strings.Contains(all, "target=ssh:gitsign") || !strings.Contains(all, `operation="sign git commit"`) {
		t.Fatalf("signing not audited:\n%s", all)
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown, want 1", n)
	}
}

// TestSecretToRecordedCLIOnly: a secret added from stdin behind the login
// gate comes back through `nazar get` behind the dialog gate, and only to
// the CLI `nazar install` recorded: a copy of it that differs by one byte
// refuses itself, and a process that is not the CLI is refused by the
// agent.
func TestSecretToRecordedCLIOnly(t *testing.T) {
	const value = "nazar-e2e-value-7c1b"
	w := newWorld(t)
	w.q.Push(true)
	if out, code := w.run(value, nil, filepath.Join(bin, "nazar"), "secret", "add", "API"); code != 0 {
		t.Fatalf("secret add: exit %d\n%s", code, out)
	}
	// stdout delivery is judged on the receiver (what runs the script)
	// when the rule has a to:; without one any receiver may take it. A
	// `to: [any]` means the same and is refused as the old form.
	w.approveConfig("apiVersion: nazar/v1\nkind: Config\nsecrets:\n  API:\n    deliver: [stdout]\n    rules:\n      - apps: [any]\n        gate: dialog\n        scope: use\n")
	w.q.Push(true)
	if out, code := w.nazar("get", "API"); code != 0 || out != value+"\n" {
		t.Fatalf("nazar get: exit %d, output %q", code, out)
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown, want 1", n)
	}

	// A copy of the CLI with one more byte: not the recorded nazar. It
	// refuses itself before sending anything, and no prompt is shown.
	body, err := os.ReadFile(filepath.Join(bin, "nazar"))
	if err != nil {
		t.Fatal(err)
	}
	copyDir := filepath.Join(w.home, "copy")
	if err := os.Mkdir(copyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(copyDir, "nazar")
	if err := os.WriteFile(other, append(body, '\n'), 0o755); err != nil {
		t.Fatal(err)
	}
	w.q.Push(true)
	out, code := w.run("", nil, other, "get", "API")
	if code == 0 || strings.Contains(out, value) || !strings.Contains(out, "not the nazar that nazar install recorded") {
		t.Fatalf("the changed CLI: exit %d\n%s", code, out)
	}
	if allow, ok := w.q.Pop(0); !ok || !allow {
		t.Fatal("the changed CLI consumed the queued answer: a prompt was shown")
	}

	// This test process on the control socket: the agent itself refuses
	// the value to a peer that does not hash to the recorded CLI.
	c := &control.Client{Socket: w.sys.ControlSocket(), Verifier: control.VerifierFunc(func(*net.UnixConn) error { return nil })}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var got []string
	err = c.Do(ctx, control.NewRequest(control.CmdSecretGet, map[string]string{"name": "API"}), func(kind string, raw json.RawMessage) error {
		got = append(got, kind+" "+string(raw))
		return nil
	})
	var p *control.Problem
	if !errors.As(err, &p) || !strings.Contains(p.Error(), "not the nazar CLI") || len(got) != 0 {
		t.Fatalf("secret.get from this process: err %v, replies %v; want a refusal naming the CLI check and no value", err, got)
	}
	if strings.Contains(strings.Join(got, "\n"), value) {
		t.Fatal("the value reached a process that is not the CLI")
	}
	if blocked := w.log("--decision", "blocked"); !strings.Contains(blocked, "target=secret:API") || !strings.Contains(blocked, "not the nazar CLI") {
		t.Fatalf("the refusal is not in the log:\n%s", blocked)
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown, want 1: the refusals come before any prompt", n)
	}
}

// TestAlwaysAskEnforcedByNazar: a key made with --always-ask asks on the
// login gate for every signature, and nazar says it is the one enforcing
// that.
func TestAlwaysAskEnforcedByNazar(t *testing.T) {
	w := newWorld(t)
	w.q.Push(true)
	out, code := w.nazar("ssh-key", "create", "ci", "--always-ask")
	if code != 0 || !strings.Contains(out, "enforced by nazar") || strings.Contains(out, "chip") {
		t.Fatalf("ssh-key create --always-ask: exit %d\n%s", code, out)
	}
	pub := filepath.Join(w.sys.KeysDir(), "ci.pub")
	// Only a rule that asks on every use may reach the key.
	w.approveConfig(keyConfig("ci", "login", "use", sshPath))
	out, code = w.nazar("ssh-key", "list")
	if code != 0 || !strings.Contains(out, "asks every time (nazar)") || strings.Contains(out, "chip") {
		t.Fatalf("ssh-key list: exit %d\n%s", code, out)
	}
	if out, code := w.nazar("ssh-key", "create", "--help"); code != 0 || !strings.Contains(out, "enforced by nazar") {
		t.Fatalf("ssh-key create --help: exit %d\n%s", code, out)
	}

	s := w.startSSHD(pub)
	before := len(w.pk.Messages())
	for i := 0; i < 2; i++ {
		w.q.Push(true)
		if out, code := w.ssh(s, pub, "echo nazar-ok"); code != 0 || !strings.Contains(out, "nazar-ok") {
			t.Fatalf("ssh %d: exit %d\n%s", i+1, code, out)
		}
	}
	if n := len(w.pk.Messages()) - before; n != 2 {
		t.Fatalf("%d login prompts for two signatures, want 2:\n%s", n, strings.Join(w.pk.Messages(), "\n---\n"))
	}
	if n := w.dialogs(); n != 0 {
		t.Fatalf("%d dialogs shown, want none: the key asks on the login gate", n)
	}
	// A looser rule for the key is refused, naming the enforcer.
	w.q.Push(true)
	out, code = w.nazar("ssh-key", "rule", "add", "ci", "--apps", "path:"+sshPath, "--gate", "dialog", "--scope", "session", "--allow-loosen-access")
	if code == 0 || !strings.Contains(out, "(enforced by nazar)") {
		t.Fatalf("a looser rule for the always-ask key: exit %d\n%s", code, out)
	}
	if allow, ok := w.q.Pop(0); !ok || !allow {
		t.Fatal("the refused rule consumed the queued answer: a prompt was shown")
	}
}

// TestWhenUnlockedKeyWhileLocked: a key made with --only-when-unlocked is
// refused while logind reports the screen locked, as an error and not the
// user's refusal, and works again once it is unlocked.
func TestWhenUnlockedKeyWhileLocked(t *testing.T) {
	w := newWorld(t)
	pub := w.createKey("locked", "--only-when-unlocked")
	w.approveConfig(keyConfig("locked", "dialog", "use", sshPath))
	s := w.startSSHD(pub)

	w.logind.SetLocked(true)
	w.q.Push(true) // an answer, should a dialog be shown anyway
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code == 0 || strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh while locked logged in: exit %d\n%s", code, out)
	}
	w.q.Pop(0) // the answer, when no dialog took it
	errLines := w.log("--decision", "error")
	if !strings.Contains(errLines, "target=ssh:locked") || !strings.Contains(errLines, "the screen is locked") {
		t.Fatalf("the log does not say the screen is locked:\n%s\nall:\n%s", errLines, w.log())
	}
	if denied := w.log("--decision", "denied"); strings.Contains(denied, "target=ssh:locked") {
		t.Fatalf("a locked screen was logged as the user's refusal:\n%s", denied)
	}

	w.logind.SetLocked(false)
	w.q.Push(true)
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code != 0 || !strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh once unlocked: exit %d\n%s", code, out)
	}
}

// installTerminalApp makes a desktop app for the test: a copy of bash
// under a name of its own (a shell by name is a launcher, no app) with a
// desktop entry in the home's applications folder. Commands run under it
// have an app in their chain, so a scope: session rule can remember them.
func installTerminalApp(w *world) {
	dir := filepath.Join(w.home, "apps")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		w.t.Fatal(err)
	}
	bash, err := os.ReadFile("/bin/bash")
	if err != nil {
		w.t.Fatal(err)
	}
	exe := filepath.Join(dir, "e2eterm")
	if err := os.WriteFile(exe, bash, 0o755); err != nil {
		w.t.Fatal(err)
	}
	// The script the app runs: a shell that reads its commands from stdin
	// (the session's root), then exit, so bash never execs over itself.
	if err := os.WriteFile(filepath.Join(dir, "session.sh"), []byte("/bin/bash\nexit $?\n"), 0o644); err != nil {
		w.t.Fatal(err)
	}
	apps := filepath.Join(w.home, ".local", "share", "applications")
	if err := os.MkdirAll(apps, 0o755); err != nil {
		w.t.Fatal(err)
	}
	entry := "[Desktop Entry]\nType=Application\nName=E2E Terminal\nExec=" + exe + " %U\n"
	if err := os.WriteFile(filepath.Join(apps, termAppID+".desktop"), []byte(entry), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

// terminal is a shell running under the terminal app, as a tab's shell
// runs under a terminal: the test writes commands to it and reads what
// they print.
type terminal struct {
	w   *world
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func (w *world) openTerminal() *terminal {
	w.t.Helper()
	cmd := exec.Command(filepath.Join(w.home, "apps", "e2eterm"), filepath.Join(w.home, "apps", "session.sh"))
	cmd.Env = w.env()
	in, err := cmd.StdinPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	logf, err := os.Create(filepath.Join(w.home, "terminal.log"))
	if err != nil {
		w.t.Fatal(err)
	}
	cmd.Stderr = logf
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() {
		in.Close()
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-done
		}
		logf.Close()
		if w.t.Failed() {
			w.t.Logf("terminal stderr:\n%s", w.read(filepath.Join(w.home, "terminal.log")))
		}
	})
	return &terminal{w: w, cmd: cmd, in: in, out: bufio.NewReader(out)}
}

// run runs one command line in the shell and returns what it printed and
// its exit code.
func (s *terminal) run(command string) (string, int) {
	s.w.t.Helper()
	if _, err := io.WriteString(s.in, command+"\necho \"RC=$?\"\n"); err != nil {
		s.w.t.Fatalf("writing to the terminal: %v", err)
	}
	type result struct {
		out  string
		code int
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		var out strings.Builder
		for {
			line, err := s.out.ReadString('\n')
			if err != nil {
				ch <- result{out.String(), -1, err}
				return
			}
			if code, ok := strings.CutPrefix(line, "RC="); ok {
				var n int
				fmt.Sscanf(code, "%d", &n)
				ch <- result{out.String(), n, nil}
				return
			}
			out.WriteString(line)
		}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			s.w.t.Fatalf("the terminal ended: %v\n%s", r.err, r.out)
		}
		return r.out, r.code
	case <-time.After(60 * time.Second):
		s.w.t.Fatalf("the terminal did not finish %q", command)
	}
	return "", -1
}

// shellQuote quotes every argument for the shell.
func shellQuote(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		q[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(q, " ")
}

// TestScreenLockEndsSessions: a session-scope approval of a terminal
// app's rule covers the next request from the same shell without a
// prompt, and logind's Lock signal ends it: the next request is asked
// again.
func TestScreenLockEndsSessions(t *testing.T) {
	w := newWorld(t, installTerminalApp)
	pub := w.createKey("term")
	// Approving a config with an app: matcher pins the installed app's
	// executable hash by the same approval.
	w.approveConfig("apiVersion: nazar/v1\nkind: Config\napps:\n  term: {app: " + termAppID + "}\nssh_agent:\n  keys:\n    term:\n      rules:\n        - apps: [term]\n          gate: dialog\n          scope: session\n")
	if out, code := w.nazar("apps", "list"); code != 0 {
		t.Fatalf("apps list: exit %d\n%s", code, out)
	}
	s := w.startSSHD(pub)
	sh := w.openTerminal()
	ssh := shellQuote(append([]string{sshPath}, append(w.sshArgs(s, pub), "echo nazar-ok")...))

	w.q.Push(true)
	if out, code := sh.run(ssh); code != 0 || !strings.Contains(out, "nazar-ok") {
		t.Fatalf("first ssh: exit %d\n%s", code, out)
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown, want 1", n)
	}
	// The same session, nothing queued: only the remembered approval can
	// let it through (a dialog would wait for an answer and time out).
	if out, code := sh.run(ssh); code != 0 || !strings.Contains(out, "nazar-ok") {
		t.Fatalf("second ssh in the session: exit %d\n%s", code, out)
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown after the second ssh, want still 1", n)
	}
	if cached := w.log("--decision", "allowed"); !strings.Contains(cached, "target=ssh:term") {
		t.Fatalf("the second login was not served from the remembered approval:\n%s", w.log())
	}

	// The screen locks. The signal is delivered on its own time, so a
	// request that was still remembered is tried again until the lock has
	// ended the session.
	w.logind.EmitLock()
	prompted := false
	for i := 0; i < 50 && !prompted; i++ {
		before := w.dialogs()
		w.q.Push(true)
		if out, code := sh.run(ssh); code != 0 || !strings.Contains(out, "nazar-ok") {
			t.Fatalf("ssh after the lock: exit %d\n%s", code, out)
		}
		if w.dialogs() > before {
			prompted = true
		} else {
			w.q.Pop(0) // still remembered: the answer was not used
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !prompted {
		t.Fatalf("the lock did not end the session: no new dialog after it\n%s", w.log())
	}
	if n := w.dialogs(); n != 2 {
		t.Fatalf("%d dialogs shown in all, want 2", n)
	}
}

// TestKubectlCredential: a k8s context set up with nazar k8s ca create
// against a test API server, then the image's kubectl gets a client
// certificate through nazar's credential plugin after a dialog, and the
// server sees the context's identity.
func TestKubectlCredential(t *testing.T) {
	if _, err := os.Stat(kubectlPath); err != nil {
		t.Fatalf("no kubectl at %s, and the test image has one: %v", kubectlPath, err)
	}
	w := newWorld(t)
	srv := k8stest.Start(t, nil)
	kc := filepath.Join(w.home, "kubeconfig")
	seed := "apiVersion: v1\nkind: Config\nclusters:\n- name: hydra-admin\n  cluster:\n    server: " + srv.URL +
		"\n    certificate-authority-data: " + base64.StdEncoding.EncodeToString(srv.CAPEM) + "\n"
	if err := os.WriteFile(kc, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}

	w.q.Push(true)
	out, code := w.nazar("--json", "k8s", "ca", "create", "hydra", srv.URL)
	var setup struct {
		Context struct {
			CA struct {
				CertFile string `json:"certFile"`
			} `json:"ca"`
		} `json:"context"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &setup) != nil || setup.Context.CA.CertFile == "" {
		t.Fatalf("k8s ca create: exit %d\n%s", code, out)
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
	srv.TrustClientCA(caCert)
	pin, err := cluster.PinOf(cluster.Info{Server: srv.URL, CAData: srv.CAPEM})
	if err != nil {
		t.Fatal(err)
	}
	w.approveConfig("apiVersion: nazar/v1\nkind: Config\n" +
		"k8s:\n  contexts:\n    hydra:\n      credential: ca-cert\n      identity: {user: admin, groups: [system:masters]}\n" +
		"      cluster: {server: " + fmt.Sprintf("%q", pin.Server) + ", ca_sha256: " + pin.CASHA256 + "}\n" +
		"      scope: use\n      gate: dialog\n")

	// kubectl runs the exec entry ca create added to the kubeconfig: the
	// nazartest CLI, which finds this agent's socket through NAZAR_TEST_RUN.
	// The agent is another user: it finds who reads the plugin's output
	// from fdinfo, which CAP_SYS_PTRACE opens to it (design 15.3).
	w.q.Push(true)
	out, code = w.run("", nil, kubectlPath, "--kubeconfig", kc, "--context", "hydra", "--request-timeout=30s", "get", "--raw", "/api/v1/namespaces/default/pods")
	if code != 0 || !strings.Contains(out, "web-1") || !strings.Contains(out, `"k8stest/user":"admin"`) {
		t.Fatalf("kubectl: exit %d\n%s", code, out)
	}
	seen := srv.Seen()
	if len(seen) == 0 {
		t.Fatal("the server saw no request")
	}
	last := seen[len(seen)-1]
	if !last.Verified || last.CN != "admin" || strings.Join(last.O, ",") != "system:masters" {
		t.Fatalf("the server saw %+v, want a verified certificate for admin in system:masters", last)
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown, want 1", n)
	}
	if approved := w.log("--decision", "approved"); !strings.Contains(approved, "target=k8s:hydra") || !strings.Contains(approved, "kubectl") {
		t.Fatalf("the credential is not in the log with kubectl as the receiver:\n%s", approved)
	}

	// A shell that relays the plugin's output through another program: the
	// pipe's reader is tee, not the program that ran nazar. The agent,
	// another user, still sees that (fdinfo), refuses before any prompt
	// and mints nothing.
	info, err := json.Marshal(map[string]any{
		"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential",
		"spec": map[string]any{"interactive": false, "cluster": map[string]any{
			"server": srv.URL, "certificate-authority-data": base64.StdEncoding.EncodeToString(srv.CAPEM)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	requests := len(srv.Seen())
	w.q.Push(true)
	out, code = w.run("", []string{"KUBERNETES_EXEC_INFO=" + string(info)}, "/bin/sh", "-c", filepath.Join(bin, "nazar")+" k8s credential hydra | tee /dev/null")
	if strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "clientKeyData") || !strings.Contains(out, "the plugin's output does not go straight to the program that ran it") {
		t.Fatalf("relayed through tee: exit %d\n%s", code, out)
	}
	if allow, ok := w.q.Pop(0); !ok || !allow {
		t.Fatal("the relayed run consumed the queued answer: a prompt was shown")
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown, want still 1", n)
	}
	if n := len(srv.Seen()); n != requests {
		t.Fatalf("the server saw %d more requests", n-requests)
	}
	if blocked := w.log("--decision", "blocked", "--target", "k8s:hydra"); !strings.Contains(blocked, "does not go straight") {
		t.Fatalf("the refusal is not in the log:\n%s", blocked)
	}
}

// runProbe is the program nazar run starts: it reports whether it has the
// secret (by hash, never the value), and whether its own startup
// environment or command line holds it, as any process of the user could
// read them from /proc.
const runProbe = `import hashlib, json, os
v = os.environ.get("API_KEY")
start = open("/proc/self/environ", "rb").read() + open("/proc/self/cmdline", "rb").read()
rep = {"pid": os.getpid(), "hash": None if v is None else hashlib.sha256(v.encode()).hexdigest(),
       "atStart": v is not None and v.encode() in start, "loader": b"PYTHONPATH=" in start,
       "leftover": [k for k in os.environ if k.startswith("NAZAR_") or k == "PYTHONPATH"]}
with open(os.environ["E2E_REPORT"], "w") as f:
    json.dump(rep, f)
`

type runReport struct {
	PID      int      `json:"pid"`
	Hash     *string  `json:"hash"`
	AtStart  bool     `json:"atStart"`
	Loader   bool     `json:"loader"`
	Leftover []string `json:"leftover"`
}

// runWorld is a world with the secret API_KEY, the probe, and a rule that
// gives the secret by late-env to `python3 <probe>` behind the dialog gate.
// The probe and its reports are outside the home: in the test the home's
// parent is /tmp, which anyone can write, so the agent pins the home
// folder too, and a file made in it during a run would refuse the run
// (a real home is in root's /home and is not pinned).
func runWorld(t *testing.T, value string) (w *world, probe, report string) {
	t.Helper()
	w = newWorld(t)
	dir, err := os.MkdirTemp("/tmp", "nzrun")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	// The nazar user must be able to enter the folder: the agent pins the
	// script by its path (design 15.5).
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	probe, report = filepath.Join(dir, "probe.py"), filepath.Join(dir, "report.json")
	if err := os.WriteFile(probe, []byte(runProbe), 0o644); err != nil {
		t.Fatal(err)
	}
	// fakedialog's log exists before any run, for the same reason.
	if err := os.WriteFile(w.dialogLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w.q.Push(true)
	if out, code := w.run(value, nil, filepath.Join(bin, "nazar"), "secret", "add", "API_KEY"); code != 0 {
		t.Fatalf("secret add: exit %d\n%s", code, out)
	}
	w.approveConfig("apiVersion: nazar/v1\nkind: Config\napps:\n  probe: {command: [python3, " + strconv.Quote(probe) + "]}\n" +
		"defaults:\n  trustedPath: [/usr/bin, /bin]\n" +
		"secrets:\n  API_KEY:\n    deliver: [late-env]\n    envAllow: [E2E_REPORT]\n    rules:\n" +
		"      - apps: [any]\n        to: [probe]\n        gate: dialog\n        scope: use\n")
	return w, probe, report
}

func readRunReport(t *testing.T, path string) (runReport, bool) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return runReport{}, false
	}
	var rep runReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("report %s: %v\n%s", path, err, b)
	}
	return rep, true
}

// TestRunDeliversLateEnv: `nazar run --secret` on Linux, through the real
// agent and the real CLI with a real python3. The program has the value in
// os.environ, set by the loader in root's lib folder, which the agent, the
// nazar user, checks and can't write; its
// startup environment and command line never held it; one dialog was shown
// and the log says late-env. Another command line is refused before any
// prompt and runs nothing.
func TestRunDeliversLateEnv(t *testing.T) {
	const value = "nazar-e2e-run-value-51c9"
	w, probe, report := runWorld(t, value)
	w.q.Push(true)
	out, code := w.run("", []string{"E2E_REPORT=" + report, "PYTHONPATH=/nonexistent", "LD_PRELOAD=/nonexistent.so"},
		filepath.Join(bin, "nazar"), "run", "--secret", "API_KEY", "--", "python3", probe)
	if code != 0 || strings.Contains(out, "not delivered") {
		t.Fatalf("nazar run: exit %d\n%s", code, out)
	}
	rep, ok := readRunReport(t, report)
	if !ok {
		t.Fatalf("the program did not run:\n%s", out)
	}
	sum := sha256.Sum256([]byte(value))
	if rep.Hash == nil || *rep.Hash != hex.EncodeToString(sum[:]) {
		t.Fatalf("the program did not get the value: %+v\n%s", rep, out)
	}
	if rep.AtStart {
		t.Fatal("the value was in the program's startup environment or command line")
	}
	if !rep.Loader {
		t.Fatal("the program's startup environment has no PYTHONPATH: the check above would prove nothing")
	}
	if len(rep.Leftover) != 0 {
		t.Errorf("the loader left %q in the program's environment", rep.Leftover)
	}
	if strings.Contains(out, value) {
		t.Fatal("nazar run printed the value")
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown, want 1", n)
	}
	if approved := w.log("--decision", "approved", "--target", "secret:API_KEY"); !strings.Contains(approved, "delivery=late-env") {
		t.Fatalf("the run is not in the log as late-env:\n%s", approved)
	}
	// The loaders are install's, in root's folder: root owns the folder
	// and the file, and nobody else can write either.
	for _, p := range []string{w.sys.LoaderDir(), filepath.Join(w.sys.LoaderDir(), "python"), filepath.Join(w.sys.LoaderDir(), "python", "sitecustomize.py")} {
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			t.Fatal(err)
		}
		if st.Uid != 0 || st.Mode&0o022 != 0 {
			t.Errorf("%s: owner %d, mode %o; want root's and not writable by others", p, st.Uid, st.Mode&0o7777)
		}
	}
	// The run's socket is gone (the run folder is the agent's to list),
	// and no file of the home holds the value.
	ls, code := asNazar(t, "/bin/ls", "-A", w.sys.Run)
	if code != 0 {
		t.Fatalf("ls %s as nazar: exit %d\n%s", w.sys.Run, code, ls)
	}
	for _, n := range strings.Fields(ls) {
		if n != "agent.sock" && n != "control.sock" && n != "session.sock" && n != "known_hosts" {
			t.Errorf("run socket left: %s", n)
		}
	}
	filepath.WalkDir(w.home, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte(value)) {
				t.Errorf("%s holds the value", p)
			}
		}
		return nil
	})

	// Another command line: no rule names it, so it is refused before any
	// prompt, exit 3, and python3 never starts.
	os.Remove(report)
	w.q.Push(true)
	out, code = w.run("", []string{"E2E_REPORT=" + report}, filepath.Join(bin, "nazar"), "run", "--secret", "API_KEY", "--", "python3", probe, "extra")
	if code != 3 {
		t.Fatalf("another command line: exit %d, want 3\n%s", code, out)
	}
	if _, ran := readRunReport(t, report); ran {
		t.Fatal("a refused run started the program")
	}
	if allow, ok := w.q.Pop(0); !ok || !allow {
		t.Fatal("the refused run consumed the queued answer: a prompt was shown")
	}
}

// TestRunFromASandboxRunsNothing: a caller in a user and mount namespace
// of its own (what an unprivileged sandbox is) can put any file in front
// of the ones the agent pinned, where the agent's mount watch does not
// look. It gets nowhere: from there the CLI can't check that the process
// on the control socket is nazar-agent, so it stops before it asks. No
// prompt, no program, no value. (A mount namespace alone needs root to
// make; the agent refuses a program in one at its exec, which package
// procfs tests.)
func TestRunFromASandboxRunsNothing(t *testing.T) {
	const value = "nazar-e2e-run-value-93ab"
	w, probe, report := runWorld(t, value)
	w.q.Push(true)
	out, code := w.run("", []string{"E2E_REPORT=" + report}, "/usr/bin/unshare", "--user", "--map-user="+strconv.Itoa(os.Getuid()), "--map-group="+strconv.Itoa(os.Getgid()), "--mount",
		filepath.Join(bin, "nazar"), "run", "--secret", "API_KEY", "--", "python3", probe)
	if code != 1 || !strings.Contains(out, "is not nazar-agent") {
		t.Fatalf("nazar run in a sandbox: exit %d, want 1 and the agent check's words\n%s", code, out)
	}
	if _, ran := readRunReport(t, report); ran {
		t.Fatal("the program ran")
	}
	if allow, ok := w.q.Pop(0); !ok || !allow {
		t.Fatal("the run consumed the queued answer: a prompt was shown")
	}
	if n := w.dialogs(); n != 0 {
		t.Fatalf("%d dialogs shown, want none", n)
	}
}

// TestKubectlSurvivesUpgrade: the kubeconfig `nazar k8s ca create` writes
// names the path the user ran nazar by, the link ~/.local/bin/nazar, not
// the versioned file /proc/self/exe resolves to. An upgrade then lays out
// a new version, moves the link, removes the old folder, and `sudo nazar
// install --system` records the new hashes in root's lib folder. kubectl
// keeps working with no edit to the kubeconfig. The agent is byte-identical
// across this upgrade (the CLI is what changed), so the running agent goes
// on, and it takes the new CLI because the record names it. A copy of the
// CLI outside /usr/lib/nazar passes when it is the same bytes.
func TestKubectlSurvivesUpgrade(t *testing.T) {
	if _, err := os.Stat(kubectlPath); err != nil {
		t.Fatalf("no kubectl at %s, and the test image has one: %v", kubectlPath, err)
	}
	w := newWorld(t)
	lib := filepath.Join(w.home, ".local", "lib", "nazar")
	binDir := filepath.Join(w.home, ".local", "bin")
	link := filepath.Join(binDir, "nazar")
	cliBody, err := os.ReadFile(filepath.Join(bin, "nazar"))
	if err != nil {
		t.Fatal(err)
	}
	agentBody, err := os.ReadFile(filepath.Join(bin, "nazar-agent"))
	if err != nil {
		t.Fatal(err)
	}
	// install lays one version out as a package does, moves the user's
	// link to it, and installs it for the machine: root's lib folder gets
	// the programs, the loaders and the record.
	install := func(version string, cli []byte) string {
		t.Helper()
		dir := filepath.Join(lib, version)
		for _, d := range []string{dir, binDir} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for name, body := range map[string][]byte{"nazar": cli, "nazar-agent": agentBody} {
			if err := os.WriteFile(filepath.Join(dir, name), body, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := loaders.Install(filepath.Join(dir, "loaders")); err != nil {
			t.Fatal(err)
		}
		if err := writeRecord(dir, filepath.Join(dir, "nazar"), filepath.Join(dir, "nazar-agent")); err != nil {
			t.Fatal(err)
		}
		os.Remove(link)
		if err := os.Symlink(filepath.Join(dir, "nazar"), link); err != nil {
			t.Fatal(err)
		}
		sudo(t, worldPath, "lib", w.name, dir)
		return dir
	}
	old := install("1.0.0", cliBody)
	// The CLI as the user runs it: `nazar`, found on PATH through the link.
	viaPath := func(args ...string) (string, int) {
		t.Helper()
		return w.run("", []string{"PATH=" + binDir + ":/usr/bin:/bin:/usr/local/bin"},
			"/bin/sh", append([]string{"-c", `exec nazar "$@"`, "sh"}, args...)...)
	}

	srv := k8stest.Start(t, nil)
	kc := filepath.Join(w.home, "kubeconfig")
	seed := "apiVersion: v1\nkind: Config\nclusters:\n- name: hydra-admin\n  cluster:\n    server: " + srv.URL +
		"\n    certificate-authority-data: " + base64.StdEncoding.EncodeToString(srv.CAPEM) + "\n"
	if err := os.WriteFile(kc, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	w.q.Push(true)
	out, code := viaPath("--json", "k8s", "ca", "create", "hydra", srv.URL)
	var setup struct {
		Context struct {
			CA struct {
				CertFile string `json:"certFile"`
			} `json:"ca"`
		} `json:"context"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &setup) != nil || setup.Context.CA.CertFile == "" {
		t.Fatalf("k8s ca create: exit %d\n%s", code, out)
	}
	conf := w.read(kc)
	if !strings.Contains(conf, link) || strings.Contains(conf, old) {
		t.Fatalf("the kubeconfig must name the link %s, never the versioned file under %s:\n%s", link, old, conf)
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
	srv.TrustClientCA(caCert)
	pin, err := cluster.PinOf(cluster.Info{Server: srv.URL, CAData: srv.CAPEM})
	if err != nil {
		t.Fatal(err)
	}
	w.approveConfig("apiVersion: nazar/v1\nkind: Config\n" +
		"k8s:\n  contexts:\n    hydra:\n      credential: ca-cert\n      identity: {user: admin, groups: [system:masters]}\n" +
		"      cluster: {server: " + fmt.Sprintf("%q", pin.Server) + ", ca_sha256: " + pin.CASHA256 + "}\n" +
		"      scope: use\n      gate: dialog\n")
	kubectl := func(when string) {
		t.Helper()
		w.q.Push(true)
		out, code := w.run("", nil, kubectlPath, "--kubeconfig", kc, "--context", "hydra", "--request-timeout=30s", "get", "--raw", "/api/v1/namespaces/default/pods")
		if code != 0 || !strings.Contains(out, `"k8stest/user":"admin"`) {
			t.Fatalf("kubectl %s: exit %d\n%s", when, code, out)
		}
	}
	kubectl("before the upgrade")

	// The upgrade: a new version whose CLI differs by a byte, the link
	// moved to it, the old folder gone, the record rewritten.
	install("1.0.1", append(slices.Clone(cliBody), '\n'))
	if err := os.RemoveAll(old); err != nil {
		t.Fatal(err)
	}
	if out, code := viaPath("ssh-key", "list"); code != 0 {
		t.Fatalf("the upgraded nazar: exit %d\n%s", code, out)
	}
	kubectl("after the upgrade")
	if n := w.dialogs(); n != 2 {
		t.Fatalf("%d dialogs shown, want 2", n)
	}
}
