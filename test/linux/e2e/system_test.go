//go:build linux && linuxe2e

package e2e

// What the system agent is for (design 15): the user's own programs can no
// longer read the vault or stand in for the agent, the agent serves one
// user and nobody else, and the gates reach the user's screen from an
// agent that is not in the session. Each test here fails without the
// change it names.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/linux/polkit"
	"github.com/atas/nazar/internal/linuxtest/container"
	"github.com/atas/nazar/internal/linuxtest/dbustest"
	"github.com/atas/nazar/internal/rune2e"
	"github.com/atas/nazar/internal/testutil"
)

// owner is who owns path and its permission bits (setgid included).
func owner(t *testing.T, path string) (uid, gid int, mode uint32) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatal(err)
	}
	return int(st.Uid), int(st.Gid), st.Mode & 0o7777
}

// wantRootOwned checks that root owns each path and nobody else can write it.
func wantRootOwned(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if u, _, mode := owner(t, p); u != 0 || mode&0o022 != 0 {
			t.Errorf("%s: uid %d mode %o, want root's and not writable by others", p, u, mode)
		}
	}
}

// TestVaultIsClosedToTheUser: the reason for the branch (THREAT-MODEL 7.2).
// With a key and a secret stored, the test user, as whom every program of
// the user runs, can't list the vault folder, open an item or look one up.
// It can read its config, public keys and log, and can write none of them,
// nor anything in the run and lib folders.
func TestVaultIsClosedToTheUser(t *testing.T) {
	w := newWorld(t)
	pub := w.createKey("github")
	w.addSecret("API", "nazar-e2e-vault-value")

	w.wantVaultClosed()
	w.wantFolderModes()
	w.wantReadOnlyForUser(pub)
}

// wantVaultClosed checks that the vault holds the items, that the agent's
// user lists them, and that the test user can't.
func (w *world) wantVaultClosed() {
	t := w.t
	t.Helper()
	// The vault holds the items: the agent's user lists them.
	vault := w.sys.Vault()
	ls, code := asNazar(t, "/bin/ls", "-A", vault)
	var items []string
	for _, n := range strings.Fields(ls) {
		if strings.HasSuffix(n, ".item") {
			items = append(items, n)
		}
	}
	if code != 0 || len(items) < 2 {
		t.Fatalf("the vault as nazar: exit %d, items %q\n%s", code, items, ls)
	}
	// The user can't list it, and can't open, stat or replace an item it
	// knows the name of.
	if ents, err := os.ReadDir(vault); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("the test user listed the vault: %v, %v", ents, err)
	}
	for _, n := range items {
		p := filepath.Join(vault, n)
		if f, err := os.Open(p); !errors.Is(err, os.ErrPermission) {
			f.Close()
			t.Fatalf("the test user opened %s: %v", p, err)
		}
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("the test user looked up %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("the test user wrote %s: %v", p, err)
		}
	}
	if uid, gid, mode := owner(t, vault); uid != agentUID || mode != 0o700 {
		t.Fatalf("the vault: uid %d gid %d mode %o, want the nazar user's and 0700", uid, gid, mode)
	}
	if out, _ := asNazar(t, "/usr/bin/stat", "-c", "%u %a", filepath.Join(vault, items[0])); strings.TrimSpace(out) != strconv.Itoa(agentUID)+" 600" {
		t.Fatalf("an item: %q, want the nazar user's and 0600", out)
	}
}

// wantFolderModes checks the owners and modes of the folders of design
// 15.2.
func (w *world) wantFolderModes() {
	t := w.t
	t.Helper()
	// The folders of design 15.2. The user's group reads the config, the
	// keys and the log; only the agent writes them.
	gid := os.Getgid()
	for path, want := range map[string]uint32{
		w.sys.State:                      0o750,
		filepath.Dir(w.sys.ConfigFile()): 0o2750,
		w.sys.KeysDir():                  0o2750,
		filepath.Dir(w.sys.AuditLog()):   0o2750,
		w.sys.ConfigFile():               0o640,
		w.sys.AuditLog():                 0o640,
	} {
		if u, g, mode := owner(t, path); u != agentUID || g != gid || mode != want {
			t.Errorf("%s: uid %d gid %d mode %o, want nazar:%d %o", path, u, g, mode, gid, want)
		}
	}
	if u, _, mode := owner(t, w.sys.Run); u != agentUID || mode != 0o711 {
		t.Errorf("%s: uid %d mode %o, want nazar's 0711", w.sys.Run, u, mode)
	}
}

// wantReadOnlyForUser checks that the test user reads its config, its log
// and the public key pub and can write none of them, nor anything in the
// state, run and lib folders, and that the install record and the programs
// are root's.
func (w *world) wantReadOnlyForUser(pub string) {
	t := w.t
	t.Helper()
	for _, p := range []string{w.sys.ConfigFile(), w.sys.AuditLog(), pub} {
		if _, err := os.ReadFile(p); err != nil {
			t.Errorf("the user can't read %s: %v", p, err)
		}
		if f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0); !errors.Is(err, os.ErrPermission) {
			f.Close()
			t.Errorf("the user opened %s for writing: %v", p, err)
		}
		if err := os.Remove(p); !errors.Is(err, os.ErrPermission) {
			t.Errorf("the user removed %s: %v", p, err)
		}
	}
	for _, dir := range []string{w.sys.State, filepath.Dir(w.sys.ConfigFile()), w.sys.KeysDir(), filepath.Dir(w.sys.AuditLog()), w.sys.Run, w.sys.Lib, w.sys.LoaderDir()} {
		p := filepath.Join(dir, "planted")
		if err := os.WriteFile(p, []byte("x"), 0o644); !errors.Is(err, os.ErrPermission) {
			os.Remove(p)
			t.Errorf("the user made a file in %s: %v", dir, err)
		}
	}
	// The install record and the programs are root's.
	wantRootOwned(t, w.sys.Lib, filepath.Join(w.sys.Lib, "install.json"), filepath.Join(w.sys.Lib, "nazar"), filepath.Join(w.sys.Lib, "nazar-agent"))
}

// probe runs peerprobe on sock, as the test user or as the nazar user, and
// returns its one line.
func probe(t *testing.T, asAgentUser bool, sock string, send []byte) string {
	t.Helper()
	args := []string{filepath.Join(bin, "peerprobe"), sock, hex.EncodeToString(send)}
	if asAgentUser {
		out, _ := asNazar(t, args...)
		return strings.TrimSpace(out)
	}
	out, _ := exec.Command(args[0], args[1:]...).CombinedOutput()
	return strings.TrimSpace(string(out))
}

// TestSocketsServeOnlyTheServedUser: the sockets are open to connect for
// every local user, because a file mode can't name one uid. The agent
// reads the peer's uid from the kernel and closes any connection that is
// not the served user's without answering it. Here the other user is the
// nazar user itself, the agent's own, through the launcher. The same
// requests from the served user are answered, so the test is not passing
// on a dead socket.
func TestSocketsServeOnlyTheServedUser(t *testing.T) {
	w := newWorld(t)
	identities := []byte{0, 0, 0, 1, 11} // SSH_AGENTC_REQUEST_IDENTITIES
	req := control.NewRequest(control.CmdStatus, nil)
	req.TypeMeta = control.Meta(control.KindRequest)
	status, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	status = append(status, '\n')

	for _, c := range []struct {
		name, sock string
		send       []byte
	}{
		{"agent.sock", w.sys.AgentSocket(), identities},
		{"control.sock", w.sys.ControlSocket(), status},
	} {
		// The socket itself lets anyone connect.
		if _, _, mode := owner(t, c.sock); mode&0o777 != 0o666 {
			t.Errorf("%s has mode %o, want 0666", c.name, mode)
		}
		// The served user is answered.
		got := probe(t, false, c.sock, c.send)
		kind, n, _ := strings.Cut(got, " ")
		if bytes, err := strconv.Atoi(n); err != nil || bytes == 0 || (kind != "open" && kind != "closed") {
			t.Fatalf("%s for the served user: %q, want an answer", c.name, got)
		}
		// Another user gets nothing: closed, no byte of an answer.
		if got := probe(t, true, c.sock, c.send); got != "closed 0" {
			t.Fatalf("%s for another user: %q, want it closed with no answer", c.name, got)
		}
	}
	// The session socket takes a helper only from the served user running
	// the recorded nazar-agent: another user is closed, and so is another
	// program of the served user.
	for _, other := range []bool{true, false} {
		if got := probe(t, other, w.sys.SessionSocket(), []byte("{\"id\":1,\"allow\":true}\n")); got != "closed 0" {
			t.Fatalf("session.sock for a peer that is no helper (another user: %v): %q, want it closed", other, got)
		}
	}
	// Nothing of those refused connections was served, and the agent is
	// still there for its user.
	if out, code := w.nazar("status"); code != 0 {
		t.Fatalf("nazar status after the probes: exit %d\n%s", code, out)
	}
	if log := w.read(w.agentLog); !strings.Contains(log, "session: refused a helper") {
		t.Fatalf("the agent's log does not show the refused helpers:\n%s", log)
	}
}

// TestAgentStartsOnlyAsItsOwnUserWithItsCapability: the agent does not
// start as the user it serves (that was the per-user agent), nor as the
// nazar user without CAP_SYS_PTRACE. With the capability the same command
// gets past both checks, so the refusals are those checks and nothing
// else. (Root can't be tried here: the launcher runs nothing as root. The
// unit tests of cmd/nazar-agent cover it.)
func TestAgentStartsOnlyAsItsOwnUserWithItsCapability(t *testing.T) {
	agent := filepath.Join(bin, "nazar-agent")
	uid := strconv.Itoa(os.Getuid())

	out, code := testutil.RunCombined(t, exec.Command(agent, uid), 30*time.Second)
	if code != 1 || !strings.Contains(out, "the user it serves") || strings.Count(out, "\n") != 1 {
		t.Fatalf("as the served user: exit %d\n%s", code, out)
	}

	out, code = testutil.RunCombined(t, exec.Command(sudoPath, "-n", asAgentPath, "--no-cap", "PATH=/usr/bin:/bin", agent, uid), 30*time.Second)
	if code != 1 || !strings.Contains(out, "CAP_SYS_PTRACE") || strings.Count(out, "\n") != 1 {
		t.Fatalf("as nazar without the capability: exit %d\n%s", code, out)
	}

	// With it, the next thing in its way is the TPM it was not given.
	got, code := asNazar(t, agent, uid)
	if code != 1 || !strings.Contains(got, "NAZAR_TEST_SWTPM is not set") {
		t.Fatalf("as nazar with the capability: exit %d\n%s", code, got)
	}
	// And it serves no root.
	got, code = asNazar(t, agent, "0")
	if code != 1 || !strings.Contains(got, "uid 0") {
		t.Fatalf("serving uid 0: exit %d\n%s", code, got)
	}
}

// TestRunningAgentHasOneCapability: the agent the suite runs is the nazar
// user's process with CAP_SYS_PTRACE and nothing else in any set, as the
// unit gives it (design 15.1).
func TestRunningAgentHasOneCapability(t *testing.T) {
	w := newWorld(t)
	out, code := asNazar(t, "/usr/bin/pgrep", "-u", agentUser, "-f", "^"+filepath.Join(w.sys.Lib, "nazar-agent")+" ")
	pid := strings.TrimSpace(out)
	if code != 0 || strings.Contains(pid, "\n") || pid == "" {
		t.Fatalf("the agent's process: exit %d, %q", code, out)
	}
	status, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	for _, line := range strings.Split(string(status), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			fields[k] = strings.Join(strings.Fields(v), " ")
		}
	}
	id := strconv.Itoa(agentUID)
	if got := fields["Uid"]; got != strings.Join([]string{id, id, id, id}, " ") {
		t.Errorf("Uid: %s, want the nazar user's four times", got)
	}
	for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		if fields[k] != "0000000000080000" {
			t.Errorf("%s: %s, want CAP_SYS_PTRACE alone", k, fields[k])
		}
	}
	if fields["NoNewPrivs"] != "1" {
		t.Errorf("NoNewPrivs: %s, want 1", fields["NoNewPrivs"])
	}
	if fields["Groups"] != "" {
		t.Errorf("Groups: %q, want none", fields["Groups"])
	}
}

// useDecisions is the decision of every log line about a use of the key
// under its dialog rule, in order, joined by spaces. The key's creation is
// another line and is not one of them.
func useDecisions(w *world, key string) string {
	var got []string
	for _, line := range strings.Split(w.log("--target", "ssh:"+key), "\n") {
		if !strings.Contains(line, "gate=dialog") {
			continue
		}
		for _, f := range strings.Fields(line) {
			if d, ok := strings.CutPrefix(f, "decision="); ok {
				got = append(got, d)
			}
		}
	}
	return strings.Join(got, " ")
}

// sshResult is one ssh run.
type sshResult struct {
	out  string
	code int
}

// TestDesktopWithNoPolkitAgent: a desktop where no polkit agent runs can
// show no login prompt. Nobody refused: the change stays staged (exit 4),
// the reason is shown, and the next command asks at once.
func TestDesktopWithNoPolkitAgent(t *testing.T) {
	w := newWorld(t)
	w.createKey("github")
	w.stopAgent()
	// No agent is registered for the test itself.
	w.agentEnv = append(w.agentEnv, "NAZAR_TEST_POLKIT_PID="+strconv.Itoa(os.Getpid()))
	w.startAgent()
	for _, args := range [][]string{
		{"ssh-key", "rule", "add", "github", "--apps", "path:" + sshPath, "--gate", "login", "--allow-loosen-access"},
		{"config", "apply"},
	} {
		out, code := w.nazar(args...)
		if code != control.ExitStaged || !strings.Contains(out, "no polkit authentication agent") || strings.Contains(out, "denied") {
			t.Fatalf("nazar %v: exit %d, want %d and the reason\n%s", args, code, control.ExitStaged, out)
		}
	}
}

// TestDialogNeedsTheHelper: with no session helper the dialog gate can't
// be shown, and that is an error, never a signature and never the user's
// refusal: no window, the queued Allow untouched, the login refused. Once
// the helper is there (the user logs in to the desktop) the same rule asks
// and an Allow signs.
func TestDialogNeedsTheHelper(t *testing.T) {
	w := newWorld(t, noHelper)
	pub := w.createKey("github") // the login gate needs no helper
	w.approveConfig(keyConfig("github", "dialog", "use", sshPath))
	s := w.startSSHD(pub)

	w.q.Push(true) // an Allow is waiting, should any window ask
	w.wantRefused(s, pub)
	w.wantNoPrompt("ssh with no helper")
	w.wantDialogs(0)
	w.wantLog([]string{"--decision", "error"}, "target=ssh:github", "no session helper")
	if got := useDecisions(w, "github"); got != "error" {
		t.Fatalf("the request with no helper was logged as %q, want one error:\n%s", got, w.log())
	}

	w.startHelper()
	w.q.Push(true)
	w.wantLogin(s, pub)
	w.wantDialogs(1)
	// The window named the host from the user's known_hosts, which only
	// the helper can read: the agent has its copy, 0600, in the run folder.
	if u, _, mode := owner(t, w.sys.KnownHosts()); u != agentUID || mode != 0o600 {
		t.Fatalf("the agent's known_hosts copy: uid %d mode %o", u, mode)
	}
	if shown := w.read(w.dialogLog); !strings.Contains(shown, "127.0.0.1") {
		t.Fatalf("the window does not name the host from known_hosts:\n%s", shown)
	}
}

// TestHelperKilledWithThePromptOpen: the window is up, nobody has
// answered, and the helper dies. The request ends as an error at once. It
// is not a signature, and not the user's refusal.
func TestHelperKilledWithThePromptOpen(t *testing.T) {
	w := newWorld(t)
	pub := w.createKey("github")
	w.approveConfig(keyConfig("github", "dialog", "use", sshPath))
	s := w.startSSHD(pub)

	done := make(chan sshResult, 1)
	go func() {
		out, code := w.ssh(s, pub, "echo nazar-ok")
		done <- sshResult{out, code}
	}()
	w.waitFor("the window", func() bool { return w.dialogs() == 1 })
	killed := time.Now()
	if err := w.helper.Cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	// fakedialog would give up at 10 s; the agent must not wait for it.
	r := testutil.Recv(t, done, 8*time.Second, "the request was still open 8 s after the helper died")
	if r.code == 0 || strings.Contains(r.out, "nazar-ok") {
		t.Fatalf("ssh logged in though the helper died with the prompt open: exit %d\n%s", r.code, r.out)
	}
	if took := time.Since(killed); took > 5*time.Second {
		t.Errorf("the request ended %v after the helper died", took)
	}
	w.wantLog([]string{"--decision", "error"}, "target=ssh:github", "went away")
	if got := useDecisions(w, "github"); got != "error" {
		t.Fatalf("the request was logged as %q, want one error:\n%s", got, w.log())
	}
}

// TestHelperComesBackAfterTheAgentRestarts: the agent dies and its unit
// starts it again after two seconds. The helper loses its link, exits 1,
// and its own unit starts it again after two seconds too, which is before
// the agent has made its session socket. The helper must wait for the
// socket then. If it ended, nothing would start it again, and until the
// next login every dialog rule would fail and every block warning would be
// dropped. The test stands for the two units: the container has no systemd.
func TestHelperComesBackAfterTheAgentRestarts(t *testing.T) {
	w := newWorld(t)
	pub := w.createKey("github")
	w.approveConfig(keyConfig("github", "dialog", "use", sshPath))
	s := w.startSSHD(pub)

	first := w.helper
	w.stopAgent()
	if !first.ExitedWithin(10 * time.Second) {
		t.Fatal("the helper was still running 10 s after the agent went away")
	}
	if code := first.Cmd.ProcessState.ExitCode(); code != 1 {
		t.Fatalf("the helper that lost its link ended with exit %d, want 1 so that its unit starts it again\n%s", code, w.read(w.helperLog))
	}

	// The helper's unit starts it again. The agent is not back yet.
	before := w.helperConnections()
	w.spawnHelper()
	second := w.helper
	if second.ExitedWithin(3 * time.Second) { // longer than either unit's RestartSec
		t.Fatalf("the helper started with no agent ended (exit %d) and did not wait for it\n%s", second.Cmd.ProcessState.ExitCode(), w.read(w.helperLog))
	}

	w.startAgent()
	w.waitForHelper(before) // the helper is still there, and the new agent takes it
	w.q.Push(true)
	w.wantLogin(s, pub)
	w.wantDialogs(1)
}

// TestLoginGateWithNazarAsTheOnlyOwner: the polkit action has one owner,
// the nazar user. The agent, as that user, asks about a subject of the
// served user, with the prompt's text, and the test polkit agent answers
// for the test user. The test user itself is no owner any more, so a
// program running as the user can't raise a prompt with text of its own
// through nazar's action (THREAT-MODEL 7.12).
func TestLoginGateWithNazarAsTheOnlyOwner(t *testing.T) {
	policy, err := os.ReadFile(policyFile)
	if err != nil {
		t.Fatal(err)
	}
	if want := `<annotate key="` + polkit.OwnerAnnotation + `">unix-user:` + agentUser + `</annotate>`; !strings.Contains(string(policy), want) || strings.Contains(string(policy), container.TestUser) {
		t.Fatalf("the installed action is not owned by nazar alone:\n%s", policy)
	}
	if got, err := actionOwners(); err != nil || got != "unix-user:"+agentUser {
		t.Fatalf("polkitd says the owners are %q (%v)", got, err)
	}

	w := newWorld(t)
	pub := w.createKey("work")
	w.approveConfig(keyConfig("work", "login", "use", sshPath))
	s := w.startSSHD(pub)
	before := w.loginPrompts()
	w.q.Push(true)
	w.wantLogin(s, pub)
	w.wantLoginPrompts(before, 1)
	if msgs := w.pk.Messages(); !strings.Contains(msgs[len(msgs)-1], `"work"`) {
		t.Fatalf("the login prompt's text: %q", msgs[before:])
	}
	w.q.Push(false)
	w.wantRefused(s, pub)
	w.wantLog([]string{"--decision", "denied"}, "target=ssh:work")
	w.wantDialogs(0)

	// The test user asks polkit for nazar's action with a text of its
	// own, about the same subject: polkitd takes the text only from an
	// owner, so no prompt is raised.
	system := dbustest.SystemBus(t)
	subject := w.subject
	shown := w.loginPrompts()
	w.q.Push(true)
	err = polkit.New(system, os.Getuid(), func() (polkit.Subject, error) { return subject, nil }).Check(platform.Prompt{
		Title: "a prompt nazar never wrote", Lines: []string{"type your password"}, Timeout: 5 * time.Second})
	if err == nil {
		t.Fatal("polkit authenticated a prompt whose text came from the test user")
	}
	w.wantLoginPrompts(shown, 0) // none for the test user's text
	w.wantNoPrompt("the test user's text")
}

// TestRunRefusesAProgramTheAgentCannotReach: the agent pins the files a
// run starts as the nazar user. A script in a folder that user can't enter
// is refused, the message names the path, and nothing runs (design 15.5).
func TestRunRefusesAProgramTheAgentCannotReach(t *testing.T) {
	w, _, report := runWorld(t)
	// 0700, as a home is: the nazar user can't enter it.
	private := testutil.RealShortDir(t)
	script := filepath.Join(private, "probe.py")
	testutil.WriteFile(t, script, probeScript, 0o644)
	w.approveConfig(probeConfig(script))
	w.q.Push(true)
	out, code := runProbe(w, report, script)
	if code == 0 {
		t.Fatalf("nazar run of a script the agent can't reach: exit 0\n%s", out)
	}
	if _, ran := readRunReport(t, report); ran {
		t.Fatal("the program ran")
	}
	if strings.Contains(out, rune2e.Value) {
		t.Fatal("nazar run printed the value")
	}
	said := out + w.log("--target", "secret:"+rune2e.Secret)
	if want := "nazar run: " + script + ": nazar-agent can't read it (it runs as its own user, not as you)"; !strings.Contains(out, want) || !strings.Contains(said, "decision=blocked reason=\""+want) {
		t.Fatalf("neither the CLI nor the log names the path the agent can't enter:\n%s", said)
	}
	w.wantNoPrompt("the refused run")
	w.wantDialogs(0)
	// Once the user lets the nazar user pass through, the same run works.
	if err := os.Chmod(private, 0o711); err != nil {
		t.Fatal(err)
	}
	w.q.Push(true)
	out, code = runProbe(w, report, script)
	if rep, ran := readRunReport(t, report); code != 0 || !ran || rep.Hash == nil {
		t.Fatalf("the same run with the folder open to pass through: exit %d, ran %v\n%s", code, ran, out)
	}
}

// TestConfigEdit: config.yaml is the agent's file, so a person edits it
// with `nazar config edit`. The edit is a hand edit: a change that loosens
// access is staged and nothing of it is in force until it is approved, and
// a change that tightens access is in force at once, with no prompt.
func TestConfigEdit(t *testing.T) {
	w := newWorld(t)
	pub := w.createKey("github")
	s := w.startSSHD(pub)
	checkEditRefusals(w)
	checkLooseningEdit(w, s, pub)
	checkTighteningEdit(w, s, pub)
	// The edits are in the log as the CLI's.
	w.wantLog([]string{"--target", "config"}, "nazar config edit")
	// The copies the editor worked on are gone.
	if left, _ := filepath.Glob(filepath.Join(w.home, "nazar-config-*")); len(left) != 0 {
		t.Fatalf("editor copies left behind: %v", left)
	}
}

// checkEditRefusals: the file can't be written directly, and without a
// terminal there is no editor.
func checkEditRefusals(w *world) {
	t := w.t
	t.Helper()
	// The file can't be saved by an editor on the file itself.
	if err := os.WriteFile(w.sys.ConfigFile(), []byte("apiVersion: nazar/v1\nkind: Config\n"), 0o640); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("the user wrote config.yaml directly: %v", err)
	}
	// Without a terminal there is no editor.
	if out, code := w.nazar("config", "edit"); code != control.ExitError || !strings.Contains(out, "terminal") {
		t.Fatalf("config edit without a terminal: exit %d\n%s", code, out)
	}
}

// checkLooseningEdit: the key gets a rule that lets every program use it
// with no gate. It is staged, and in force once approved at the prompt.
func checkLooseningEdit(w *world, s *sshd, pub string) {
	t := w.t
	t.Helper()
	loose := "apiVersion: nazar/v1\nkind: Config\nssh_agent:\n  keys:\n    github:\n      rules:\n        - apps: [any]\n          gate: none\n"
	active := w.configCheck().ActiveHash
	prompts := w.loginPrompts()
	type result struct {
		out  string
		code int
	}
	edited := make(chan result, 1)
	go func() {
		out, code := w.editConfig(loose)
		edited <- result{out, code}
	}()
	w.waitFor("the edit's prompt", func() bool { return w.loginPrompts() > prompts })
	if got := w.read(w.sys.ConfigFile()); got != loose {
		t.Fatalf("config.yaml after the edit:\n%s", got)
	}
	// Staged, not in force: the active config is the old one and the key
	// is still blocked. The login prompt for the change is open and
	// nobody has answered it.
	if c := w.configCheck(); c.Staged == nil || c.ActiveHash != active {
		t.Fatalf("after a loosening edit: staged %v, active %s (was %s)", c.Staged, c.ActiveHash, active)
	}
	w.wantRefused(s, pub)
	// The user approves it at the prompt the edit waits for.
	w.q.Push(true)
	r := testutil.Recv(t, edited, 30*time.Second, "config edit did not return after the approval")
	if r.code != control.ExitOK || !strings.Contains(r.out, "staged") || !strings.Contains(r.out, "approved; the change is in force") {
		t.Fatalf("config edit of a loosening: exit %d\n%s", r.code, r.out)
	}
	if c := w.configCheck(); c.Staged != nil || c.ActiveHash == active {
		t.Fatalf("after the approval: staged %v, active %s (was %s)", c.Staged, c.ActiveHash, active)
	}
	w.wantLoginPrompts(prompts, 1)
	w.wantLogin(s, pub)
}

// checkTighteningEdit: the rule of checkLooseningEdit now asks. In force
// at once, no prompt.
func checkTighteningEdit(w *world, s *sshd, pub string) {
	t := w.t
	t.Helper()
	active := w.configCheck().ActiveHash
	prompts := w.loginPrompts()
	out, code := w.editConfig(keyConfig("github", "dialog", "use", sshPath))
	if code != control.ExitOK {
		t.Fatalf("config edit of a tightening: exit %d\n%s", code, out)
	}
	if c := w.configCheck(); c.Staged != nil || c.ActiveHash == active {
		t.Fatalf("after a tightening edit: staged %v, active %s (was %s)", c.Staged, c.ActiveHash, active)
	}
	w.wantLoginPrompts(prompts, 0)
	w.q.Push(false)
	w.wantRefused(s, pub)
	w.wantDialogs(1)
}
