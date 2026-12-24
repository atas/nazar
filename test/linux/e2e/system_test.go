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

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/linux/polkit"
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

// TestVaultIsClosedToTheUser: the reason for the branch (THREAT-MODEL 7.2).
// With a key and a secret stored, the test user, as whom every program of
// the user runs, can't list the vault folder, open an item or look one up.
// It can read its config, public keys and log, and can write none of them,
// nor anything in the run and lib folders.
func TestVaultIsClosedToTheUser(t *testing.T) {
	w := newWorld(t)
	pub := w.createKey("github")
	w.q.Push(true)
	if out, code := w.run("nazar-e2e-vault-value", nil, filepath.Join(bin, "nazar"), "secret", "add", "API"); code != 0 {
		t.Fatalf("secret add: exit %d\n%s", code, out)
	}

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
	for _, p := range []string{w.sys.Lib, filepath.Join(w.sys.Lib, "install.json"), filepath.Join(w.sys.Lib, "nazar"), filepath.Join(w.sys.Lib, "nazar-agent")} {
		if u, _, mode := owner(t, p); u != 0 || mode&0o022 != 0 {
			t.Errorf("%s: uid %d mode %o, want root's and not writable by others", p, u, mode)
		}
	}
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

	out, err := exec.Command(agent, uid).CombinedOutput()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 || !strings.Contains(string(out), "the user it serves") || strings.Count(string(out), "\n") != 1 {
		t.Fatalf("as the served user: %v\n%s", err, out)
	}

	out, err = exec.Command(sudoPath, "-n", asAgentPath, "--no-cap", "PATH=/usr/bin:/bin", agent, uid).CombinedOutput()
	if !errors.As(err, &ee) || ee.ExitCode() != 1 || !strings.Contains(string(out), "CAP_SYS_PTRACE") || strings.Count(string(out), "\n") != 1 {
		t.Fatalf("as nazar without the capability: %v\n%s", err, out)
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
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code == 0 || strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh with no helper logged in: exit %d\n%s", code, out)
	}
	if allow, ok := w.q.Pop(0); !ok || !allow {
		t.Fatal("the queued Allow was taken: a window was shown with no helper")
	}
	if n := w.dialogs(); n != 0 {
		t.Fatalf("%d dialogs shown with no helper", n)
	}
	errLines := w.log("--decision", "error")
	if !strings.Contains(errLines, "target=ssh:github") || !strings.Contains(errLines, "no session helper") {
		t.Fatalf("the log does not say the helper is missing:\n%s\nall:\n%s", errLines, w.log())
	}
	if got := useDecisions(w, "github"); got != "error" {
		t.Fatalf("the request with no helper was logged as %q, want one error:\n%s", got, w.log())
	}

	w.startHelper()
	w.q.Push(true)
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code != 0 || !strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh with the helper and an Allow: exit %d\n%s", code, out)
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown, want 1", n)
	}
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
	if err := w.helper.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.code == 0 || strings.Contains(r.out, "nazar-ok") {
			t.Fatalf("ssh logged in though the helper died with the prompt open: exit %d\n%s", r.code, r.out)
		}
	case <-time.After(8 * time.Second):
		// fakedialog would give up at 10 s; the agent must not wait for it.
		t.Fatal("the request was still open 8 s after the helper died")
	}
	if took := time.Since(killed); took > 5*time.Second {
		t.Errorf("the request ended %v after the helper died", took)
	}
	errLines := w.log("--decision", "error")
	if !strings.Contains(errLines, "target=ssh:github") || !strings.Contains(errLines, "went away") {
		t.Fatalf("the log does not say the helper went away:\n%s\nall:\n%s", errLines, w.log())
	}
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

	first, firstDone := w.helper, w.helperDone
	w.stopAgent()
	select {
	case <-firstDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the helper was still running 10 s after the agent went away")
	}
	if code := first.ProcessState.ExitCode(); code != 1 {
		t.Fatalf("the helper that lost its link ended with exit %d, want 1 so that its unit starts it again\n%s", code, w.read(w.helperLog))
	}

	// The helper's unit starts it again. The agent is not back yet.
	before := w.helperConnections()
	w.spawnHelper()
	second, secondDone := w.helper, w.helperDone
	select {
	case <-secondDone:
		t.Fatalf("the helper started with no agent ended (exit %d) and did not wait for it\n%s", second.ProcessState.ExitCode(), w.read(w.helperLog))
	case <-time.After(3 * time.Second): // longer than either unit's RestartSec
	}

	w.startAgent()
	w.waitFor("the helper to connect to the new agent", func() bool {
		select {
		case <-secondDone:
			t.Fatalf("the helper ended (exit %d) when the agent came back\n%s", second.ProcessState.ExitCode(), w.read(w.helperLog))
		default:
		}
		return w.helperConnections() > before
	})
	w.q.Push(true)
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code != 0 || !strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh with a dialog rule after the agent restarted: exit %d\n%s", code, out)
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown, want 1", n)
	}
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
	if want := `<annotate key="` + polkit.OwnerAnnotation + `">unix-user:` + agentUser + `</annotate>`; !strings.Contains(string(policy), want) || strings.Contains(string(policy), testUser) {
		t.Fatalf("the installed action is not owned by nazar alone:\n%s", policy)
	}
	if got, err := actionOwners(); err != nil || got != "unix-user:"+agentUser {
		t.Fatalf("polkitd says the owners are %q (%v)", got, err)
	}

	w := newWorld(t)
	pub := w.createKey("work")
	w.approveConfig(keyConfig("work", "login", "use", sshPath))
	s := w.startSSHD(pub)
	before := len(w.pk.Messages())
	w.q.Push(true)
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code != 0 || !strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh after the password: exit %d\n%s", code, out)
	}
	msgs := w.pk.Messages()
	if len(msgs)-before != 1 || !strings.Contains(msgs[len(msgs)-1], `"work"`) {
		t.Fatalf("the login prompt and its text: %q", msgs[before:])
	}
	w.q.Push(false)
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code == 0 || strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh after a refused password prompt logged in: exit %d\n%s", code, out)
	}
	if denied := w.log("--decision", "denied"); !strings.Contains(denied, "target=ssh:work") {
		t.Fatalf("the refusal is not in the log:\n%s", w.log())
	}
	if n := w.dialogs(); n != 0 {
		t.Fatalf("%d dialogs shown, want none", n)
	}

	// The test user asks polkit for nazar's action with a text of its
	// own, about the same subject: polkitd takes the text only from an
	// owner, so no prompt is raised.
	system, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Fatal(err)
	}
	defer system.Close()
	subject := w.subject
	shown := len(w.pk.Messages())
	w.q.Push(true)
	err = polkit.New(system, os.Getuid(), func() (polkit.Subject, error) { return subject, nil }).Check(platform.Prompt{
		Title: "a prompt nazar never wrote", Lines: []string{"type your password"}, Timeout: 5 * time.Second})
	if err == nil {
		t.Fatal("polkit authenticated a prompt whose text came from the test user")
	}
	if n := len(w.pk.Messages()); n != shown {
		t.Fatalf("a prompt was raised for the test user's text: %q", w.pk.Messages()[shown:])
	}
	if allow, ok := w.q.Pop(0); !ok || !allow {
		t.Fatal("the queued answer was taken: a prompt was shown")
	}
}

// TestRunRefusesAProgramTheAgentCannotReach: the agent pins the files a
// run starts as the nazar user. A script in a folder that user can't enter
// is refused, the message names the path, and nothing runs (design 15.5).
func TestRunRefusesAProgramTheAgentCannotReach(t *testing.T) {
	const value = "nazar-e2e-run-value-0d4e"
	w, probeFile, report := runWorld(t, value)
	private, err := os.MkdirTemp("/tmp", "nzpriv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(private) })
	if private, err = filepath.EvalSymlinks(private); err != nil {
		t.Fatal(err)
	}
	// 0700, as a home is: the nazar user can't enter it.
	script := filepath.Join(private, "probe.py")
	body, err := os.ReadFile(probeFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(script, body, 0o644); err != nil {
		t.Fatal(err)
	}
	w.approveConfig("apiVersion: nazar/v1\nkind: Config\napps:\n  probe: {command: [python3, " + strconv.Quote(script) + "]}\n" +
		"defaults:\n  trustedPath: [/usr/bin, /bin]\n" +
		"secrets:\n  API_KEY:\n    deliver: [late-env]\n    envAllow: [E2E_REPORT]\n    rules:\n" +
		"      - apps: [any]\n        to: [probe]\n        gate: dialog\n        scope: use\n")
	w.q.Push(true)
	out, code := w.run("", []string{"E2E_REPORT=" + report}, filepath.Join(bin, "nazar"), "run", "--secret", "API_KEY", "--", "python3", script)
	if code == 0 {
		t.Fatalf("nazar run of a script the agent can't reach: exit 0\n%s", out)
	}
	if _, ran := readRunReport(t, report); ran {
		t.Fatal("the program ran")
	}
	if strings.Contains(out, value) {
		t.Fatal("nazar run printed the value")
	}
	said := out + w.log("--target", "secret:API_KEY")
	if want := "nazar run: " + script + ": nazar-agent can't read it (it runs as its own user, not as you)"; !strings.Contains(out, want) || !strings.Contains(said, "decision=blocked reason=\""+want) {
		t.Fatalf("neither the CLI nor the log names the path the agent can't enter:\n%s", said)
	}
	if allow, ok := w.q.Pop(0); !ok || !allow {
		t.Fatal("the refused run consumed the queued answer: a prompt was shown")
	}
	if n := w.dialogs(); n != 0 {
		t.Fatalf("%d dialogs shown, want none", n)
	}
	// Once the user lets the nazar user pass through, the same run works.
	if err := os.Chmod(private, 0o711); err != nil {
		t.Fatal(err)
	}
	w.q.Push(true)
	out, code = w.run("", []string{"E2E_REPORT=" + report}, filepath.Join(bin, "nazar"), "run", "--secret", "API_KEY", "--", "python3", script)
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

	// The file can't be saved by an editor on the file itself.
	if err := os.WriteFile(w.sys.ConfigFile(), []byte("apiVersion: nazar/v1\nkind: Config\n"), 0o640); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("the user wrote config.yaml directly: %v", err)
	}
	// Without a terminal there is no editor.
	if out, code := w.nazar("config", "edit"); code != control.ExitError || !strings.Contains(out, "terminal") {
		t.Fatalf("config edit without a terminal: exit %d\n%s", code, out)
	}

	// A loosening: the key gets a rule that lets every program use it with no gate.
	loose := "apiVersion: nazar/v1\nkind: Config\nssh_agent:\n  keys:\n    github:\n      rules:\n        - apps: [any]\n          gate: none\n"
	active := w.configCheck().ActiveHash
	prompts := len(w.pk.Messages())
	out, code := w.editConfig(loose)
	if code != control.ExitStaged || !strings.Contains(out, "staged") {
		t.Fatalf("config edit of a loosening: exit %d, want %d (staged)\n%s", code, control.ExitStaged, out)
	}
	if got := w.read(w.sys.ConfigFile()); got != loose {
		t.Fatalf("config.yaml after the edit:\n%s", got)
	}
	// Staged, not in force: the active config is the old one and the key
	// is still blocked. The login prompt for the change is open and
	// nobody has answered it.
	if c := w.configCheck(); c.Staged == nil || c.ActiveHash != active {
		t.Fatalf("after a loosening edit: staged %v, active %s (was %s)", c.Staged, c.ActiveHash, active)
	}
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code == 0 || strings.Contains(out, "nazar-ok") {
		t.Fatalf("the staged rule is in force: ssh logged in: exit %d\n%s", code, out)
	}
	// The user approves it at the prompt the agent opened for the change.
	w.q.Push(true)
	w.waitFor("the approved change in force", func() bool {
		c := w.configCheck()
		return c.Staged == nil && c.ActiveHash != active
	})
	if n := len(w.pk.Messages()) - prompts; n != 1 {
		t.Fatalf("%d login prompts for the loosening, want 1", n)
	}
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code != 0 || !strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh under the approved rule: exit %d\n%s", code, out)
	}

	// A tightening: the same rule now asks. In force at once, no prompt.
	active = w.configCheck().ActiveHash
	prompts = len(w.pk.Messages())
	out, code = w.editConfig(keyConfig("github", "dialog", "use", sshPath))
	if code != control.ExitOK {
		t.Fatalf("config edit of a tightening: exit %d\n%s", code, out)
	}
	if c := w.configCheck(); c.Staged != nil || c.ActiveHash == active {
		t.Fatalf("after a tightening edit: staged %v, active %s (was %s)", c.Staged, c.ActiveHash, active)
	}
	if n := len(w.pk.Messages()) - prompts; n != 0 {
		t.Fatalf("%d login prompts for a tightening, want none", n)
	}
	w.q.Push(false)
	if out, code := w.ssh(s, pub, "echo nazar-ok"); code == 0 || strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh after the tightening and a Deny logged in: exit %d\n%s", code, out)
	}
	if n := w.dialogs(); n != 1 {
		t.Fatalf("%d dialogs shown after the tightening, want 1", n)
	}
	// The edits are in the log as the CLI's.
	if all := w.log("--target", "config"); !strings.Contains(all, "nazar config edit") {
		t.Fatalf("the edits are not in the log:\n%s", w.log())
	}
	// The copies the editor worked on are gone.
	if left, _ := filepath.Glob(filepath.Join(w.home, "nazar-config-*")); len(left) != 0 {
		t.Fatalf("editor copies left behind: %v", left)
	}
}
