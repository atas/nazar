//go:build linux && linuxe2e

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/internal/testutil"
)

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
	w.wantLogin(s, pub)
	w.wantDialogs(1)
	w.q.Push(false)
	w.wantRefused(s, pub)
	w.wantDialogs(2)
	w.wantLog([]string{"--decision", "denied"}, "decision=denied", "target=ssh:github")
	w.wantLog(nil, "decision=approved", "ssh(")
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
		base := testutil.GitSignArgs(repo, pub, filepath.Join(bin, "nazar-sign-git"))
		return w.run("", nil, gitPath, append(base, args...)...)
	}
	w.q.Push(true)
	if out, code := git("commit", "-q", "-S", "--allow-empty", "-m", "signed by nazar"); code != 0 {
		t.Fatalf("signed commit: %d\n%s", code, out)
	}
	allowed := filepath.Join(w.home, "allowed_signers")
	testutil.AllowedSigners(t, allowed, pub, testutil.GitSigner)
	testutil.WantGoodGitSignature(t, git, allowed, "verify-commit", "HEAD")
	w.wantLog(nil, "decision=approved", "target=ssh:gitsign", `operation="sign git commit"`)
	w.wantDialogs(1)
}

// TestSecretToRecordedCLIOnly: a secret added from stdin behind the login
// gate comes back through `nazar get` behind the dialog gate, and only to
// the CLI `nazar install` recorded: a copy of it that differs by one byte
// refuses itself, and a process that is not the CLI is refused by the
// agent.
func TestSecretToRecordedCLIOnly(t *testing.T) {
	const value = "nazar-e2e-value-7c1b"
	w := newWorld(t)
	w.addSecret("API", value)
	// stdout delivery is judged on the receiver (what runs the script)
	// when the rule has a to:; without one any receiver may take it. A
	// `to: [any]` means the same and is refused as the old form.
	w.approveConfig("apiVersion: nazar/v1\nkind: Config\nsecrets:\n  API:\n    deliver: [stdout]\n    rules:\n      - apps: [any]\n        gate: dialog\n        scope: use\n")
	w.q.Push(true)
	if out, code := w.nazar("get", "API"); code != 0 || out != value+"\n" {
		t.Fatalf("nazar get: exit %d, output %q", code, out)
	}
	w.wantDialogs(1)

	// A copy of the CLI with one more byte: not the recorded nazar. It
	// refuses itself before sending anything, and no prompt is shown.
	copyDir := filepath.Join(w.home, "copy")
	if err := os.Mkdir(copyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(copyDir, "nazar")
	testutil.CopyFile(t, filepath.Join(bin, "nazar"), other, '\n')
	w.q.Push(true)
	out, code := w.run("", nil, other, "get", "API")
	if code == 0 || strings.Contains(out, value) || !strings.Contains(out, "not the nazar that nazar install recorded") {
		t.Fatalf("the changed CLI: exit %d\n%s", code, out)
	}
	w.wantNoPrompt("the changed CLI")

	// This test process on the control socket: the agent itself refuses
	// the value to a peer that does not hash to the recorded CLI.
	c := &control.Client{Socket: w.sys.ControlSocket(), Verifier: control.VerifierFunc(func(*net.UnixConn) error { return nil })}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var got []string
	err := c.Do(ctx, control.NewRequest(control.CmdSecretGet, map[string]string{"name": "API"}), func(kind string, raw json.RawMessage) error {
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
	w.wantLog([]string{"--decision", "blocked"}, "target=secret:API", "not the nazar CLI")
	w.wantDialogs(1)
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
		w.wantLogin(s, pub)
	}
	if n := len(w.pk.Messages()) - before; n != 2 {
		t.Fatalf("%d login prompts for two signatures, want 2:\n%s", n, strings.Join(w.pk.Messages(), "\n---\n"))
	}
	w.wantDialogs(0)
	// A looser rule for the key is refused, naming the enforcer.
	w.q.Push(true)
	out, code = w.nazar("ssh-key", "rule", "add", "ci", "--apps", "path:"+sshPath, "--gate", "dialog", "--scope", "session", "--allow-loosen-access")
	if code == 0 || !strings.Contains(out, "(enforced by nazar)") {
		t.Fatalf("a looser rule for the always-ask key: exit %d\n%s", code, out)
	}
	w.wantNoPrompt("the refused rule")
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
	w.wantRefused(s, pub)
	w.q.Pop(0) // the answer, when no dialog took it
	w.wantLog([]string{"--decision", "error"}, "target=ssh:locked", "the screen is locked")
	if denied := w.log("--decision", "denied"); strings.Contains(denied, "target=ssh:locked") {
		t.Fatalf("a locked screen was logged as the user's refusal:\n%s", denied)
	}

	w.logind.SetLocked(false)
	w.q.Push(true)
	w.wantLogin(s, pub)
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
	exe := filepath.Join(dir, "e2eterm")
	testutil.CopyFile(w.t, "/bin/bash", exe)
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
	w.wantDialogs(1)
	// The same session, nothing queued: only the remembered approval can
	// let it through (a dialog would wait for an answer and time out).
	if out, code := sh.run(ssh); code != 0 || !strings.Contains(out, "nazar-ok") {
		t.Fatalf("second ssh in the session: exit %d\n%s", code, out)
	}
	w.wantDialogs(1)
	w.wantLog([]string{"--decision", "allowed"}, "target=ssh:term")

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
	w.wantDialogs(2)
}
