//go:build linux && linuxe2e

package e2e

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/linux/procfs"
	asker "github.com/atas/nazar/core/platform/linux/terminal"
	"github.com/atas/nazar/internal/linuxtest/container"
	"github.com/atas/nazar/internal/linuxtest/fakelogind"
	"github.com/atas/nazar/internal/linuxtest/pty"
	"github.com/atas/nazar/internal/testutil"
)

// nazar on a server: the user is logged in over ssh, there is no desktop
// and no session helper. The password is asked for by polkit's own text
// agent, in the terminal of the program that wants the key.

// onServer is a setup function for newWorld: logind knows the user's ssh
// session and no graphical one.
func onServer(w *world) {
	w.server, w.noHelper = true, true
	w.logind.SetNoGraphicalSession()
	w.logind.SetDisplay(fakelogind.TTYSession)
}

// startTerminalHelper does what nazar-terminal.service does at the user's
// first login.
func (w *world) startTerminalHelper() *testutil.Proc {
	w.t.Helper()
	const taken = "terminal: a helper connected"
	before := strings.Count(w.read(w.agentLog), taken)
	p := w.spawn("terminal", filepath.Join(w.home, "terminal.log"))
	w.waitFor("the agent to take the terminal helper", func() bool { return strings.Count(w.read(w.agentLog), taken) > before })
	return p
}

// termRun is a program run in a terminal of its own, as a login shell's
// foreground job is.
type termRun struct {
	t        *testing.T
	keys     *os.File // what the person types goes in here
	tty      *os.File
	before   unix.Termios
	screen   testutil.SyncBuf
	proc     *testutil.Proc
	password string // typed so far, and never shown
}

func (w *world) inTerminal(extra []string, name string, args ...string) *termRun {
	w.t.Helper()
	x := &termRun{t: w.t}
	x.keys, x.tty = pty.Open(w.t)
	x.before = *pty.Termios(w.t, x.tty)
	cmd := exec.Command(name, args...)
	cmd.Env = w.env(extra...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = x.tty, x.tty, x.tty
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	var err error
	if x.proc, err = testutil.Start(cmd); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { x.proc.Stop(os.Kill, 0) })
	go io.Copy(&x.screen, x.keys)
	return x
}

// asked waits for the first password prompt on the screen.
func (x *termRun) asked() {
	x.t.Helper()
	x.askedTimes(1)
}

// askedTimes waits for the nth.
func (x *termRun) askedTimes(n int) {
	x.t.Helper()
	testutil.WaitFor(x.t, 30*time.Second, fmt.Sprintf("password prompt %d", n), func() bool {
		if x.proc.Gone() {
			x.t.Fatalf("the program ended before prompt %d:\n%s", n, x.screen.String())
		}
		return strings.Count(x.screen.String(), "Password:") >= n
	})
}

// answer types password at the prompt.
func (x *termRun) answer(password string) {
	x.t.Helper()
	x.asked()
	// pkttyagent drops what is typed in the moment between showing the
	// prompt and turning echo off. No person is that fast.
	time.Sleep(100 * time.Millisecond)
	x.password = password
	if _, err := x.keys.WriteString(password + "\r"); err != nil {
		x.t.Fatal(err)
	}
}

// ended waits for the program and returns what the screen showed and the
// exit code. The terminal is as it was, and the password was never on it.
func (x *termRun) ended() (string, int) {
	x.t.Helper()
	if !x.proc.ExitedWithin(60 * time.Second) {
		x.t.Fatalf("the program did not end:\n%s", x.screen.String())
	}
	testutil.WaitFor(x.t, 10*time.Second, "the terminal's settings to be put back", func() bool {
		return *pty.Termios(x.t, x.tty) == x.before
	})
	out := x.screen.String()
	if x.password != "" && strings.Contains(out, x.password) {
		x.t.Fatalf("the password was shown:\n%s", out)
	}
	return out, x.proc.Cmd.ProcessState.ExitCode()
}

// approved runs nazar in a terminal, gives the password and wants exit 0.
func (w *world) approved(extra []string, args ...string) string {
	w.t.Helper()
	x := w.inTerminal(extra, filepath.Join(bin, "nazar"), args...)
	x.answer(container.TestPassword)
	out, code := x.ended()
	if code != control.ExitOK {
		w.t.Fatalf("nazar %v: exit %d\n%s\nhelper:\n%s", args, code, out, w.read(filepath.Join(w.home, "terminal.log")))
	}
	return out
}

// serverConfig makes body the config with `nazar config edit`, the
// password given in its terminal.
func (w *world) serverConfig(body string) {
	w.t.Helper()
	src := filepath.Join(w.home, "server.yaml")
	testutil.WriteFile(w.t, src, body, 0o600)
	w.approved([]string{"EDITOR=cp " + shellQuote([]string{src}), "XDG_RUNTIME_DIR=" + w.home}, "config", "edit")
	if c := w.configCheck(); !c.Valid || c.Staged != nil {
		w.t.Fatalf("the edit is not in force: %+v", c)
	}
}

// serverKey makes the key github, its password given in the terminal.
func (w *world) serverKey() (pub string) {
	w.t.Helper()
	out := w.approved(nil, "ssh-key", "create", "github")
	testutil.WantAll(w.t, "the prompt", out, "github")
	return filepath.Join(w.sys.KeysDir(), "github.pub")
}

func TestServerAsksInTheTerminal(t *testing.T) {
	w := newWorld(t, onServer)
	w.startTerminalHelper()
	pub := w.serverKey()
	s := w.startSSHD(pub)
	w.serverConfig(keyConfig("github", "login", "use", sshPath))
	args := append(w.sshArgs(s, pub), "echo logged-in")

	t.Run("the password", func(t *testing.T) {
		x := w.inTerminal(nil, sshPath, args...)
		x.answer(container.TestPassword)
		out, code := x.ended()
		if code != 0 || !strings.Contains(out, "logged-in") {
			t.Fatalf("ssh: exit %d\n%s\n%s", code, out, w.log())
		}
		// The host's name is from the user's known_hosts, which the
		// terminal helper hands over.
		testutil.WantAll(t, "the prompt", out, `wants to use key "github"`, "login to [127.0.0.1]:")
	})
	t.Run("a wrong password", func(t *testing.T) {
		x := w.inTerminal(nil, sshPath, args...)
		x.answer("not-the-password")
		if out, code := x.ended(); code == 0 || strings.Contains(out, "logged-in") {
			t.Fatalf("ssh: exit %d\n%s", code, out)
		}
		w.wantLog([]string{"--decision", "denied"}, "github")
	})
	for name, key := range map[string]struct {
		typed  string
		signal syscall.Signal
	}{"Ctrl-C": {"\x03", syscall.SIGINT}, "Ctrl-\\": {"\x1c", syscall.SIGQUIT}} {
		t.Run(name, func(t *testing.T) {
			x := w.inTerminal(nil, sshPath, args...)
			x.asked()
			x.keys.WriteString("half" + key.typed)
			if out, code := x.ended(); code == 0 || strings.Contains(out, "logged-in") || strings.Contains(out, "half") {
				t.Fatalf("ssh: exit %d\n%s", code, out)
			}
			if got := x.proc.Cmd.ProcessState.Sys().(syscall.WaitStatus).Signal(); got != key.signal {
				t.Fatalf("ssh ended by %v, want %v", got, key.signal)
			}
		})
	}
	t.Run("Ctrl-C under a shell", func(t *testing.T) {
		// The shell takes the terminal back as ssh dies: what it edits its
		// line with, and what the next command gets, are as they were. In
		// V=$(…) the shell gets the signal too, and does not wait for ssh to
		// end: for the last five ssh outlives it.
		x := w.inTerminal([]string{"PS1=ready> ", "TERM=dumb"}, "/bin/bash", "--norc", "--noprofile", "-i")
		ssh := shellQuote(append([]string{sshPath}, args...))
		const tries = 15
		for i := range tries {
			line := ssh
			switch {
			case i >= 10:
				line = "V=$(env --ignore-signal=INT " + ssh + " 2>/dev/null)"
			case i >= 5:
				line = "V=$(" + ssh + ")"
			}
			at := strings.Count(x.screen.String(), "Password:")
			x.keys.WriteString(line + "\r")
			testutil.WaitFor(t, 30*time.Second, "the prompt", func() bool { return strings.Count(x.screen.String(), "Password:") > at })
			x.keys.WriteString("\x03")
			testutil.WaitFor(t, 30*time.Second, "the shell", func() bool {
				now := pty.Termios(t, x.tty)
				return *now != x.before && now.Lflag&unix.ISIG != 0 && now.Cc[unix.VSUSP] != 0 // readline's own
			})
			x.keys.WriteString(fmt.Sprintf("echo typed; stty -a | tr ';' '\\n' | grep -c -w -- '-echo\\|-icanon'; echo end-%d-$((1+1))\r", i))
			end := fmt.Sprintf("end-%d-2", i)
			testutil.WaitFor(t, 30*time.Second, end, func() bool { return strings.Contains(x.screen.String(), end) })
		}
		if out := x.screen.String(); strings.Count(out, "typed\r\n0\r\n") != tries {
			t.Fatalf("a command after Ctrl-C found the terminal changed:\n%s", out)
		}
	})
	t.Run("sftp", func(t *testing.T) {
		// Its ssh ignores Ctrl-C's signal, and sftp ends it: that is no job in
		// the background.
		sftp := []string{"-s", "/usr/lib/openssh/sftp-server", "-F", "/dev/null", "-i", pub, "-P", fmt.Sprint(s.Port),
			"-o", "IdentityAgent=" + w.sys.AgentSocket(), "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=" + w.kh,
			"-o", "StrictHostKeyChecking=yes", testutil.CurrentUser(t) + "@127.0.0.1"}
		x := w.inTerminal([]string{"TERM=dumb"}, "/usr/bin/sftp", sftp...)
		x.answer(container.TestPassword)
		testutil.WaitFor(t, 30*time.Second, "sftp to log in", func() bool { return strings.Contains(x.screen.String(), "sftp> ") })
		x.keys.WriteString("bye\r")
		if out, code := x.ended(); code != 0 {
			t.Fatalf("sftp: exit %d\n%s\n%s", code, out, w.log())
		}
		x = w.inTerminal([]string{"TERM=dumb"}, "/usr/bin/sftp", sftp...)
		x.asked()
		x.keys.WriteString("\x03")
		if out, code := x.ended(); code == 0 || strings.Contains(out, "sftp> ") {
			t.Fatalf("sftp after Ctrl-C: exit %d\n%s", code, out)
		}
	})
	t.Run("two at once", func(t *testing.T) {
		// The second waits for the first, for as long as it takes.
		first := w.inTerminal(nil, sshPath, args...)
		first.asked()
		second := w.inTerminal(nil, sshPath, args...)
		time.Sleep(11 * time.Second)
		if second.proc.Gone() || strings.Contains(second.screen.String(), "Password:") {
			t.Fatalf("the second did not wait:\n%s", second.screen.String())
		}
		for _, x := range []*termRun{first, second} {
			x.answer(container.TestPassword)
			if out, code := x.ended(); code != 0 || !strings.Contains(out, "logged-in") {
				t.Fatalf("ssh: exit %d\n%s\n%s", code, out, w.log())
			}
		}
	})
	t.Run("started with & by a script", func(t *testing.T) {
		// The script goes on reading the terminal: no prompt, and the line
		// typed for it is its own.
		x := w.inTerminal(nil, "/bin/bash", "-c", shellQuote(append([]string{sshPath}, args...))+` & wait $!; echo "ssh ended"; read -r line; echo "read:$line"`)
		testutil.WaitFor(t, 30*time.Second, "ssh to end", func() bool { return strings.Contains(x.screen.String(), "ssh ended") })
		x.keys.WriteString("a whole line\r")
		if out, _ := x.ended(); strings.Contains(out, "Password:") || strings.Contains(out, "logged-in") || !strings.Contains(out, "read:a whole line") {
			t.Fatalf("the script's terminal:\n%s", out)
		}
		w.wantLog(nil, "runs in the background of its terminal")
	})
	t.Run("the script ends under the prompt", func(t *testing.T) {
		// The shell takes the terminal, and ssh is left in the background:
		// the prompt goes at once. This ssh has SIGINT as it was, so it was
		// in the foreground when the prompt came up.
		x := w.inTerminal([]string{"PS1=ready> ", "TERM=dumb"}, "/bin/bash", "--norc", "--noprofile", "-i")
		end := filepath.Join(w.home, "script-ends")
		script := "env --default-signal=INT " + shellQuote(append([]string{sshPath}, args...)) + " & until [ -e " + end + " ]; do sleep 0.05; done"
		x.keys.WriteString(shellQuote([]string{"/bin/bash", "-c", script}) + "\r")
		x.asked()
		if len(textAgents(t)) != 1 {
			t.Fatalf("polkit's text agents at the prompt: %v", textAgents(t))
		}
		testutil.WriteFile(t, end, "", 0o600)
		testutil.WaitFor(t, 3*time.Second, "the prompt to go", func() bool { return len(textAgents(t)) == 0 })
		x.keys.WriteString("echo typed-$((1+1))\r")
		testutil.WaitFor(t, 10*time.Second, "the shell to run the next line", func() bool { return strings.Contains(x.screen.String(), "typed-2") })
	})
	t.Run("an ssh with a session", func(t *testing.T) {
		// What an ssh too old to say that it forwards the agent looks like: it
		// sends the keys to the other machine, though the terminal reads lines.
		x := w.inTerminal(nil, sshPath, append(args[:len(args)-1:len(args)-1], "echo open; sleep 60")...)
		x.answer(container.TestPassword)
		testutil.WaitFor(t, 30*time.Second, "the session", func() bool { return strings.Contains(x.screen.String(), "open") })
		pid := x.proc.Cmd.Process.Pid
		st, err := procfs.ReadStat(pid)
		if err != nil {
			t.Fatal(err)
		}
		_, err = asker.New().Login(t.Context(), platform.ProcessRef{PID: pid, Generation: procfs.Generation(st.StartTicks)})
		if err == nil || !strings.Contains(err.Error(), "another program is reading the keys") {
			t.Fatalf("a prompt in the terminal of an open ssh session: %v", err)
		}
	})
	// Without -n: these have the terminal as their standard input, as the
	// ones a person types do.
	typed := slices.Clip(slices.DeleteFunc(slices.Clone(args[:len(args)-1]), func(a string) bool { return a == "-n" }))
	twoPrompts := func(x *termRun) {
		t.Helper()
		for n := range 2 {
			x.askedTimes(n + 1)
			x.answer(container.TestPassword)
		}
		if out, code := x.ended(); code != 0 || !strings.Contains(out, "logged-in") {
			t.Fatalf("ssh: exit %d\n%s\n%s", code, out, w.log())
		}
	}
	t.Run("ssh piped into ssh", func(t *testing.T) {
		// The first ssh is logged in and reads the terminal: a password typed
		// for the second would go to the first one's host.
		got := filepath.Join(t.TempDir(), "got")
		first := shellQuote(append([]string{sshPath}, append(typed, "echo first-in; timeout 5 cat >"+got)...))
		second := shellQuote(append([]string{sshPath}, append(typed, "cat; echo second-in")...))
		x := w.inTerminal(nil, "/bin/bash", "-c", first+" | { until [ -e "+got+" ]; do sleep 0.05; done; "+second+"; }")
		x.answer(container.TestPassword)
		testutil.WaitFor(t, 30*time.Second, "the first ssh to log in", func() bool { _, err := os.Stat(got); return err == nil })
		testutil.Poll(3*time.Second, 50*time.Millisecond, func() bool { return strings.Count(x.screen.String(), "Password:") > 1 || x.proc.Gone() })
		if strings.Count(x.screen.String(), "Password:") > 1 {
			x.answer(container.TestPassword)
		}
		out, code := x.ended()
		if code == 0 || strings.Count(out, "Password:") != 1 || strings.Contains(out, "second-in") {
			t.Errorf("exit %d\n%s", code, out)
		}
		if sent := w.read(got); sent != "" {
			t.Errorf("the first host got %q", sent)
		}
		w.wantLog([]string{"--decision", "error"}, "another program is reading the keys")
	})
	t.Run("ssh </dev/null piped into ssh", func(t *testing.T) {
		first := shellQuote(append([]string{sshPath}, append(typed, "echo logged-in")...))
		second := shellQuote(append([]string{sshPath}, append(typed, "cat")...))
		twoPrompts(w.inTerminal(nil, "/bin/bash", "-c", first+" </dev/null | "+second))
	})
	t.Run("ProxyJump", func(t *testing.T) {
		// The ssh that waits for the jump has the terminal too, and reads
		// nothing yet. -J hands the jump's ssh the config file alone.
		config := filepath.Join(w.home, "jump-config")
		testutil.WriteFile(t, config, fmt.Sprintf("Host *\nPort %d\nIdentityFile %s\nIdentityAgent %s\nIdentitiesOnly yes\nUserKnownHostsFile %s\nStrictHostKeyChecking yes\n",
			s.Port, pub, w.sys.AgentSocket(), w.kh), 0o600)
		host := testutil.CurrentUser(t) + "@127.0.0.1"
		twoPrompts(w.inTerminal(nil, sshPath, "-F", config, "-J", host, host, "echo logged-in"))
	})
	t.Run("no terminal", func(t *testing.T) {
		if out, code := w.ssh(s, pub, "echo logged-in"); code == 0 {
			t.Fatalf("ssh with no terminal logged in:\n%s", out)
		}
		w.wantLog(nil, "the program that asked has no terminal")
	})
}

// nazar itself is asked for as ssh is: in the foreground, and not as a job
// a script starts with &. It is a Go program, which has the signals of such
// a job in its own way.
func TestServerGet(t *testing.T) {
	const value = "nazar-e2e-value-51d0"
	w := newWorld(t, onServer)
	w.startTerminalHelper()
	nazar := filepath.Join(bin, "nazar")
	add := w.inTerminal(nil, "/bin/bash", "-c", "printf %s "+value+" | "+nazar+" secret add API")
	add.answer(container.TestPassword)
	if out, code := add.ended(); code != 0 {
		t.Fatalf("secret add: exit %d\n%s", code, out)
	}
	w.serverConfig("apiVersion: nazar/v1\nkind: Config\nsecrets:\n  API:\n    deliver: [stdout]\n    rules:\n      - apps: [any]\n        gate: login\n        scope: use\n")
	if out := w.approved(nil, "get", "API"); !strings.Contains(out, value) {
		t.Fatalf("nazar get in the foreground:\n%s", out)
	}
	x := w.inTerminal(nil, "/bin/bash", "-c", nazar+` get API & wait $!; echo "get ended"; read -r line; echo "read:$line"`)
	testutil.WaitFor(t, 30*time.Second, "nazar get to end", func() bool {
		out := x.screen.String()
		return strings.Contains(out, "get ended") || strings.Contains(out, "Password:")
	})
	x.keys.WriteString("a whole line\r")
	if out, _ := x.ended(); strings.Contains(out, "Password:") || strings.Contains(out, value) || !strings.Contains(out, "read:a whole line") {
		t.Fatalf("the script's terminal:\n%s", out)
	}
	w.wantLog(nil, "runs in the background of its terminal")
}

// textAgents are the running pkttyagent processes.
func textAgents(t *testing.T) (pids []int) {
	t.Helper()
	all, err := procfs.PIDs()
	if err != nil {
		t.Fatal(err)
	}
	for _, pid := range all {
		if comm, err := os.ReadFile(procfs.Path(pid, "comm")); err == nil && string(comm) == "pkttyagent\n" {
			pids = append(pids, pid)
		}
	}
	return pids
}

// Without the terminal helper the login gate says what to start, and a
// rule with no gate needs nothing at all. Once the helper is there the same
// command asks at once: nobody refused anything.
func TestServerWithoutAnyHelper(t *testing.T) {
	w := newWorld(t, onServer)
	helper := w.startTerminalHelper()
	pub := w.serverKey()
	s := w.startSSHD(pub)
	w.approved(nil, "ssh-key", "rule", "add", "github", "--apps", "any", "--gate", "none", "--allow-loosen-access")
	w.approved(nil, "ssh-key", "create", "other")
	helper.Stop(os.Kill, 0)
	w.wantLogin(s, pub)
	const start = "systemctl --user start nazar-terminal.service"
	x := w.inTerminal(nil, filepath.Join(bin, "nazar"), "ssh-key", "create", "second")
	if out, code := x.ended(); code != control.ExitError || !strings.Contains(out, start) {
		t.Fatalf("create with no helper: exit %d\n%s", code, out)
	}
	// A change to the rules stays staged (exit 4), and nobody denied it.
	notAsked := func(when, out string, code int, why string) {
		t.Helper()
		if code != control.ExitStaged || !strings.Contains(out, why) || strings.Contains(out, "denied") {
			t.Fatalf("%s: exit %d, want %d and %q\n%s", when, code, control.ExitStaged, why, out)
		}
	}
	loosen := []string{"ssh-key", "rule", "add", "other", "--apps", "path:/usr/local/bin/one", "--gate", "none", "--allow-loosen-access"}
	out, code := w.inTerminal(nil, filepath.Join(bin, "nazar"), loosen...).ended()
	notAsked("rule add with no helper", out, code, start)
	out, code = w.inTerminal(nil, filepath.Join(bin, "nazar"), "config", "apply").ended()
	notAsked("config apply with no helper", out, code, start)
	w.startTerminalHelper()
	out, code = w.nazar("config", "apply")
	notAsked("config apply with no terminal", out, code, "has no terminal")
	w.approved(nil, "config", "apply")
	loosen[5] = "path:/usr/local/bin/two"
	out, code = w.nazar(loosen...)
	notAsked("rule add with no terminal", out, code, "has no terminal")
	w.approved(nil, "config", "apply")
	if out, code := w.nazar("ssh-key", "create", "second"); code != control.ExitError || !strings.Contains(out, "has no terminal") {
		t.Fatalf("create with no terminal: exit %d\n%s", code, out)
	}
	w.approved(nil, "ssh-key", "create", "second")
}

// A key made with --always-ask is usable where there is no screen to lock:
// every use asks.
func TestServerAlwaysAskKey(t *testing.T) {
	w := newWorld(t, onServer)
	w.startTerminalHelper()
	w.approved(nil, "ssh-key", "create", "github", "--always-ask")
	pub := filepath.Join(w.sys.KeysDir(), "github.pub")
	s := w.startSSHD(pub)
	w.approved(nil, "ssh-key", "rule", "add", "github", "--apps", "path:"+sshPath, "--gate", "login", "--allow-loosen-access")
	x := w.inTerminal(nil, sshPath, append(w.sshArgs(s, pub), "echo logged-in")...)
	x.answer(container.TestPassword)
	if out, code := x.ended(); code != 0 || !strings.Contains(out, "logged-in") {
		t.Fatalf("ssh: exit %d\n%s\n%s", code, out, w.log())
	}
}
