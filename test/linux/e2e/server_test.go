//go:build linux && linuxe2e

package e2e

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/control"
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

// asked waits for the nth password prompt on the screen.
func (x *termRun) asked() {
	x.t.Helper()
	testutil.WaitFor(x.t, 30*time.Second, "the password prompt", func() bool {
		if x.proc.Gone() {
			x.t.Fatalf("the program ended before the prompt:\n%s", x.screen.String())
		}
		return strings.Contains(x.screen.String(), "Password:")
	})
}

// answer types password at the prompt.
func (x *termRun) answer(password string) {
	x.t.Helper()
	x.asked()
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
	t.Run("Ctrl-C", func(t *testing.T) {
		x := w.inTerminal(nil, sshPath, args...)
		x.asked()
		x.keys.WriteString("half\x03")
		if out, code := x.ended(); code == 0 || strings.Contains(out, "logged-in") || strings.Contains(out, "half") {
			t.Fatalf("ssh: exit %d\n%s", code, out)
		}
	})
	t.Run("Ctrl-C under a shell", func(t *testing.T) {
		// The shell takes the terminal back as ssh dies: what it edits its
		// line with, and what the next command gets, are as they were.
		x := w.inTerminal([]string{"PS1=ready> ", "TERM=dumb"}, "/bin/bash", "--norc", "--noprofile", "-i")
		says := func(want string) {
			t.Helper()
			testutil.WaitFor(t, 30*time.Second, want, func() bool { return strings.Contains(x.screen.String(), want) })
		}
		for i := range 5 {
			at := strings.Count(x.screen.String(), "Password:")
			x.keys.WriteString(shellQuote(append([]string{sshPath}, args...)) + "\r")
			testutil.WaitFor(t, 30*time.Second, "the prompt", func() bool { return strings.Count(x.screen.String(), "Password:") > at })
			x.keys.WriteString("\x03")
			testutil.WaitFor(t, 30*time.Second, "the shell", func() bool {
				return *pty.Termios(t, x.tty) != x.before && pty.Termios(t, x.tty).Cc[unix.VSUSP] != 0 // readline's own
			})
			x.keys.WriteString(fmt.Sprintf("echo typed; stty -a | tr ';' '\\n' | grep -c -w -- '-echo\\|-icanon'; echo end-%d-$((1+1))\r", i))
			says(fmt.Sprintf("end-%d-2", i))
		}
		if out := x.screen.String(); strings.Count(out, "typed\r\n0\r\n") != 5 {
			t.Fatalf("a command after Ctrl-C found the terminal changed:\n%s", out)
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
	t.Run("no terminal", func(t *testing.T) {
		if out, code := w.ssh(s, pub, "echo logged-in"); code == 0 {
			t.Fatalf("ssh with no terminal logged in:\n%s", out)
		}
		w.wantLog(nil, "the program that asked has no terminal")
	})
}

// Without the terminal helper the login gate says what to start, and a
// rule with no gate needs nothing at all.
func TestServerWithoutAnyHelper(t *testing.T) {
	w := newWorld(t, onServer)
	helper := w.startTerminalHelper()
	pub := w.serverKey()
	s := w.startSSHD(pub)
	w.approved(nil, "ssh-key", "rule", "add", "github", "--apps", "any", "--gate", "none", "--allow-loosen-access")
	helper.Stop(os.Kill, 0)
	w.wantLogin(s, pub)
	x := w.inTerminal(nil, filepath.Join(bin, "nazar"), "ssh-key", "create", "second")
	if out, code := x.ended(); code == control.ExitOK || !strings.Contains(out, "systemctl --user start nazar-terminal.service") {
		t.Fatalf("create with no helper: exit %d\n%s", code, out)
	}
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
