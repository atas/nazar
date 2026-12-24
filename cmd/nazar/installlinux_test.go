package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/peertrust"
	"github.com/atas/nazar/internal/testutil"
)

// ~/.nazar is a private folder of four links into the state and run
// folders, so the paths in ssh configs keep working (design 15.2). Nothing
// of the old per-user unit is written.
func TestLinuxInstallMakesTheHomeLinks(t *testing.T) {
	l := newInstalledLinux(t)
	l.mustRun(t, "install")
	root := layout.Root(l.home)
	fi, err := os.Lstat(root)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("~/.nazar: %v %v", fi, err)
	}
	sys := l.a.system()
	for name, want := range map[string]string{
		"config": filepath.Join(l.state(), "config"),
		"keys":   filepath.Join(l.state(), "keys"),
		"log":    filepath.Join(l.state(), "log"),
		"run":    sys.Run,
	} {
		if got, err := os.Readlink(filepath.Join(root, name)); err != nil || got != want {
			t.Errorf("%s -> %q %v, want %q", name, got, err, want)
		}
	}
	if ents, _ := os.ReadDir(root); len(ents) != 4 {
		t.Errorf("~/.nazar holds %d entries, want the four links", len(ents))
	}
	for _, p := range []string{l.oldUnitPath(), l.oldAutostartPath(), filepath.Join(l.home, "Library")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s was written", p)
		}
	}
	if len(l.launchctl) != 0 || len(l.sysctl) != 0 || len(l.sys) != 0 {
		t.Fatalf("launchctl %q, system systemctl %q, commands %q", l.launchctl, l.sysctl, l.sys)
	}
	out := l.out.String()
	for _, want := range []string{"installed\n", "  agent " + l.a.agentUnitForTest() + " (a system service, running as the nazar user)\n", "  session helper nazar-session.service"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// Again: it repairs. A link that points elsewhere is put right.
	if err := os.Remove(filepath.Join(root, "keys")); err != nil {
		t.Fatal(err)
	}
	testutil.Symlink(t, "/somewhere/else", filepath.Join(root, "keys"))
	if err := os.Remove(filepath.Join(root, "run")); err != nil {
		t.Fatal(err)
	}
	l.mustRun(t, "install")
	if got, _ := os.Readlink(filepath.Join(root, "keys")); got != filepath.Join(l.state(), "keys") {
		t.Errorf("keys -> %q after a repair", got)
	}
	if got, _ := os.Readlink(filepath.Join(root, "run")); got != sys.Run {
		t.Errorf("run -> %q after a repair", got)
	}
}

// agentUnitForTest is the unit install names for this CLI's own uid.
func (a *app) agentUnitForTest() string { return agentInstance(a.uid()) }

// Without the machine's part, or with one that is another version's,
// `nazar install` changes nothing and prints the sudo line.
func TestLinuxInstallRefusesWithoutTheSystemPart(t *testing.T) {
	t.Run("nothing installed", func(t *testing.T) {
		l := newLinuxInstall(t)
		want := "nazar: install: nazar is not installed on this machine yet; run: sudo " + l.cli + " install --system\n"
		if code := l.run("install"); code != control.ExitError || l.errb.String() != want {
			t.Fatalf("exit %d\n%q\nwant\n%q", code, l.errb, want)
		}
		l.userWroteNothing()
	})
	t.Run("another version installed", func(t *testing.T) {
		l := newInstalledLinux(t)
		// An upgrade put a new CLI in the user's folder. The machine
		// still has the old one, and its agent would refuse this CLI.
		l.cli, l.agent = l.programs(filepath.Join(filepath.Dir(filepath.Dir(l.cli)), "nazar-2.0"))
		want := "nazar: install: the nazar installed on this machine is not this one (an upgrade?); run: sudo " + l.cli + " install --system\n"
		if code := l.run("install"); code != control.ExitError || l.errb.String() != want {
			t.Fatalf("exit %d\n%q\nwant\n%q", code, l.errb, want)
		}
		l.userWroteNothing()
		// After the sudo line it goes through.
		l.systemInstall()
		l.asUser()
		l.mustRun(t, "install")
	})
	t.Run("a record the user could write", func(t *testing.T) {
		l := newInstalledLinux(t)
		if err := os.Chmod(peertrust.File(l.lib()), 0o666); err != nil {
			t.Fatal(err)
		}
		if code := l.run("install"); code != control.ExitError || !strings.Contains(l.errb.String(), "writable by others") || !strings.Contains(l.errb.String(), "sudo "+l.cli+" install --system") {
			t.Fatalf("exit %d %q", code, l.errb)
		}
		l.userWroteNothing()
	})
	t.Run("installed for someone else only", func(t *testing.T) {
		l := newInstalledLinux(t)
		if err := os.RemoveAll(l.state()); err != nil {
			t.Fatal(err)
		}
		want := "nazar: install: nazar is not set up for you on this machine yet; run: sudo " + l.cli + " install --system\n"
		if code := l.run("install"); code != control.ExitError || l.errb.String() != want {
			t.Fatalf("exit %d\n%q\nwant\n%q", code, l.errb, want)
		}
		l.userWroteNothing()
	})
}

func TestLinuxInstallSystemctlOrder(t *testing.T) {
	l := newInstalledLinux(t)
	l.mustRun(t, "install")
	want := []string{"disable --now nazar-agent.service", "daemon-reload", "start nazar-session.service", "is-active graphical-session.target"}
	if strings.Join(l.systemctl, "|") != strings.Join(want, "|") {
		t.Fatalf("systemctl --user %q, want %q", l.systemctl, want)
	}
	// The stub agent comes up on the start, so this request came after it.
	r := l.requests()
	if len(r) != 1 || r[0].Command != control.CmdStatus {
		t.Fatalf("requests %+v", r)
	}
	if strings.Contains(l.out.String(), "warning") {
		t.Fatalf("the target is active, yet install warns:\n%s", l.out)
	}
}

// The helper's unit is started at login by graphical-session.target, and
// desktops such as Xfce, MATE, sway, i3 and Hyprland may never activate
// it. There the autostart entry starts it, on the desktops that run
// autostart entries; sway, Hyprland and other window managers run none.
// install started the helper itself, so everything looks fine until the
// next login: it says so, and still exits 0, when the target is not active
// in this session. The command it gives passes WAYLAND_DISPLAY to systemd
// and then starts the helper, chained in one shell: sway's exec and
// Hyprland's exec-once start each command without waiting, so on two lines
// the start can win, and the helper keeps the environment it started with.
func TestLinuxInstallWarnsWithoutGraphicalSessionTarget(t *testing.T) {
	l := newInstalledLinux(t)
	l.failOnCall = "is-active graphical-session.target"
	l.mustRun(t, "install")
	const want = "  warning: graphical-session.target is not active in this session, so at your next login only the autostart entry /etc/xdg/autostart/nazar-session.desktop starts nazar-session.service, which shows nazar's dialogs: Xfce, MATE, Cinnamon and i3 with dex run it; sway, Hyprland and other window managers don't, so add this to their startup commands as one command, which starts the helper only once systemd has the display: sh -c 'dbus-update-activation-environment --systemd WAYLAND_DISPLAY && systemctl --user start nazar-session.service'\n"
	if !strings.Contains(l.out.String(), want) {
		t.Fatalf("output lacks the warning:\n%s", l.out)
	}
	if !strings.HasPrefix(l.out.String(), "installed\n") {
		t.Fatalf("the install itself is not reported:\n%s", l.out)
	}
	l = newInstalledLinux(t)
	l.failOnCall = "is-active graphical-session.target"
	l.mustRun(t, "--json", "install")
	var out LinuxInstallation
	if err := json.Unmarshal(l.out.Bytes(), &out); err != nil {
		t.Fatalf("%v:\n%s", err, l.out)
	}
	if out.Warning != strings.TrimSuffix(strings.TrimPrefix(want, "  warning: "), "\n") {
		t.Fatalf("warning field %q", out.Warning)
	}
}

func TestLinuxInstallWaitsForTheAgent(t *testing.T) {
	// It never answers: install says so after 10 s, and names the system
	// unit's log, not a user unit's.
	l := newInstalledLinux(t)
	l.noAgent = true
	var slept time.Duration
	l.a.sleep = func(d time.Duration) { slept += d }
	if code := l.run("install"); code != control.ExitError || !strings.Contains(l.errb.String(), "journalctl -u "+l.a.agentUnitForTest()) || strings.Contains(l.errb.String(), "--user") {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	if slept != 10*time.Second {
		t.Fatalf("waited %v, want 10s", slept)
	}
	// It comes up a while later: install waits for it.
	l = newInstalledLinux(t)
	l.noAgent = true
	slept = 0
	l.a.sleep = func(d time.Duration) {
		slept += d
		if slept == 2*time.Second {
			l.startAgent()
		}
	}
	l.mustRun(t, "install")
	if slept != 2*time.Second {
		t.Fatalf("waited %v", slept)
	}
}

func TestLinuxInstallSystemctlFails(t *testing.T) {
	for _, call := range []string{"daemon-reload", "start nazar-session.service"} {
		l := newInstalledLinux(t)
		l.failOnCall = call
		if code := l.run("install"); code != control.ExitError || !strings.Contains(l.errb.String(), "boom") {
			t.Fatalf("%s: exit %d %q", call, code, l.errb)
		}
		if l.systemctl[len(l.systemctl)-1] != call {
			t.Fatalf("%s: went on: %q", call, l.systemctl)
		}
	}
}

func TestLinuxInstallLinks(t *testing.T) {
	l := newInstalledLinux(t)
	target := filepath.Join(l.lib(), "nazar")
	l.mustRun(t, "--json", "install")
	for _, n := range []string{"nazar", "nazar-sign-git", "git-credential-nazar"} {
		if tgt, err := os.Readlink(filepath.Join(l.binDir(), n)); err != nil || tgt != target {
			t.Fatalf("%s -> %q, %v", n, tgt, err)
		}
	}
	var inst LinuxInstallation
	if err := json.Unmarshal(l.out.Bytes(), &inst); err != nil || inst.Kind != "Installation" || inst.Unit != "nazar-session.service" ||
		inst.Agent != l.a.agentUnitForTest() || inst.Root != layout.Root(l.home) || len(inst.Links) != 3 || inst.PathHint == "" || inst.Moved != "" || inst.Uninstalled {
		t.Fatalf("%+v %v", inst, err)
	}
	// Again: links to the CLI are replaced, not refused.
	l.mustRun(t, "install")
	// Links the old install left, to a version's folder that may be gone
	// by now, are taken over.
	for _, n := range []string{"nazar", "nazar-sign-git", "git-credential-nazar"} {
		p := filepath.Join(l.binDir(), n)
		os.Remove(p)
		testutil.Symlink(t, "/home/bob/.local/lib/nazar/0.1.6/nazar", p)
	}
	l.mustRun(t, "install")
	for _, n := range []string{"nazar", "nazar-sign-git", "git-credential-nazar"} {
		if tgt, err := os.Readlink(filepath.Join(l.binDir(), n)); err != nil || tgt != target {
			t.Fatalf("over old links: %s -> %q, %v", n, tgt, err)
		}
	}
	// A folder of its own.
	other := filepath.Join(l.home, "bin")
	l.mustRun(t, "install", "--bin-dir", other)
	if tgt, err := os.Readlink(filepath.Join(other, "nazar")); err != nil || tgt != target {
		t.Fatalf("--bin-dir: %q %v", tgt, err)
	}
	if code := l.run("install", "--bin-dir", "rel"); code != control.ExitUsage {
		t.Fatalf("relative --bin-dir: exit %d", code)
	}
}

// What is at a link's place and isn't nazar's is the user's: install says
// so before it writes anything.
func TestLinuxInstallNeverClobbersTheUsersFiles(t *testing.T) {
	for name, mk := range map[string]func(p string) error{
		"a file":          func(p string) error { return os.WriteFile(p, []byte("my script"), 0o755) },
		"a foreign link":  func(p string) error { return os.Symlink("/usr/local/bin/other", p) },
		"a relative link": func(p string) error { return os.Symlink("nazar", p) },
	} {
		l := newInstalledLinux(t)
		if err := os.MkdirAll(l.binDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		mine := filepath.Join(l.binDir(), "nazar-sign-git")
		if err := mk(mine); err != nil {
			t.Fatal(err)
		}
		before, _ := os.Lstat(mine)
		if code := l.run("install"); code != control.ExitError || !strings.Contains(l.errb.String(), "not a nazar link") {
			t.Fatalf("%s: exit %d %q", name, code, l.errb)
		}
		after, err := os.Lstat(mine)
		if err != nil || !os.SameFile(before, after) {
			t.Fatalf("%s: it changed: %v", name, err)
		}
		for _, p := range []string{layout.Root(l.home), filepath.Join(l.binDir(), "nazar")} {
			if _, err := os.Lstat(p); err == nil {
				t.Fatalf("%s: %s was written", name, p)
			}
		}
		if len(l.systemctl) != 0 {
			t.Fatalf("%s: systemctl %q", name, l.systemctl)
		}
	}
}

func TestLinuxInstallNoLinks(t *testing.T) {
	l := newInstalledLinux(t)
	l.mustRun(t, "--json", "install", "--no-links")
	if _, err := os.Lstat(l.binDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("bin folder: %v", err)
	}
	var inst LinuxInstallation
	if err := json.Unmarshal(l.out.Bytes(), &inst); err != nil || inst.Links == nil || len(inst.Links) != 0 || inst.PathHint != "" {
		t.Fatalf("%s %v", l.out, err)
	}
	if code := l.run("install", "--no-links", "--bin-dir", "/x"); code != control.ExitUsage {
		t.Fatalf("--no-links --bin-dir: exit %d", code)
	}
}

func TestLinuxInstallRefusesAsRoot(t *testing.T) {
	l := newInstalledLinux(t)
	l.a.euid = func() int { return 0 }
	if code := l.run("install"); code != control.ExitError || !strings.HasPrefix(l.errb.String(), "nazar: install: run it as yourself") {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	l.userWroteNothing()
}

// The per-user agent of the old install is stopped and its unit and
// autostart entry go: design 15 has one mode.
func TestLinuxInstallRemovesTheOldUserAgent(t *testing.T) {
	l := newInstalledLinux(t)
	testutil.WriteFile(t, l.oldUnitPath(), "[Service]\nExecStart=/old/nazar-agent\n", 0o644)
	testutil.WriteFile(t, l.oldAutostartPath(), "[Desktop Entry]\n", 0o644)
	l.mustRun(t, "install")
	if len(l.systemctl) == 0 || l.systemctl[0] != "disable --now nazar-agent.service" {
		t.Fatalf("systemctl --user %q", l.systemctl)
	}
	for _, p := range []string{l.oldUnitPath(), l.oldAutostartPath()} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", p, err)
		}
	}
	// An old agent that can't be stopped still runs: nothing changes.
	l = newInstalledLinux(t)
	testutil.WriteFile(t, l.oldUnitPath(), "[Service]\n", 0o644)
	l.failOnCall = "disable --now nazar-agent.service"
	if code := l.run("install"); code != control.ExitError || !strings.Contains(l.errb.String(), "can't stop the old nazar-agent.service") {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	if _, err := os.Lstat(l.oldUnitPath()); err != nil {
		t.Errorf("the old unit went: %v", err)
	}
	for _, p := range []string{layout.Root(l.home), l.binDir()} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s was written", p)
		}
	}
	// No old unit: systemctl knows no such unit, and that is fine.
	l = newInstalledLinux(t)
	l.failOnCall = "disable --now nazar-agent.service"
	l.mustRun(t, "install")
}

// The old install's ~/.nazar is a real folder with the vault in it. It is
// moved aside whole, never deleted and never written into, and install
// says it can be deleted.
func TestLinuxInstallMovesTheOldFolder(t *testing.T) {
	l := newInstalledLinux(t)
	root := layout.Root(l.home)
	testutil.WriteFile(t, filepath.Join(root, "install.json"), "{}", 0o644)
	testutil.WriteFile(t, filepath.Join(root, "vault", "6b6579.item"), "blob", 0o600)
	testutil.WriteFile(t, filepath.Join(root, "config", "config.yaml"), "version: 1\n", 0o600)
	testutil.WriteFile(t, filepath.Join(root, "keys", "github.pub"), "ssh-key", 0o644)
	before := fileTree(t, root)
	l.mustRun(t, "install")
	moved := root + ".v1"
	if got := fileTree(t, moved); got != before {
		t.Fatalf("the old folder changed on the way:\n%s\nwas:\n%s", got, before)
	}
	if got, err := os.Readlink(filepath.Join(root, "config")); err != nil || got != filepath.Join(l.state(), "config") {
		t.Fatalf("config -> %q %v", got, err)
	}
	if want := "  the old install's folder is now " + moved + "; it still holds the old vault, so delete it once this setup works: rm -rf " + moved + "\n"; !strings.Contains(l.out.String(), want) {
		t.Fatalf("output lacks %q:\n%s", want, l.out)
	}
	// Run again: the new folder is not an old one, and nothing moves.
	l.mustRun(t, "--json", "install")
	var inst LinuxInstallation
	if err := json.Unmarshal(l.out.Bytes(), &inst); err != nil || inst.Moved != "" {
		t.Fatalf("%s %v", l.out, err)
	}

	// ~/.nazar.v1 is taken: nothing is overwritten and nothing changes.
	l = newInstalledLinux(t)
	root = layout.Root(l.home)
	testutil.WriteFile(t, filepath.Join(root, "vault", "6b6579.item"), "blob", 0o600)
	testutil.WriteFile(t, filepath.Join(root+".v1", "keep"), "mine", 0o600)
	before = fileTree(t, l.home)
	if code := l.run("install"); code != control.ExitError || !strings.Contains(l.errb.String(), root+".v1 exists already") {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	if got := fileTree(t, l.home); got != before {
		t.Fatalf("the home changed:\n%s\nwas:\n%s", got, before)
	}
	if len(l.systemctl) != 0 {
		t.Fatalf("systemctl %q", l.systemctl)
	}
}

// In ~/.nazar only links are replaced. A real file or folder under one of
// the four names makes the folder an old install's, which is moved aside
// with the file in it; a file of the user's under another name stays.
func TestLinuxInstallReplacesOnlyLinks(t *testing.T) {
	l := newInstalledLinux(t)
	root := layout.Root(l.home)
	l.mustRun(t, "install")
	testutil.WriteFile(t, filepath.Join(root, "notes.txt"), "mine", 0o600)
	l.mustRun(t, "install")
	if b, err := os.ReadFile(filepath.Join(root, "notes.txt")); err != nil || string(b) != "mine" {
		t.Fatalf("the user's file: %q %v", b, err)
	}
	if _, err := os.Lstat(root + ".v1"); err == nil {
		t.Fatal("a folder of links was moved aside")
	}
	// A real file where a link goes.
	if err := os.Remove(filepath.Join(root, "log")); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(root, "log", "audit.log"), "old entries", 0o600)
	l.mustRun(t, "install")
	if b, err := os.ReadFile(filepath.Join(root+".v1", "log", "audit.log")); err != nil || string(b) != "old entries" {
		t.Fatalf("the real folder was not kept: %q %v", b, err)
	}
	if got, err := os.Readlink(filepath.Join(root, "log")); err != nil || got != filepath.Join(l.state(), "log") {
		t.Fatalf("log -> %q %v", got, err)
	}
	// ~/.nazar itself a link, or a file: refused, untouched.
	for name, mk := range map[string]func(){
		"a link": func() { os.Symlink(l.home, root) },
		"a file": func() { os.WriteFile(root, []byte("x"), 0o600) },
	} {
		l := newInstalledLinux(t)
		root = layout.Root(l.home)
		mk()
		before, _ := os.Lstat(root)
		if code := l.run("install"); code != control.ExitError || !strings.Contains(l.errb.String(), "is not a folder") {
			t.Fatalf("%s: exit %d %q", name, code, l.errb)
		}
		if after, err := os.Lstat(root); err != nil || !os.SameFile(before, after) {
			t.Fatalf("%s: it changed: %v", name, err)
		}
		if len(l.systemctl) != 0 {
			t.Fatalf("%s: systemctl %q", name, l.systemctl)
		}
	}
}

// A nil seam refuses the command, as a nil launchctl does.
func TestLinuxInstallNilSeamsRefuse(t *testing.T) {
	for name, clear := range map[string]func(a *app){
		"systemctl":  func(a *app) { a.systemctl = nil },
		"euid":       func(a *app) { a.euid = nil },
		"executable": func(a *app) { a.executable = nil },
	} {
		l := newInstalledLinux(t)
		clear(l.a)
		if code := l.run("install"); code != control.ExitError || !strings.Contains(l.errb.String(), "not available in this build") {
			t.Fatalf("%s: exit %d %q", name, code, l.errb)
		}
		l.userWroteNothing()
	}
	for name, clear := range map[string]func(a *app){
		"sysCommand":      func(a *app) { a.sysCommand = nil },
		"euid":            func(a *app) { a.euid = nil },
		"sysSystemctl":    func(a *app) { a.sysSystemctl = nil },
		"chown":           func(a *app) { a.chown = nil },
		"getent":          func(a *app) { a.getent = nil },
		"oldAgentAnswers": func(a *app) { a.oldAgentAnswers = nil },
		"executable":      func(a *app) { a.executable = nil },
	} {
		l := newLinuxInstall(t)
		l.a.euid = func() int { return 0 }
		clear(l.a)
		if code := l.run("install", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), "not available in this build") {
			t.Fatalf("--system %s: exit %d %q", name, code, l.errb)
		}
		l.systemWroteNothing()
	}
}

// ---- nazar uninstall, as the user ----

func TestLinuxUninstall(t *testing.T) {
	l := newInstalledLinux(t)
	l.mustRun(t, "install")
	root := layout.Root(l.home)
	// The state is the agent's: uninstall never touches it.
	testutil.WriteFile(t, filepath.Join(l.state(), "config", "config.yaml"), "version: 1\n", 0o640)
	stateBefore := fileTree(t, l.sysPath("var"))
	libBefore := fileTree(t, l.lib())
	// Not ours, in the same folder: stays.
	mine := filepath.Join(l.binDir(), "mine")
	testutil.Symlink(t, l.cli, mine)
	l.systemctl = nil
	l.mustRun(t, "--json", "uninstall")
	if want := "stop nazar-session.service"; strings.Join(l.systemctl, "|") != want {
		t.Fatalf("systemctl --user %q, want %q", l.systemctl, want)
	}
	if len(l.sysctl) != 0 || len(l.sys) != 0 {
		t.Fatalf("system systemctl %q, commands %q", l.sysctl, l.sys)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("~/.nazar: %v", err)
	}
	for _, n := range []string{"nazar", "nazar-sign-git", "git-credential-nazar"} {
		if _, err := os.Lstat(filepath.Join(l.binDir(), n)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v", n, err)
		}
	}
	if _, err := os.Lstat(mine); err != nil {
		t.Fatalf("another link went: %v", err)
	}
	if got := fileTree(t, l.sysPath("var")); got != stateBefore {
		t.Fatalf("the state changed:\n%s\nwas:\n%s", got, stateBefore)
	}
	if got := fileTree(t, l.lib()); got != libBefore {
		t.Fatalf("the machine's part changed:\n%s", got)
	}
	var inst LinuxInstallation
	if err := json.Unmarshal(l.out.Bytes(), &inst); err != nil || !inst.Uninstalled || inst.Kind != "Installation" || len(inst.Links) != 3 ||
		!slices.Equal(inst.Kept, []string{l.state()}) || inst.Unit != "nazar-session.service" {
		t.Fatalf("%s %v", l.out, err)
	}
	// Again, with nothing left: fine.
	l.mustRun(t, "uninstall")

	// Only links go from ~/.nazar. A file of the user's stays, and so does
	// the folder; the old install's folder is named as kept.
	l = newInstalledLinux(t)
	root = layout.Root(l.home)
	l.mustRun(t, "install")
	testutil.WriteFile(t, filepath.Join(root, "notes.txt"), "mine", 0o600)
	testutil.WriteFile(t, filepath.Join(root+".v1", "vault", "6b6579.item"), "blob", 0o600)
	l.mustRun(t, "uninstall")
	if ents, _ := os.ReadDir(root); len(ents) != 1 || ents[0].Name() != "notes.txt" {
		t.Fatalf("~/.nazar holds %v", ents)
	}
	if want := "  kept " + l.state() + ", " + root + ", " + root + ".v1\n"; !strings.Contains(l.out.String(), want) {
		t.Fatalf("output lacks %q:\n%s", want, l.out)
	}
	if _, err := os.Lstat(filepath.Join(root+".v1", "vault", "6b6579.item")); err != nil {
		t.Fatalf("the old folder: %v", err)
	}
}

// A real file under one of the four names is not a link: it stays.
func TestLinuxUninstallRemovesOnlyLinks(t *testing.T) {
	l := newInstalledLinux(t)
	root := layout.Root(l.home)
	testutil.WriteFile(t, filepath.Join(root, "config", "config.yaml"), "mine", 0o600)
	testutil.Symlink(t, "/anywhere", filepath.Join(root, "keys"))
	l.mustRun(t, "uninstall")
	if b, err := os.ReadFile(filepath.Join(root, "config", "config.yaml")); err != nil || string(b) != "mine" {
		t.Fatalf("a real file went: %q %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(root, "keys")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the link stayed: %v", err)
	}
}

// A foreign link in the bin folder is the user's, under uninstall too.
func TestLinuxUninstallLeavesTheUsersLinks(t *testing.T) {
	l := newInstalledLinux(t)
	if err := os.MkdirAll(l.binDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(l.binDir(), "nazar")
	testutil.Symlink(t, "/usr/local/bin/other", mine)
	l.mustRun(t, "uninstall")
	if tgt, err := os.Readlink(mine); err != nil || tgt != "/usr/local/bin/other" {
		t.Fatalf("%q %v", tgt, err)
	}
}

// A helper that could not be stopped is still running: uninstall says so
// and removes nothing, so running it again in a session can finish the job.
func TestLinuxUninstallKeepsWhatItCouldNotStop(t *testing.T) {
	l := newInstalledLinux(t)
	l.mustRun(t, "install")
	before := fileTree(t, l.home)
	l.failOnCall = "stop nazar-session.service"
	if code := l.run("uninstall"); code != control.ExitError || !strings.Contains(l.errb.String(), "boom") || !strings.Contains(l.errb.String(), "nothing was removed") {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	if got := fileTree(t, l.home); got != before {
		t.Fatalf("the home changed:\n%s\nwas:\n%s", got, before)
	}
	// With the machine's part gone there is no unit to stop: the links go.
	if err := os.Remove(l.sysPath(testSessionRel)); err != nil {
		t.Fatal(err)
	}
	l.mustRun(t, "uninstall")
	if _, err := os.Lstat(filepath.Join(l.binDir(), "nazar")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("link: %v", err)
	}
}

func TestLinuxUninstallRefuses(t *testing.T) {
	l := newInstalledLinux(t)
	l.a.euid = func() int { return 0 }
	if code := l.run("uninstall"); code != control.ExitError || !strings.HasPrefix(l.errb.String(), "nazar: uninstall: run it as yourself") {
		t.Fatalf("root: exit %d %q", code, l.errb)
	}
	if len(l.systemctl) != 0 {
		t.Fatalf("systemctl %q", l.systemctl)
	}
	l = newInstalledLinux(t)
	l.a.systemctl = nil
	if code := l.run("uninstall"); code != control.ExitError || !strings.Contains(l.errb.String(), "not available in this build") {
		t.Fatalf("nil seam: exit %d %q", code, l.errb)
	}
}

// ---- sudo nazar install --system ----
