package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/peertrust"
	"github.com/atas/nazar/loaders"
	linuxfiles "github.com/atas/nazar/packaging/linux"
)

// These tests drive `nazar install` on Linux through a.linux and seams, so
// they run on every OS. Nothing here runs systemctl, udevadm, useradd,
// groupadd, gpasswd, getent or sudo, changes an owner, opens a TPM or
// touches /usr, /etc, /var or a real ~/.nazar: the system root is a
// temporary folder and the home is the harness's.

const (
	testPolicyRel    = "usr/share/polkit-1/actions/dev.nazar.authenticate.policy"
	testRuleRel      = "etc/udev/rules.d/70-nazar-tpm.rules"
	testAgentUnitRel = "etc/systemd/system/nazar-agent@.service"
	testSessionRel   = "etc/systemd/user/nazar-session.service"
	testWantsRel     = "etc/systemd/user/graphical-session.target.wants/nazar-session.service"
	testAutostartRel = "etc/xdg/autostart/nazar-session.desktop"

	// The accounts of the fake user database: the nazar system user, and
	// the primary group of bob, the person who runs sudo.
	testNazarUID = 998
	testNazarGID = 997
	testBobGID   = 2000
)

// ownerRec is one call of the chown seam: the file as it was then, and the
// owner it was given.
type ownerRec struct {
	fi       os.FileInfo
	uid, gid int
}

// linuxInstall is a Linux-mode harness whose seams record: a CLI and an
// agent in a plain folder, a system root that does not exist yet, a user
// database with bob (this test's own uid, so the files of the fake home are
// his) and a tss group, a system manager and a user manager that only take
// notes, and a stub agent that comes up when the helper's unit is started,
// so a status request proves the wait came after it.
type linuxInstall struct {
	*harness
	t       *testing.T
	cli     string
	agent   string
	sysRoot string
	uid     int // bob's
	// What the seams saw: systemctl --user, the system's systemctl, the
	// programs install --system ran, the socket it probed, the owners it set.
	systemctl []string
	sysctl    []string
	sys       []string
	probed    []string
	owners    []ownerRec
	// db is the user database, by "passwd:<key>" and "group:<name>".
	db map[string]string
	// sysFail names the commands (by argv0) that fail, failOnCall the
	// systemctl --user call and sysctlFail the system one that does;
	// noAgent: starting the helper brings up no agent; oldAgent: the old
	// install's control socket answers.
	sysFail    map[string]bool
	failOnCall string
	sysctlFail string
	noAgent    bool
	agentUp    bool
	oldAgent   bool
}

func newLinuxInstall(t *testing.T) *linuxInstall {
	t.Helper()
	h := linuxHarness(t)
	l := &linuxInstall{harness: h, t: t, sysFail: map[string]bool{}, uid: os.Getuid(), db: map[string]string{}}
	home, err := filepath.EvalSymlinks(h.home)
	if err != nil {
		t.Fatal(err)
	}
	// The home by its real path, as the user database would name it.
	h.home, h.env["HOME"] = home, home
	l.cli, l.agent = l.programs(filepath.Join(home, "opt", "nazar-1.0"))
	// Not under /tmp: on macOS a folder there has a group this user is not
	// in, and the setgid bit would not stick.
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l.sysRoot = filepath.Join(tmp, "root")
	h.a.sysRoot = l.sysRoot
	// The CLI's own view of the system layout is what install --system
	// writes for bob. The sockets stay in the short home.
	sys := h.a.systemOf(l.uid)
	sys.Run = filepath.Join(home, "run")
	h.a.linuxSystem = func() layout.System { return sys }
	h.a.trustDir = peertrust.Dir{Path: sys.Lib, Owner: os.Getuid()}
	l.setUser("bob", l.uid, home)
	l.db["group:tss"] = "tss:x:106:"
	h.a.executable = func() (string, error) { return l.cli, nil }
	h.a.euid = func() int { return 1000 }
	h.a.systemctl = func(args ...string) error {
		call := strings.Join(args, " ")
		l.systemctl = append(l.systemctl, call)
		if call == l.failOnCall {
			return errors.New("systemctl --user " + call + ": exit status 1: boom")
		}
		if call == "start nazar-session.service" && !l.noAgent && !l.agentUp {
			l.agentUp = true
			l.startAgent()
		}
		return nil
	}
	h.a.sysSystemctl = func(args ...string) error {
		call := strings.Join(args, " ")
		l.sysctl = append(l.sysctl, call)
		if call == l.sysctlFail {
			return errors.New("systemctl " + call + ": exit status 1: boom")
		}
		return nil
	}
	h.a.sysCommand = func(argv0 string, args ...string) error {
		call := strings.Join(append([]string{argv0}, args...), " ")
		l.sys = append(l.sys, call)
		if l.sysFail[argv0] {
			return errors.New(argv0 + ": exit status 2")
		}
		switch {
		case call == "/usr/sbin/groupadd --system nazar":
			l.db["group:nazar"] = fmt.Sprintf("nazar:x:%d:", testNazarGID)
		case call == "/usr/sbin/groupadd --system tss":
			l.db["group:tss"] = "tss:x:106:"
		case argv0 == "/usr/sbin/useradd":
			l.db["passwd:nazar"] = fmt.Sprintf("nazar:x:%d:%d::/var/lib/nazar:/usr/sbin/nologin", testNazarUID, testNazarGID)
		case argv0 == "/usr/bin/gpasswd" && len(args) == 3 && args[0] == "-d":
			l.db["group:"+args[2]] = "tss:x:106:"
		}
		return nil
	}
	h.a.getent = func(db, key string) (string, bool, error) {
		line, ok := l.db[db+":"+key]
		return line, ok, nil
	}
	h.a.chown = func(f *os.File, uid, gid int) error {
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		l.owners = append(l.owners, ownerRec{fi, uid, gid})
		return nil
	}
	h.a.oldAgentAnswers = func(old *os.File, uid int) bool {
		if uid != l.uid {
			t.Errorf("the old agent's socket is checked against uid %d, want the user's %d", uid, l.uid)
		}
		l.probed = append(l.probed, filepath.Join(old.Name(), "run", "control.sock"))
		return l.oldAgent
	}
	return l
}

// setUser makes name, with uid and home, the person who runs sudo.
func (l *linuxInstall) setUser(name string, uid int, home string) {
	line := fmt.Sprintf("%s:x:%d:%d:A Person:%s:/bin/bash", name, uid, testBobGID, home)
	l.db["passwd:"+name] = line
	l.db["passwd:"+strconv.Itoa(uid)] = line
	l.env["SUDO_USER"], l.env["SUDO_UID"] = name, strconv.Itoa(uid)
}

// systemInstall runs `sudo nazar install --system` as bob and fails the
// test when it does not exit 0.
func (l *linuxInstall) systemInstall() {
	l.t.Helper()
	l.a.euid = func() int { return 0 }
	if code := l.run("install", "--system"); code != 0 {
		l.t.Fatalf("install --system: exit %d %s", code, l.errb)
	}
}

// newInstalledLinux is a machine where bob ran install --system, seen as
// bob again, with the notes of that run cleared.
func newInstalledLinux(t *testing.T) *linuxInstall {
	t.Helper()
	l := newLinuxInstall(t)
	l.systemInstall()
	l.asUser()
	return l
}

// asUser goes back to bob without sudo and forgets what the seams saw.
func (l *linuxInstall) asUser() {
	l.a.euid = func() int { return 1000 }
	l.systemctl, l.sysctl, l.sys, l.probed = nil, nil, nil, nil
	l.out.Reset()
	l.errb.Reset()
}

func (l *linuxInstall) startAgent() {
	l.serve(l.t, func(_ context.Context, req control.Request, out control.Emitter) { replyFor(req, out) })
}

// programs writes a nazar and a nazar-agent in dir, with different bytes.
func (l *linuxInstall) programs(dir string) (cli, agent string) {
	l.t.Helper()
	cli, agent = filepath.Join(dir, "nazar"), filepath.Join(dir, "nazar-agent")
	l.write(cli, "the cli "+dir, 0o755)
	l.write(agent, "the agent "+dir, 0o755)
	return cli, agent
}

// write makes a file and the folders above it.
func (l *linuxInstall) write(path, body string, mode fs.FileMode) {
	l.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		l.t.Fatal(err)
	}
}

func (l *linuxInstall) sysPath(rel string) string { return filepath.Join(l.sysRoot, rel) }
func (l *linuxInstall) lib() string               { return l.sysPath("usr/lib/nazar") }
func (l *linuxInstall) state() string             { return l.sysPath("var/lib/nazar/" + strconv.Itoa(l.uid)) }
func (l *linuxInstall) oldUnitPath() string {
	return filepath.Join(l.home, ".config", "systemd", "user", "nazar-agent.service")
}
func (l *linuxInstall) oldAutostartPath() string {
	return filepath.Join(l.home, ".config", "autostart", "nazar-agent.desktop")
}
func (l *linuxInstall) binDir() string { return filepath.Join(l.home, ".local", "bin") }
func (l *linuxInstall) unit() string   { return "nazar-agent@" + strconv.Itoa(l.uid) + ".service" }

// ownerOf is the owner install gave the file now at path, "uid:gid", or
// "" when it never set one.
func (l *linuxInstall) ownerOf(path string) string {
	l.t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		l.t.Fatal(err)
	}
	for i := len(l.owners) - 1; i >= 0; i-- {
		if os.SameFile(l.owners[i].fi, fi) {
			return fmt.Sprintf("%d:%d", l.owners[i].uid, l.owners[i].gid)
		}
	}
	return ""
}

// wantEntry checks the mode and the owner of the file or folder at path.
func (l *linuxInstall) wantEntry(path string, mode fs.FileMode, owner string) {
	l.t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		l.t.Errorf("%v", err)
		return
	}
	if got := fi.Mode() & (fs.ModePerm | fs.ModeSetgid | fs.ModeSetuid | fs.ModeSticky | fs.ModeSymlink); got != mode {
		l.t.Errorf("%s: mode %v, want %v", path, got, mode)
	}
	if got := l.ownerOf(path); got != owner {
		l.t.Errorf("%s: owner %q, want %q", path, got, owner)
	}
}

// userWroteNothing: no unit, no ~/.nazar, no links and no systemctl call.
func (l *linuxInstall) userWroteNothing() {
	l.t.Helper()
	for _, p := range []string{filepath.Join(l.home, ".config"), layout.Root(l.home), filepath.Join(l.home, ".local")} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			l.t.Errorf("%s was written (%v)", p, err)
		}
	}
	if len(l.systemctl) != 0 {
		l.t.Errorf("systemctl --user ran: %q", l.systemctl)
	}
}

// systemWroteNothing: nothing under the system root, no program run, no
// owner set and no systemctl call.
func (l *linuxInstall) systemWroteNothing() {
	l.t.Helper()
	if _, err := os.Lstat(l.sysRoot); !errors.Is(err, os.ErrNotExist) {
		l.t.Errorf("wrote under the system root (%v)", err)
	}
	if len(l.sys) != 0 || len(l.sysctl) != 0 || len(l.owners) != 0 {
		l.t.Errorf("commands %q, systemctl %q, %d owners set", l.sys, l.sysctl, len(l.owners))
	}
}

// packagingFile is a file of packaging/linux, as the repository has it.
func packagingFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "linux", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fileTree lists every entry under dir with its kind, link target or content,
// so a test can see that a folder was only read.
func fileTree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		fmt.Fprintf(&b, "%s %v", rel, fi.Mode())
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			t, _ := os.Readlink(p)
			fmt.Fprintf(&b, " -> %s", t)
		case fi.Mode().IsRegular():
			fmt.Fprintf(&b, " %d bytes, changed %v", fi.Size(), fi.ModTime().UnixNano())
		}
		b.WriteByte('\n')
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// ---- nazar install, as the user ----

// ~/.nazar is a private folder of four links into the state and run
// folders, so the paths in ssh configs keep working (design 15.2). Nothing
// of the old per-user unit is written.
func TestLinuxInstallMakesTheHomeLinks(t *testing.T) {
	l := newInstalledLinux(t)
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	if err := os.Symlink("/somewhere/else", filepath.Join(root, "keys")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "run")); err != nil {
		t.Fatal(err)
	}
	if code := l.run("install"); code != 0 {
		t.Fatalf("second install: exit %d %s", code, l.errb)
	}
	if got, _ := os.Readlink(filepath.Join(root, "keys")); got != filepath.Join(l.state(), "keys") {
		t.Errorf("keys -> %q after a repair", got)
	}
	if got, _ := os.Readlink(filepath.Join(root, "run")); got != sys.Run {
		t.Errorf("run -> %q after a repair", got)
	}
}

// agentUnitForTest is the unit install names for this CLI's own uid.
func (a *app) agentUnitForTest() string { return agentInstance(a.selfUID()) }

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
		if code := l.run("install"); code != 0 {
			t.Fatalf("after the upgrade: exit %d %s", code, l.errb)
		}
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
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
	const want = "  warning: graphical-session.target is not active in this session, so at your next login only the autostart entry /etc/xdg/autostart/nazar-session.desktop starts nazar-session.service, which shows nazar's dialogs: Xfce, MATE, Cinnamon and i3 with dex run it; sway, Hyprland and other window managers don't, so add this to their startup commands as one command, which starts the helper only once systemd has the display: sh -c 'dbus-update-activation-environment --systemd WAYLAND_DISPLAY && systemctl --user start nazar-session.service'\n"
	if !strings.Contains(l.out.String(), want) {
		t.Fatalf("output lacks the warning:\n%s", l.out)
	}
	if !strings.HasPrefix(l.out.String(), "installed\n") {
		t.Fatalf("the install itself is not reported:\n%s", l.out)
	}
	l = newInstalledLinux(t)
	l.failOnCall = "is-active graphical-session.target"
	if code := l.run("--json", "install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %q", code, l.errb)
	}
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
	if code := l.run("--json", "install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	if code := l.run("install"); code != 0 {
		t.Fatalf("second install: exit %d %s", code, l.errb)
	}
	// Links the old install left, to a version's folder that may be gone
	// by now, are taken over.
	for _, n := range []string{"nazar", "nazar-sign-git", "git-credential-nazar"} {
		p := filepath.Join(l.binDir(), n)
		os.Remove(p)
		if err := os.Symlink("/home/bob/.local/lib/nazar/0.1.6/nazar", p); err != nil {
			t.Fatal(err)
		}
	}
	if code := l.run("install"); code != 0 {
		t.Fatalf("over old links: exit %d %s", code, l.errb)
	}
	for _, n := range []string{"nazar", "nazar-sign-git", "git-credential-nazar"} {
		if tgt, err := os.Readlink(filepath.Join(l.binDir(), n)); err != nil || tgt != target {
			t.Fatalf("over old links: %s -> %q, %v", n, tgt, err)
		}
	}
	// A folder of its own.
	other := filepath.Join(l.home, "bin")
	if code := l.run("install", "--bin-dir", other); code != 0 {
		t.Fatalf("--bin-dir: exit %d %s", code, l.errb)
	}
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
	if code := l.run("--json", "install", "--no-links"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	l.write(l.oldUnitPath(), "[Service]\nExecStart=/old/nazar-agent\n", 0o644)
	l.write(l.oldAutostartPath(), "[Desktop Entry]\n", 0o644)
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	l.write(l.oldUnitPath(), "[Service]\n", 0o644)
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
	if code := l.run("install"); code != 0 {
		t.Fatalf("no old unit: exit %d %s", code, l.errb)
	}
}

// The old install's ~/.nazar is a real folder with the vault in it. It is
// moved aside whole, never deleted and never written into, and install
// says it can be deleted.
func TestLinuxInstallMovesTheOldFolder(t *testing.T) {
	l := newInstalledLinux(t)
	root := layout.Root(l.home)
	l.write(filepath.Join(root, "install.json"), "{}", 0o644)
	l.write(filepath.Join(root, "vault", "6b6579.item"), "blob", 0o600)
	l.write(filepath.Join(root, "config", "config.yaml"), "version: 1\n", 0o600)
	l.write(filepath.Join(root, "keys", "github.pub"), "ssh-key", 0o644)
	before := fileTree(t, root)
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	if code := l.run("--json", "install"); code != 0 {
		t.Fatalf("second: exit %d %s", code, l.errb)
	}
	var inst LinuxInstallation
	if err := json.Unmarshal(l.out.Bytes(), &inst); err != nil || inst.Moved != "" {
		t.Fatalf("%s %v", l.out, err)
	}

	// ~/.nazar.v1 is taken: nothing is overwritten and nothing changes.
	l = newInstalledLinux(t)
	root = layout.Root(l.home)
	l.write(filepath.Join(root, "vault", "6b6579.item"), "blob", 0o600)
	l.write(filepath.Join(root+".v1", "keep"), "mine", 0o600)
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
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
	l.write(filepath.Join(root, "notes.txt"), "mine", 0o600)
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	l.write(filepath.Join(root, "log", "audit.log"), "old entries", 0o600)
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
	root := layout.Root(l.home)
	// The state is the agent's: uninstall never touches it.
	l.write(filepath.Join(l.state(), "config", "config.yaml"), "version: 1\n", 0o640)
	stateBefore := fileTree(t, l.sysPath("var"))
	libBefore := fileTree(t, l.lib())
	// Not ours, in the same folder: stays.
	mine := filepath.Join(l.binDir(), "mine")
	if err := os.Symlink(l.cli, mine); err != nil {
		t.Fatal(err)
	}
	l.systemctl = nil
	if code := l.run("--json", "uninstall"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	if code := l.run("uninstall"); code != 0 {
		t.Fatalf("second uninstall: exit %d %s", code, l.errb)
	}

	// Only links go from ~/.nazar. A file of the user's stays, and so does
	// the folder; the old install's folder is named as kept.
	l = newInstalledLinux(t)
	root = layout.Root(l.home)
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
	l.write(filepath.Join(root, "notes.txt"), "mine", 0o600)
	l.write(filepath.Join(root+".v1", "vault", "6b6579.item"), "blob", 0o600)
	if code := l.run("uninstall"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	l.write(filepath.Join(root, "config", "config.yaml"), "mine", 0o600)
	if err := os.Symlink("/anywhere", filepath.Join(root, "keys")); err != nil {
		t.Fatal(err)
	}
	if code := l.run("uninstall"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	if err := os.Symlink("/usr/local/bin/other", mine); err != nil {
		t.Fatal(err)
	}
	if code := l.run("uninstall"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
	if tgt, err := os.Readlink(mine); err != nil || tgt != "/usr/local/bin/other" {
		t.Fatalf("%q %v", tgt, err)
	}
}

// A helper that could not be stopped is still running: uninstall says so
// and removes nothing, so running it again in a session can finish the job.
func TestLinuxUninstallKeepsWhatItCouldNotStop(t *testing.T) {
	l := newInstalledLinux(t)
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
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
	if code := l.run("uninstall"); code != 0 {
		t.Fatalf("no unit: exit %d %s", code, l.errb)
	}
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

func TestInstallSystemWritesFiles(t *testing.T) {
	l := newLinuxInstall(t)
	l.systemInstall()
	// The files of packaging/linux, as they are, 0644.
	for rel, name := range map[string]string{
		testPolicyRel:    "dev.nazar.authenticate.policy",
		testRuleRel:      "70-nazar-tpm.rules",
		testAgentUnitRel: "nazar-agent@.service",
		testSessionRel:   "nazar-session.service",
		testAutostartRel: "nazar-session.desktop",
	} {
		got, err := os.ReadFile(l.sysPath(rel))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(packagingFile(t, name)) {
			t.Errorf("%s is not packaging/linux/%s:\n%s", rel, name, got)
		}
		l.wantEntry(l.sysPath(rel), 0o644, "0:0")
	}
	if tgt, err := os.Readlink(l.sysPath(testWantsRel)); err != nil || tgt != "../nazar-session.service" {
		t.Errorf("the wants link -> %q %v", tgt, err)
	}
	if _, err := os.Stat(l.sysPath(testWantsRel)); err != nil {
		t.Errorf("the wants link leads nowhere: %v", err)
	}
	// The programs: the bytes of this CLI and of the agent next to it.
	for name, src := range map[string]string{"nazar": l.cli, "nazar-agent": l.agent} {
		want, _ := os.ReadFile(src)
		got, err := os.ReadFile(filepath.Join(l.lib(), name))
		if err != nil || string(got) != string(want) {
			t.Errorf("%s: %q %v, want %q", name, got, err, want)
		}
		l.wantEntry(filepath.Join(l.lib(), name), 0o755, "0:0")
	}
	// The loaders, as the agent's own copies, readable by every user.
	for rel, body := range map[string]string{"node/env.cjs": loaders.Node, "python/sitecustomize.py": loaders.Python} {
		p := filepath.Join(l.lib(), "loaders", rel)
		if got, err := os.ReadFile(p); err != nil || string(got) != body {
			t.Errorf("loader %s: %v", rel, err)
		}
		l.wantEntry(p, 0o644, "0:0")
		l.wantEntry(filepath.Dir(p), 0o755, "0:0")
	}
	l.wantEntry(filepath.Join(l.lib(), "loaders"), 0o755, "0:0")
	// The links, to the installed CLI.
	for _, n := range []string{"nazar", "nazar-sign-git", "git-credential-nazar"} {
		if tgt, err := os.Readlink(l.sysPath("usr/local/bin/" + n)); err != nil || tgt != filepath.Join(l.lib(), "nazar") {
			t.Errorf("%s -> %q %v", n, tgt, err)
		}
	}
	// The account, then udev. The tss group is there already.
	wantSys := []string{
		"/usr/sbin/groupadd --system nazar",
		"/usr/sbin/useradd --system --gid nazar --home-dir /var/lib/nazar --no-create-home --shell /usr/sbin/nologin nazar",
		"/usr/bin/udevadm control --reload-rules",
		"/usr/bin/udevadm trigger --subsystem-match=tpmrm --action=change",
	}
	if !slices.Equal(l.sys, wantSys) {
		t.Errorf("commands %q, want %q", l.sys, wantSys)
	}
	wantCtl := []string{"daemon-reload", "try-restart " + l.unit(), "enable --now " + l.unit()}
	if !slices.Equal(l.sysctl, wantCtl) {
		t.Errorf("systemctl %q, want %q", l.sysctl, wantCtl)
	}
	if len(l.systemctl) != 0 {
		t.Errorf("systemctl --user ran as root: %q", l.systemctl)
	}
	if len(l.probed) != 0 {
		t.Errorf("probed %q with no old install", l.probed)
	}
	want := "installed nazar in " + l.lib() + "\n" +
		"  agent " + l.unit() + ", running as the nazar user\n" +
		"  state " + l.state() + "\n" +
		"  links " + l.sysPath("usr/local/bin/nazar") + ", " + l.sysPath("usr/local/bin/nazar-sign-git") + ", " + l.sysPath("usr/local/bin/git-credential-nazar") + "\n" +
		"next, as yourself: nazar install\n"
	if l.out.String() != want {
		t.Errorf("output:\n%s\nwant:\n%s", l.out, want)
	}
	// Nothing of the user's: that is `nazar install`'s.
	l.userWroteNothing()

	// --json, on a machine with no tss group and with the nazar account.
	l = newLinuxInstall(t)
	delete(l.db, "group:tss")
	l.db["passwd:nazar"] = "nazar:x:120:130::/var/lib/nazar:/usr/sbin/nologin"
	l.a.euid = func() int { return 0 }
	if code := l.run("--json", "install", "--system"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
	wantSys = []string{
		"/usr/sbin/groupadd --system tss",
		"/usr/bin/udevadm control --reload-rules",
		"/usr/bin/udevadm trigger --subsystem-match=tpmrm --action=change",
	}
	if !slices.Equal(l.sys, wantSys) {
		t.Errorf("commands %q, want %q", l.sys, wantSys)
	}
	var out SystemInstallation
	if err := json.Unmarshal(l.out.Bytes(), &out); err != nil || out.Kind != "SystemInstallation" || out.Lib != l.lib() || out.State != l.state() || out.Unit != l.unit() ||
		len(out.Files) != 6 || len(out.Links) != 3 || out.Migration != nil || out.Next != "next, as yourself: nazar install" || out.Uninstalled {
		t.Fatalf("%s %v", l.out, err)
	}
	if rec, err := peertrust.Read(l.a.recordDir()); err != nil || rec.AgentUID != 120 {
		t.Fatalf("record %+v %v", rec, err)
	}
}

// The record names both programs as installed, by the hash of the bytes
// that were written, and the uid of the nazar user: what the CLI and the
// agent check each other by (design 15.3).
func TestInstallSystemRecord(t *testing.T) {
	l := newLinuxInstall(t)
	l.systemInstall()
	rec, err := peertrust.Read(l.a.recordDir())
	if err != nil {
		t.Fatal(err)
	}
	cliHash, err := peertrust.HashFile(filepath.Join(l.lib(), "nazar"))
	if err != nil {
		t.Fatal(err)
	}
	agentHash, err := peertrust.HashFile(filepath.Join(l.lib(), "nazar-agent"))
	if err != nil {
		t.Fatal(err)
	}
	want := peertrust.Record{
		CLI:      peertrust.Binary{Path: "/usr/lib/nazar/nazar", SHA256: cliHash},
		Agent:    peertrust.Binary{Path: "/usr/lib/nazar/nazar-agent", SHA256: agentHash},
		AgentUID: testNazarUID,
	}
	if rec != want {
		t.Fatalf("record %+v, want %+v", rec, want)
	}
	if srcHash, _ := peertrust.HashFile(l.cli); srcHash != cliHash || cliHash == agentHash {
		t.Fatalf("the hashes are not the programs': %s %s %s", srcHash, cliHash, agentHash)
	}
	if fi, err := os.Lstat(peertrust.File(l.lib())); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("record mode %v %v", fi, err)
	}
	// An upgrade: the sudo line again, from the new version's folder. The
	// programs and the record are the new ones, and the state is kept.
	l.write(filepath.Join(l.state(), "config", "config.yaml"), "version: 1\n", 0o640)
	l.cli, l.agent = l.programs(filepath.Join(filepath.Dir(filepath.Dir(l.cli)), "nazar-2.0"))
	l.sys = nil
	l.systemInstall()
	newHash, _ := peertrust.HashFile(l.cli)
	if rec, err = peertrust.Read(l.a.recordDir()); err != nil || rec.CLI.SHA256 != newHash || newHash == cliHash {
		t.Fatalf("after an upgrade: %+v %v", rec, err)
	}
	if got, _ := os.ReadFile(filepath.Join(l.lib(), "nazar")); string(got) != "the cli "+filepath.Dir(l.cli) {
		t.Fatalf("installed CLI %q", got)
	}
	if b, err := os.ReadFile(filepath.Join(l.state(), "config", "config.yaml")); err != nil || string(b) != "version: 1\n" {
		t.Fatalf("the config after an upgrade: %q %v", b, err)
	}
	// No second account, and no temporary file left behind.
	for _, c := range l.sys {
		if strings.Contains(c, "useradd") || strings.Contains(c, "groupadd") {
			t.Fatalf("the upgrade made an account: %q", l.sys)
		}
	}
	ents, _ := os.ReadDir(l.lib())
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{"install.json", "loaders", "nazar", "nazar-agent"}) {
		t.Fatalf("/usr/lib/nazar holds %q", names)
	}
}

// Who owns what, and with which mode (design 15.2). The vault is not made
// here: it is the agent's, and no one else may enter it. The config, keys
// and log folders carry bob's group and the setgid bit, so he reads what
// the agent writes there and writes nothing.
func TestInstallSystemOwnersAndModes(t *testing.T) {
	l := newLinuxInstall(t)
	l.systemInstall()
	nazarBob := fmt.Sprintf("%d:%d", testNazarUID, testBobGID)
	l.wantEntry(l.lib(), 0o755, "0:0")
	l.wantEntry(l.sysPath("var/lib/nazar"), 0o755, "0:0")
	l.wantEntry(l.state(), 0o750, nazarBob)
	for _, n := range []string{"config", "keys", "log"} {
		l.wantEntry(filepath.Join(l.state(), n), 0o750|fs.ModeSetgid, nazarBob)
	}
	if ents, _ := os.ReadDir(l.state()); len(ents) != 3 {
		t.Errorf("the state folder holds %d entries, want config, keys and log", len(ents))
	}
	if _, err := os.Lstat(filepath.Join(l.state(), "vault")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("install made the vault: %v", err)
	}
	// No owner is a person: every file is root's or the nazar user's.
	for _, o := range l.owners {
		if o.uid != 0 && o.uid != testNazarUID {
			t.Errorf("%s was given to uid %d", o.fi.Name(), o.uid)
		}
	}
	// Modes that a second run finds changed are put back.
	if err := os.Chmod(filepath.Join(l.state(), "config"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(l.state(), 0o755); err != nil {
		t.Fatal(err)
	}
	l.systemInstall()
	l.wantEntry(l.state(), 0o750, nazarBob)
	l.wantEntry(filepath.Join(l.state(), "config"), 0o750|fs.ModeSetgid, nazarBob)
}

// A state folder someone swapped for a link is refused, not chowned
// through: the owner is set on the folder install opened.
func TestInstallSystemRefusesALinkedStateFolder(t *testing.T) {
	l := newLinuxInstall(t)
	l.systemInstall()
	elsewhere := filepath.Join(l.home, "elsewhere")
	if err := os.Mkdir(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(l.state(), "config")
	if err := os.Remove(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, cfg); err != nil {
		t.Fatal(err)
	}
	l.owners = nil
	l.a.euid = func() int { return 0 }
	if code := l.run("install", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), cfg) {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	fi, _ := os.Lstat(elsewhere)
	for _, o := range l.owners {
		if os.SameFile(o.fi, fi) {
			t.Fatal("the folder the link names was given a new owner")
		}
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("the folder the link names was given mode %v", fi.Mode())
	}
}

// install --system puts no person in a group. The old install added the
// user to tss, which let every program of theirs use the TPM. The polkit
// action it installs has one owner, the nazar user, whatever was there.
func TestInstallSystemAddsNoPersonToAGroup(t *testing.T) {
	check := func(t *testing.T, l *linuxInstall) {
		t.Helper()
		for _, c := range l.sys {
			f := strings.Fields(c)
			switch filepath.Base(f[0]) {
			case "usermod", "adduser", "addgroup":
				t.Errorf("ran %q", c)
			case "gpasswd":
				if len(f) != 4 || f[1] != "-d" {
					t.Errorf("ran %q", c)
				}
			case "useradd":
				if f[len(f)-1] != "nazar" || slices.Contains(f, "-G") || slices.Contains(f, "--groups") {
					t.Errorf("ran %q", c)
				}
			case "groupadd", "udevadm":
			default:
				t.Errorf("ran %q", c)
			}
			if slices.Contains(f, "bob") && f[1] != "-d" {
				t.Errorf("a command names the person: %q", c)
			}
		}
		policy, err := os.ReadFile(l.sysPath(testPolicyRel))
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(policy), "unix-user:"); n != 1 || !strings.Contains(string(policy), `<annotate key="org.freedesktop.policykit.owner">unix-user:nazar</annotate>`) {
			t.Errorf("the action's owner is not nazar alone:\n%s", policy)
		}
		if strings.Contains(string(policy), "bob") || strings.Contains(string(policy), "alice") {
			t.Errorf("the action names a person:\n%s", policy)
		}
	}
	t.Run("a new machine", func(t *testing.T) {
		l := newLinuxInstall(t)
		delete(l.db, "group:tss")
		l.systemInstall()
		check(t, l)
	})
	// The old install's action named its users as owners. They go.
	t.Run("over the old install's action", func(t *testing.T) {
		l := newLinuxInstall(t)
		old := strings.ReplaceAll(string(linuxfiles.Policy), "unix-user:nazar", "unix-user:alice unix-user:bob")
		l.write(l.sysPath(testPolicyRel), old, 0o644)
		l.systemInstall()
		check(t, l)
	})
	t.Run("with a migration", func(t *testing.T) {
		l := newLinuxInstall(t)
		l.oldInstall()
		l.db["group:tss"] = "tss:x:106:alice,bob"
		l.systemInstall()
		check(t, l)
	})
}

// An account named nazar that is a person's, or root's, is never taken
// over: someone who can log in as the agent's user reads every vault.
// Nothing is written.
func TestInstallSystemRefusesAPersonsNazarAccount(t *testing.T) {
	for name, line := range map[string]string{
		"a person's uid":        "nazar:x:1000:1000:Nazar:/home/nazar:/usr/sbin/nologin",
		"a login shell":         "nazar:x:998:997::/var/lib/nazar:/bin/bash",
		"an empty shell":        "nazar:x:998:997::/var/lib/nazar:",
		"root under that name":  "nazar:x:0:0::/root:/usr/sbin/nologin",
		"a person, login shell": "nazar:x:1001:1001:Nazar:/home/nazar:/bin/zsh",
	} {
		l := newLinuxInstall(t)
		l.db["passwd:nazar"] = line
		l.a.euid = func() int { return 0 }
		if code := l.run("install", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), "the account nazar can't be nazar-agent's") || !strings.Contains(l.errb.String(), "nothing was installed") {
			t.Fatalf("%s: exit %d %q", name, code, l.errb)
		}
		l.systemWroteNothing()
	}
	// A system account that is there already is used as it is.
	l := newLinuxInstall(t)
	l.db["passwd:nazar"] = "nazar:x:120:130::/var/lib/nazar:/bin/false"
	l.systemInstall()
	for _, c := range l.sys {
		if strings.Contains(c, "useradd") || strings.Contains(c, "groupadd") {
			t.Fatalf("made an account that exists: %q", l.sys)
		}
	}
	l.wantEntry(l.state(), 0o750, fmt.Sprintf("120:%d", testBobGID))
	// A group named nazar with no user: the user joins it.
	l = newLinuxInstall(t)
	l.db["group:nazar"] = "nazar:x:997:"
	l.systemInstall()
	if l.sys[0] != "/usr/sbin/useradd --system --gid nazar --home-dir /var/lib/nazar --no-create-home --shell /usr/sbin/nologin nazar" {
		t.Fatalf("commands %q", l.sys)
	}
}

func TestInstallSystemCommandFails(t *testing.T) {
	for _, argv0 := range []string{"/usr/sbin/groupadd", "/usr/sbin/useradd", "/usr/bin/udevadm"} {
		l := newLinuxInstall(t)
		l.sysFail[argv0] = true
		l.a.euid = func() int { return 0 }
		if code := l.run("install", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), argv0) || strings.Contains(l.out.String(), "installed") {
			t.Fatalf("%s: exit %d out %q err %q", argv0, code, l.out, l.errb)
		}
		if len(l.sysctl) != 0 {
			t.Fatalf("%s: went on to systemctl: %q", argv0, l.sysctl)
		}
	}
	// No account could be made: nothing is installed.
	l := newLinuxInstall(t)
	l.sysFail["/usr/sbin/useradd"] = true
	l.a.euid = func() int { return 0 }
	if code := l.run("install", "--system"); code != control.ExitError {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Lstat(l.sysRoot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("wrote without an account: %v", err)
	}
	for _, call := range []string{"daemon-reload", "enable --now nazar-agent@" + strconv.Itoa(l.uid) + ".service"} {
		l := newLinuxInstall(t)
		l.sysctlFail = call
		l.a.euid = func() int { return 0 }
		if code := l.run("install", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), "boom") || !strings.Contains(l.errb.String(), "is not started") {
			t.Fatalf("%s: exit %d %q", call, code, l.errb)
		}
		if l.sysctl[len(l.sysctl)-1] != call {
			t.Fatalf("%s: went on: %q", call, l.sysctl)
		}
	}
}

func TestInstallSystemNeedsSudo(t *testing.T) {
	const want = "nazar: install --system: run it with sudo\n"
	for name, setup := range map[string]func(l *linuxInstall){
		"not root":       func(l *linuxInstall) { l.a.euid = func() int { return 1000 } },
		"no sudo user":   func(l *linuxInstall) { delete(l.env, "SUDO_USER") },
		"no sudo uid":    func(l *linuxInstall) { delete(l.env, "SUDO_UID") },
		"root from root": func(l *linuxInstall) { l.env["SUDO_USER"], l.env["SUDO_UID"] = "root", "0" },
		"uid 0":          func(l *linuxInstall) { l.env["SUDO_UID"] = "0" },
		"an odd uid":     func(l *linuxInstall) { l.env["SUDO_UID"] = "1000; rm" },
		"a signed uid":   func(l *linuxInstall) { l.env["SUDO_UID"] = "-1" },
	} {
		l := newLinuxInstall(t)
		l.a.euid = func() int { return 0 }
		setup(l)
		if code := l.run("install", "--system"); code != control.ExitError || l.errb.String() != want {
			t.Fatalf("%s: exit %d %q", name, code, l.errb)
		}
		l.systemWroteNothing()
	}
	// SUDO_UID and SUDO_USER must name one account of the user database,
	// and it is never the agent's own.
	for name, setup := range map[string]func(l *linuxInstall){
		"no such account": func(l *linuxInstall) { l.env["SUDO_UID"] = "4242" },
		"another name":    func(l *linuxInstall) { l.env["SUDO_USER"] = "mallory" },
		"the nazar user": func(l *linuxInstall) {
			l.db["passwd:nazar"] = "nazar:x:998:997::/var/lib/nazar:/usr/sbin/nologin"
			l.db["passwd:998"] = l.db["passwd:nazar"]
			l.env["SUDO_USER"], l.env["SUDO_UID"] = "nazar", "998"
		},
		"a relative home": func(l *linuxInstall) { l.setUser("bob", l.uid, "home/bob") },
	} {
		l := newLinuxInstall(t)
		l.a.euid = func() int { return 0 }
		setup(l)
		if code := l.run("install", "--system"); code != control.ExitError || !strings.HasPrefix(l.errb.String(), "nazar: install --system: ") {
			t.Fatalf("%s: exit %d %q", name, code, l.errb)
		}
		l.systemWroteNothing()
	}
	// --system takes no other flag.
	l := newLinuxInstall(t)
	l.a.euid = func() int { return 0 }
	for _, args := range [][]string{{"install", "--system", "--no-links"}, {"install", "--system", "--bin-dir", "/x"}, {"uninstall", "--system", "--bin-dir", "/x"}} {
		if code := l.run(args...); code != control.ExitUsage {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
	l.systemWroteNothing()
}

func TestInstallSystemNeedsTheAgentNextToIt(t *testing.T) {
	l := newLinuxInstall(t)
	if err := os.Remove(l.agent); err != nil {
		t.Fatal(err)
	}
	l.a.euid = func() int { return 0 }
	if code := l.run("install", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), "no nazar-agent next to "+l.cli) {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	l.systemWroteNothing()
	// A program of another name is not the CLI the links must lead to.
	l = newLinuxInstall(t)
	other := filepath.Join(filepath.Dir(l.cli), "other")
	if err := os.Rename(l.cli, other); err != nil {
		t.Fatal(err)
	}
	l.cli = other
	l.a.euid = func() int { return 0 }
	if code := l.run("install", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), "named nazar") {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	l.systemWroteNothing()
}

// What is at a link's place in /usr/local/bin and isn't nazar's stays, and
// install says so before it writes anything.
func TestInstallSystemLinkSlots(t *testing.T) {
	l := newLinuxInstall(t)
	mine := l.sysPath("usr/local/bin/nazar-sign-git")
	l.write(mine, "the admin's script", 0o755)
	l.a.euid = func() int { return 0 }
	if code := l.run("install", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), "not a nazar link") || strings.Contains(l.errb.String(), "--bin-dir") {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	if b, _ := os.ReadFile(mine); string(b) != "the admin's script" {
		t.Fatalf("it changed: %q", b)
	}
	for _, p := range []string{l.lib(), l.sysPath("etc"), l.sysPath("var")} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s was written", p)
		}
	}
	if len(l.sys) != 0 || len(l.sysctl) != 0 {
		t.Fatalf("commands %q, systemctl %q", l.sys, l.sysctl)
	}
}

// Every agent instance that has a state folder is restarted, so each runs
// the program the record now names. Only a folder named by a plain uid is
// an instance.
func TestInstallSystemRestartsEveryInstance(t *testing.T) {
	l := newLinuxInstall(t)
	other := l.uid + 1 // another person, whatever uid the test runs as
	for _, n := range []string{strconv.Itoa(other), "77", "0", "007", "junk", "1002x", "-5"} {
		if err := os.MkdirAll(l.sysPath("var/lib/nazar/"+n), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	l.write(l.sysPath("var/lib/nazar/4000"), "a file, not a folder", 0o600)
	l.systemInstall()
	uids := []int{77, other, l.uid}
	slices.Sort(uids)
	want := []string{"daemon-reload"}
	for _, u := range uids {
		want = append(want, "try-restart nazar-agent@"+strconv.Itoa(u)+".service")
	}
	want = append(want, "enable --now "+l.unit())
	if !slices.Equal(l.sysctl, want) {
		t.Fatalf("systemctl %q, want %q", l.sysctl, want)
	}
}

// ---- migration from the per-user agent ----

// Vault items are named by the hex of their name.
const (
	itemKey    = "6b65792f676974687562.item"           // key/github
	itemConfig = "636f6e6669672f617070726f766564.item" // config/approved
)

// oldInstall makes bob's home the per-user install's: ~/.nazar with the
// record, the vault, the config, the keys, the log, the loaders and the run
// folder.
func (l *linuxInstall) oldInstall() string {
	l.t.Helper()
	root := layout.Root(l.home)
	l.write(filepath.Join(root, "install.json"), `{"cli":{},"agent":{}}`, 0o644)
	l.write(filepath.Join(root, "vault", itemKey), "the key blob", 0o600)
	l.write(filepath.Join(root, "vault", itemConfig), "the approved config", 0o600)
	l.write(filepath.Join(root, "config", "config.yaml"), "version: 1\nssh: {}\n", 0o600)
	l.write(filepath.Join(root, "keys", "github.pub"), "ecdsa-sha2-nistp256 AAAA github\n", 0o644)
	l.write(filepath.Join(root, "keys", "k8s-ca-prod.crt"), "-----BEGIN CERTIFICATE-----\n", 0o644)
	l.write(filepath.Join(root, "log", "audit.log"), "an entry any program could have written\n", 0o600)
	l.write(filepath.Join(root, "loaders", "node", "env.cjs"), "// old\n", 0o600)
	if err := os.MkdirAll(filepath.Join(root, "run"), 0o700); err != nil {
		l.t.Fatal(err)
	}
	for _, d := range []string{root, filepath.Join(root, "vault"), filepath.Join(root, "config")} {
		if err := os.Chmod(d, 0o700); err != nil {
			l.t.Fatal(err)
		}
	}
	return root
}

func TestMigrationCopiesTheOldState(t *testing.T) {
	l := newLinuxInstall(t)
	root := l.oldInstall()
	l.db["group:tss"] = "tss:x:106:alice,bob"
	before := fileTree(t, l.home)
	l.systemInstall()
	// The home was read, never written.
	if got := fileTree(t, l.home); got != before {
		t.Fatalf("the home changed:\n%s\nwas:\n%s", got, before)
	}
	if want := []string{filepath.Join(root, "run", "control.sock")}; !slices.Equal(l.probed, want) {
		t.Fatalf("probed %q, want %q", l.probed, want)
	}
	nazarOnly := fmt.Sprintf("%d:%d", testNazarUID, testNazarGID)
	nazarBob := fmt.Sprintf("%d:%d", testNazarUID, testBobGID)
	state := l.state()
	for _, f := range []struct {
		rel, body string
		mode      fs.FileMode
		owner     string
	}{
		{"vault/" + itemKey, "the key blob", 0o600, nazarOnly},
		{"vault/" + itemConfig, "the approved config", 0o600, nazarOnly},
		{"config/config.yaml", "version: 1\nssh: {}\n", 0o640, nazarBob},
		{"keys/github.pub", "ecdsa-sha2-nistp256 AAAA github\n", 0o644, nazarBob},
		{"keys/k8s-ca-prod.crt", "-----BEGIN CERTIFICATE-----\n", 0o644, nazarBob},
	} {
		p := filepath.Join(state, f.rel)
		if b, err := os.ReadFile(p); err != nil || string(b) != f.body {
			t.Errorf("%s: %q %v", f.rel, b, err)
			continue
		}
		l.wantEntry(p, f.mode, f.owner)
	}
	l.wantEntry(filepath.Join(state, "vault"), 0o700, nazarOnly)
	// The marker: the agent drops the old approved config, the pins and
	// the remembered state when it finds it (purgeMigrated), so the vault
	// item of the approved config above is not believed.
	marker := l.a.systemOf(l.uid).Migrated()
	if fi, err := os.Lstat(marker); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("no marker: %v", err)
	}
	l.wantEntry(marker, 0o600, nazarOnly)
	// The log and the loaders are not migrated, and nothing is left over.
	var names []string
	filepath.WalkDir(state, func(p string, d fs.DirEntry, err error) error {
		if rel, _ := filepath.Rel(state, p); rel != "." {
			names = append(names, rel)
		}
		return nil
	})
	wantNames := []string{"config", "config/config.yaml", "keys", "keys/github.pub", "keys/k8s-ca-prod.crt", "log", "migrated-v1", "vault", "vault/" + itemConfig, "vault/" + itemKey}
	if !slices.Equal(names, wantNames) {
		t.Fatalf("the state holds %q, want %q", names, wantNames)
	}
	// bob leaves tss, and only there.
	var gpasswd []string
	for _, c := range l.sys {
		if strings.Contains(c, "gpasswd") {
			gpasswd = append(gpasswd, c)
		}
	}
	if !slices.Equal(gpasswd, []string{"/usr/bin/gpasswd -d bob tss"}) {
		t.Fatalf("gpasswd calls %q", gpasswd)
	}
	wantOut := "migrated 5 files from " + root + "\n" +
		"  removed bob from the tss group\n" +
		"  reboot now: programs that are running, and your systemd user manager, which starts new ones, keep the tss group until then; with a copy of the old vault they can use the migrated keys with no prompt\n" +
		"  every key is blocked until you run: nazar config apply\n" +
		"  the migrated keys and secrets are the ones any program of yours could read and copy before: rotate the secrets that matter and make new keys\n" +
		"  the audit log starts fresh\n" +
		"next, as yourself: nazar install\n"
	if !strings.HasSuffix(l.out.String(), wantOut) {
		t.Fatalf("output:\n%s\nwant it to end:\n%s", l.out, wantOut)
	}
	// Leaving the group changes no running process, and the user's
	// systemd manager outlives a logout. So install must not say the TPM
	// is closed to the user's programs, and must not send them to a logout.
	for _, claim := range []string{"only the nazar user", "reaches the TPM now", "log out"} {
		if strings.Contains(l.out.String(), claim) {
			t.Errorf("install says %q after taking bob out of tss:\n%s", claim, l.out)
		}
	}

	// Once only: with a vault in the state, the home is not looked at
	// again, whatever it holds now, and no marker comes back.
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	l.write(filepath.Join(root, "vault", "aa.item"), "planted later", 0o600)
	l.sys, l.probed = nil, nil
	l.systemInstall()
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a second migration wrote the marker: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(state, "vault", "aa.item")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a second migration copied an item: %v", err)
	}
	if len(l.probed) != 0 || strings.Contains(l.out.String(), "migrated") {
		t.Fatalf("migrated twice: probed %q\n%s", l.probed, l.out)
	}
}

// --json carries what was migrated. A user who is not in tss is not taken
// out of it, and a home with a vault but no record (the user was never put
// in tss by nazar) keeps its groups.
func TestMigrationReply(t *testing.T) {
	l := newLinuxInstall(t)
	root := l.oldInstall()
	l.a.euid = func() int { return 0 }
	if code := l.run("--json", "install", "--system"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
	var out SystemInstallation
	if err := json.Unmarshal(l.out.Bytes(), &out); err != nil || out.Migration == nil {
		t.Fatalf("%s %v", l.out, err)
	}
	m := out.Migration
	if m.From != root || m.Copied != 5 || len(m.Skipped) != 0 || m.TSSRemoved || len(m.Notes) != 3 || !strings.Contains(m.Notes[0], "nazar config apply") {
		t.Fatalf("%+v", m)
	}
	for _, c := range l.sys {
		if strings.Contains(c, "gpasswd") {
			t.Fatalf("bob is not in tss, yet: %q", c)
		}
	}

	l = newLinuxInstall(t)
	root = l.oldInstall()
	if err := os.Remove(filepath.Join(root, "install.json")); err != nil {
		t.Fatal(err)
	}
	l.db["group:tss"] = "tss:x:106:bob"
	l.systemInstall()
	for _, c := range l.sys {
		if strings.Contains(c, "gpasswd") {
			t.Fatalf("no record of the old install, yet: %q", c)
		}
	}
	if _, err := os.Lstat(filepath.Join(l.state(), "vault", itemKey)); err != nil {
		t.Fatalf("a vault without a record was not migrated: %v", err)
	}
	// gpasswd fails: nothing is migrated, so the next run tries again.
	l = newLinuxInstall(t)
	l.oldInstall()
	l.db["group:tss"] = "tss:x:106:bob"
	l.sysFail["/usr/bin/gpasswd"] = true
	l.a.euid = func() int { return 0 }
	if code := l.run("install", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), "can't take bob out of the tss group") {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	for _, p := range []string{filepath.Join(l.state(), "vault"), l.a.systemOf(l.uid).Migrated(), filepath.Join(l.state(), "config", "config.yaml")} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was written: %v", p, err)
		}
	}
	if len(l.sysctl) != 0 {
		t.Fatalf("the agent was started: %q", l.sysctl)
	}
}

// Root reads the old ~/.nazar as data. A link in it is never followed:
// the user could point one at a file only root reads, and the copy would
// land where their agent reads it, and the public keys where they read
// them. Each is skipped and named.
func TestMigrationDoesNotFollowLinks(t *testing.T) {
	secret := func(l *linuxInstall) string {
		p := filepath.Join(l.home, "roots-secret")
		l.write(p, "root's secret", 0o600)
		return p
	}
	t.Run("a link named like a file", func(t *testing.T) {
		l := newLinuxInstall(t)
		root := l.oldInstall()
		target := secret(l)
		const linked = "aabbcc.item"
		for _, p := range []string{filepath.Join(root, "vault", linked), filepath.Join(root, "keys", "evil.pub")} {
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
		}
		cfg := filepath.Join(root, "config", "config.yaml")
		if err := os.Remove(cfg); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, cfg); err != nil {
			t.Fatal(err)
		}
		l.systemInstall()
		for _, rel := range []string{"vault/" + linked, "keys/evil.pub", "config/config.yaml"} {
			if _, err := os.Lstat(filepath.Join(l.state(), rel)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s was copied through a link (%v)", rel, err)
			}
			if want := "  skipped " + filepath.Join(root, rel) + ": a link\n"; !strings.Contains(l.out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, l.out)
			}
		}
		// The real files next to them still come along.
		if b, _ := os.ReadFile(filepath.Join(l.state(), "vault", itemKey)); string(b) != "the key blob" {
			t.Errorf("a real item was not copied: %q", b)
		}
		filepath.WalkDir(l.state(), func(p string, d fs.DirEntry, err error) error {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "root's secret") {
				t.Errorf("%s holds the linked file's content", p)
			}
			return nil
		})
		if !strings.Contains(l.out.String(), "migrated 4 files") {
			t.Errorf("output:\n%s", l.out)
		}
	})
	t.Run("a folder that is a link", func(t *testing.T) {
		l := newLinuxInstall(t)
		root := l.oldInstall()
		// The vault folder is a link to a folder of item-named files.
		elsewhere := filepath.Join(l.home, "elsewhere")
		l.write(filepath.Join(elsewhere, "ddeeff.item"), "root's secret", 0o600)
		l.write(filepath.Join(elsewhere, "x.pub"), "root's secret", 0o600)
		for _, n := range []string{"vault", "keys"} {
			if err := os.RemoveAll(filepath.Join(root, n)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(elsewhere, filepath.Join(root, n)); err != nil {
				t.Fatal(err)
			}
		}
		l.systemInstall()
		for _, rel := range []string{"vault/ddeeff.item", "keys/x.pub"} {
			if _, err := os.Lstat(filepath.Join(l.state(), rel)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s was copied through a linked folder (%v)", rel, err)
			}
		}
		if ents, _ := os.ReadDir(filepath.Join(l.state(), "vault")); len(ents) != 0 {
			t.Errorf("the vault holds %d items", len(ents))
		}
		for _, n := range []string{"vault", "keys"} {
			if want := "  skipped " + filepath.Join(root, n) + ": not a folder\n"; !strings.Contains(l.out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, l.out)
			}
		}
	})
	t.Run("~/.nazar is a link", func(t *testing.T) {
		l := newLinuxInstall(t)
		root := l.oldInstall()
		real := filepath.Join(l.home, "real-nazar")
		if err := os.Rename(root, real); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, root); err != nil {
			t.Fatal(err)
		}
		l.systemInstall()
		if strings.Contains(l.out.String(), "migrated") || len(l.probed) != 0 {
			t.Fatalf("migrated through a linked ~/.nazar:\n%s", l.out)
		}
		if _, err := os.Lstat(filepath.Join(l.state(), "vault")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a vault was made: %v", err)
		}
	})
}

// Only regular files of the user's are taken, of a bounded size and
// number, under the names nazar itself gives its files. A hard link to
// someone else's file has that someone's uid, so the owner check is what
// keeps it out.
func TestMigrationSkipsWhatIsNotTheUsersData(t *testing.T) {
	t.Run("files of another owner", func(t *testing.T) {
		// bob's uid is not the uid that owns the files of this home.
		l := newLinuxInstall(t)
		root := l.oldInstall()
		l.uid = os.Getuid() + 7
		l.setUser("bob", l.uid, l.home)
		l.systemInstall()
		if !strings.Contains(l.out.String(), "migrated 0 files from "+root+"\n") {
			t.Fatalf("output:\n%s", l.out)
		}
		for _, rel := range []string{"vault/" + itemKey, "vault/" + itemConfig, "config/config.yaml", "keys/github.pub", "keys/k8s-ca-prod.crt"} {
			if _, err := os.Lstat(filepath.Join(l.state(), rel)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s of another owner was copied (%v)", rel, err)
			}
			if want := fmt.Sprintf("  skipped %s: owned by uid %d, not yours\n", filepath.Join(root, rel), os.Getuid()); !strings.Contains(l.out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, l.out)
			}
		}
		// The migration still counts as done: marker and an empty vault.
		if _, err := os.Lstat(l.a.systemOf(l.uid).Migrated()); err != nil {
			t.Errorf("no marker: %v", err)
		}
	})
	t.Run("oversized, odd names, not files", func(t *testing.T) {
		l := newLinuxInstall(t)
		root := l.oldInstall()
		big := strings.Repeat("x", maxMigrateSize+1)
		l.write(filepath.Join(root, "vault", "b16b16.item"), big, 0o600)
		l.write(filepath.Join(root, "vault", "ffff.item"), strings.Repeat("y", maxMigrateSize), 0o600)
		l.write(filepath.Join(root, "keys", "big.pub"), big, 0o644)
		l.write(filepath.Join(root, "vault", "NOTHEX.item"), "x", 0o600)
		l.write(filepath.Join(root, "vault", ".6b6579.tmp-0011"), "x", 0o600)
		l.write(filepath.Join(root, "vault", "aa.item.bak"), "x", 0o600)
		l.write(filepath.Join(root, "keys", "id_ed25519"), "a private key that was never nazar's", 0o600)
		l.write(filepath.Join(root, "keys", ".hidden.pub"), "x", 0o644)
		if err := os.Mkdir(filepath.Join(root, "vault", "abcd.item"), 0o700); err != nil {
			t.Fatal(err)
		}
		// A FIFO named like an item: opening it must not block.
		if err := syscall.Mkfifo(filepath.Join(root, "vault", "f1f0.item"), 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); l.systemInstall() }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatal("install hangs on a FIFO in the old vault")
		}
		for rel, why := range map[string]string{
			"vault/b16b16.item":      fmt.Sprintf("larger than %d bytes", maxMigrateSize),
			"keys/big.pub":           fmt.Sprintf("larger than %d bytes", maxMigrateSize),
			"vault/NOTHEX.item":      "not a file nazar migrates",
			"vault/.6b6579.tmp-0011": "not a file nazar migrates",
			"vault/aa.item.bak":      "not a file nazar migrates",
			"keys/id_ed25519":        "not a file nazar migrates",
			"keys/.hidden.pub":       "not a file nazar migrates",
			"vault/abcd.item":        "not a regular file",
			"vault/f1f0.item":        "not a regular file",
		} {
			if _, err := os.Lstat(filepath.Join(l.state(), rel)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s was copied (%v)", rel, err)
			}
			if want := "  skipped " + filepath.Join(root, rel) + ": " + why + "\n"; !strings.Contains(l.out.String(), want) {
				t.Errorf("output lacks %q", want)
			}
		}
		// A file of exactly the limit is taken.
		if fi, err := os.Lstat(filepath.Join(l.state(), "vault", "ffff.item")); err != nil || fi.Size() != maxMigrateSize {
			t.Errorf("an item of the largest size: %v %v", fi, err)
		}
	})
	t.Run("too many files", func(t *testing.T) {
		l := newLinuxInstall(t)
		root := l.oldInstall()
		for i := 0; i < maxMigrateFiles+20; i++ {
			l.write(filepath.Join(root, "vault", fmt.Sprintf("%08x.item", i)), "x", 0o600)
		}
		l.systemInstall()
		ents, _ := os.ReadDir(filepath.Join(l.state(), "vault"))
		// config.yaml and the two key files count too: the bound is on the
		// whole migration, not on one folder.
		if len(ents) == 0 || len(ents)+3 > maxMigrateFiles {
			t.Fatalf("%d items and 3 other files were copied, want at most %d in all", len(ents), maxMigrateFiles)
		}
		if !strings.Contains(l.out.String(), fmt.Sprintf("more than %d files", maxMigrateFiles)) {
			t.Fatalf("output does not say files were left:\n%.2000s", l.out)
		}
	})
}

// While the old agent still answers, nothing is installed: it would go on
// writing the vault that is being copied, and its user must stop it.
func TestMigrationRefusesWhileTheOldAgentAnswers(t *testing.T) {
	l := newLinuxInstall(t)
	root := l.oldInstall()
	l.oldAgent = true
	l.a.euid = func() int { return 0 }
	const want = "nazar: install --system: the old agent still runs for bob; stop the old agent first: systemctl --user disable --now nazar-agent.service\n"
	if code := l.run("install", "--system"); code != control.ExitError || l.errb.String() != want {
		t.Fatalf("exit %d\n%q\nwant\n%q", code, l.errb, want)
	}
	if want := []string{filepath.Join(root, "run", "control.sock")}; !slices.Equal(l.probed, want) {
		t.Fatalf("probed %q, want %q", l.probed, want)
	}
	l.systemWroteNothing()
	// Stopped: it goes through.
	l.oldAgent = false
	l.systemInstall()
	if !strings.Contains(l.out.String(), "migrated 5 files") {
		t.Fatalf("output:\n%s", l.out)
	}
}

// A home with the new layout, or with no ~/.nazar, has nothing to migrate.
func TestNoMigrationWithoutAnOldInstall(t *testing.T) {
	l := newLinuxInstall(t)
	l.systemInstall()
	l.asUser()
	if code := l.run("install"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
	// The agent has not made its vault yet, and ~/.nazar is the four links.
	l.systemInstall()
	if strings.Contains(l.out.String(), "migrated") || len(l.probed) != 0 {
		t.Fatalf("migrated a folder of links:\n%s", l.out)
	}
	for _, p := range []string{filepath.Join(l.state(), "vault"), l.a.systemOf(l.uid).Migrated()} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v", p, err)
		}
	}
}

// ---- sudo nazar uninstall --system ----

func TestUninstallSystem(t *testing.T) {
	l := newLinuxInstall(t)
	root := l.oldInstall()
	other := strconv.Itoa(l.uid + 1) // another person, whatever uid the test runs as
	if err := os.MkdirAll(l.sysPath("var/lib/nazar/"+other+"/vault"), 0o700); err != nil {
		t.Fatal(err)
	}
	l.systemInstall()
	_ = root
	// A link of the admin's own in /usr/local/bin stays.
	mine := l.sysPath("usr/local/bin/nazar-sign-git")
	os.Remove(mine)
	if err := os.Symlink("/opt/other/nazar", mine); err != nil {
		t.Fatal(err)
	}
	stateBefore := fileTree(t, l.sysPath("var"))
	l.sys, l.sysctl = nil, nil
	// Not root: nothing goes.
	l.a.euid = func() int { return 1000 }
	if code := l.run("uninstall", "--system"); code != control.ExitError || l.errb.String() != "nazar: uninstall --system: run it with sudo\n" {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	if _, err := os.Lstat(l.sysPath(testPolicyRel)); err != nil || len(l.sysctl) != 0 {
		t.Fatalf("%v, systemctl %q", err, l.sysctl)
	}
	// An agent that can't be stopped still runs: nothing goes.
	l.a.euid = func() int { return 0 }
	l.sysctlFail = "disable --now nazar-agent@" + other + ".service"
	if code := l.run("uninstall", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), "nothing was removed") {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	for _, rel := range []string{testPolicyRel, testAgentUnitRel, "usr/lib/nazar/nazar-agent"} {
		if _, err := os.Lstat(l.sysPath(rel)); err != nil {
			t.Fatalf("%s went: %v", rel, err)
		}
	}
	l.sysctlFail, l.sysctl = "", nil
	if code := l.run("uninstall", "--system"); code != 0 {
		t.Fatalf("exit %d %s", code, l.errb)
	}
	uids := []int{l.uid, l.uid + 1}
	slices.Sort(uids)
	var want []string
	for _, u := range uids {
		want = append(want, "disable --now nazar-agent@"+strconv.Itoa(u)+".service")
	}
	want = append(want, "daemon-reload")
	if !slices.Equal(l.sysctl, want) {
		t.Fatalf("systemctl %q, want %q", l.sysctl, want)
	}
	for _, rel := range []string{testPolicyRel, testRuleRel, testAgentUnitRel, testSessionRel, testWantsRel, testAutostartRel, "usr/lib/nazar", "usr/local/bin/nazar", "usr/local/bin/git-credential-nazar"} {
		if _, err := os.Lstat(l.sysPath(rel)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", rel, err)
		}
	}
	if tgt, err := os.Readlink(mine); err != nil || tgt != "/opt/other/nazar" {
		t.Errorf("the admin's link: %q %v", tgt, err)
	}
	// The state stays, whole: it is every user's keys.
	if got := fileTree(t, l.sysPath("var")); got != stateBefore {
		t.Fatalf("the state changed:\n%s\nwas:\n%s", got, stateBefore)
	}
	if b, err := os.ReadFile(filepath.Join(l.state(), "vault", itemKey)); err != nil || string(b) != "the key blob" {
		t.Fatalf("a key went: %q %v", b, err)
	}
	// No account or group is removed, and nobody's membership changes.
	if len(l.sys) != 0 {
		t.Fatalf("commands ran: %q", l.sys)
	}
	wantOut := "removed nazar from this machine: " + l.lib() + ", its units, the polkit action and the udev rule\n" +
		"  kept " + l.sysPath("var/lib/nazar") + " (every user's keys, secrets and config), the nazar user and group, the tss group\n"
	if l.out.String() != wantOut {
		t.Fatalf("output:\n%s\nwant:\n%s", l.out, wantOut)
	}
	// Again, with nothing there: fine. The instances are still named, and
	// systemctl not knowing them is no error once the unit is gone.
	l.sysctlFail = "disable --now nazar-agent@" + other + ".service"
	if code := l.run("--json", "uninstall", "--system"); code != 0 {
		t.Fatalf("second: exit %d %s", code, l.errb)
	}
	var out SystemInstallation
	if err := json.Unmarshal(l.out.Bytes(), &out); err != nil || !out.Uninstalled || out.Kind != "SystemInstallation" || len(out.Kept) != 3 || len(out.Files) != 6 || out.Lib != l.lib() {
		t.Fatalf("%s %v", l.out, err)
	}
}

// --system is Linux's: a macOS CLI has no such flag, in its parser or its
// help, and takes no step of it.
func TestInstallSystemIsLinuxOnly(t *testing.T) {
	h := newHarness(t)
	h.a.sysCommand = func(string, ...string) error { t.Fatal("a system command ran on macOS"); return nil }
	h.a.sysSystemctl = func(...string) error { t.Fatal("systemctl ran on macOS"); return nil }
	h.env["SUDO_USER"], h.env["SUDO_UID"] = "bob", "1000"
	for _, cmd := range []string{"install", "uninstall"} {
		if code := h.run(cmd, "--system"); code != control.ExitUsage {
			t.Fatalf("%s: exit %d %q", cmd, code, h.errb)
		}
		if code := h.run(cmd, "--help"); code != 0 || strings.Contains(h.out.String(), "--system") || strings.Contains(h.out.String(), "systemd") {
			t.Fatalf("%s help: exit %d\n%s", cmd, code, h.out)
		}
	}
	if len(h.launchctl) != 0 {
		t.Fatalf("launchctl %q", h.launchctl)
	}

	l := newLinuxInstall(t)
	for _, cmd := range []string{"install", "uninstall"} {
		if code := l.run(cmd, "--help"); code != 0 || !strings.Contains(l.out.String(), "--system") || !strings.Contains(l.out.String(), "systemd") || strings.Contains(l.out.String(), "LaunchAgent") || strings.Contains(l.out.String(), "Keychain") {
			t.Fatalf("%s help: exit %d\n%s", cmd, code, l.out)
		}
		// The old flow is gone from the help: nobody joins tss, nobody
		// logs out, and there is no user unit of the agent.
		for _, old := range []string{"log out", "adds you to the tss", "nazar-agent.service", "systemd user service for the nazar-agent"} {
			if strings.Contains(l.out.String(), old) {
				t.Fatalf("%s help still says %q:\n%s", cmd, old, l.out)
			}
		}
	}
	if code := l.run("help"); code != 0 || !strings.Contains(l.out.String(), "--system") {
		t.Fatalf("help: exit %d\n%s", code, l.out)
	}
}

func TestRunSysCommandNeedsAbsolutePath(t *testing.T) {
	if err := runSysCommand("getent", "group", "tss"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("err %v", err)
	}
}

// The user database's entries, as getent prints them.
func TestPasswdAndGroupEntries(t *testing.T) {
	l := newLinuxInstall(t)
	l.db["passwd:carol"] = "carol:x:1003:1004:Carol,,,:/home/carol:/bin/zsh"
	if got, ok, err := l.a.passwd("carol"); err != nil || !ok || got != (account{name: "carol", uid: 1003, gid: 1004, home: "/home/carol", shell: "/bin/zsh"}) {
		t.Fatalf("%+v %v %v", got, ok, err)
	}
	if _, ok, err := l.a.passwd("nobody-here"); ok || err != nil {
		t.Fatalf("a missing account: %v %v", ok, err)
	}
	for _, bad := range []string{"carol:x:1003", "carol:x:abc:1004::/home/carol:/bin/sh", "carol:x:1003:-1::/home/carol:/bin/sh"} {
		l.db["passwd:carol"] = bad
		if _, ok, err := l.a.passwd("carol"); ok || err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	l.db["group:tss"] = "tss:x:106:alice,bob"
	if got, ok, err := l.a.groupMembers("tss"); err != nil || !ok || !slices.Equal(got, []string{"alice", "bob"}) {
		t.Fatalf("%q %v %v", got, ok, err)
	}
	l.db["group:tss"] = "tss:x:106:"
	if got, ok, err := l.a.groupMembers("tss"); err != nil || !ok || len(got) != 0 {
		t.Fatalf("%q %v %v", got, ok, err)
	}
	if _, ok, _ := l.a.groupMembers("nogroup"); ok {
		t.Fatal("a missing group was found")
	}
}

// install --system looks at who is in tss on every run, not only when it
// migrates: a fresh install on a machine where people are in the group
// (nazar 0.1.6 for another user, an administrator, other TPM software)
// warns and names them, since any program of theirs can reach the TPM. It
// installs all the same and takes nobody out. The nazar user itself, and an
// empty group, are no warning.
func TestInstallSystemWarnsOfTSSMembers(t *testing.T) {
	const tail = " in the tss group: any program of theirs can reach the TPM, including clearing it, which loses every key and secret; take out whoever has no need with: sudo gpasswd -d <name> tss"
	for _, c := range []struct {
		group, want string
	}{
		{"tss:x:106:alice,bob", "alice, bob are" + tail},
		{"tss:x:106:nazar,alice", "alice is" + tail},
		{"tss:x:106:ev\x1b[2Jil", `"ev\x1b[2Jil" is` + tail},
		{"tss:x:106:nazar", ""},
		{"tss:x:106:", ""},
	} {
		l := newLinuxInstall(t)
		l.db["group:tss"] = c.group
		l.systemInstall()
		line := "warning: " + c.want + "\nnext, as yourself: nazar install\n"
		if c.want == "" {
			if strings.Contains(l.out.String(), "warning") {
				t.Errorf("%s: install warns:\n%s", c.group, l.out)
			}
		} else if !strings.HasSuffix(l.out.String(), line) {
			t.Errorf("%s: output:\n%s\nwant it to end:\n%s", c.group, l.out, line)
		}
		if l.db["group:tss"] != c.group {
			t.Errorf("%s: the group is now %q; a fresh install takes nobody out", c.group, l.db["group:tss"])
		}
		for _, call := range l.sys {
			if strings.Contains(call, "gpasswd") {
				t.Errorf("%s: ran %q", c.group, call)
			}
		}

		l = newLinuxInstall(t)
		l.db["group:tss"] = c.group
		l.a.euid = func() int { return 0 }
		if code := l.run("--json", "install", "--system"); code != 0 {
			t.Fatalf("%s: exit %d %s", c.group, code, l.errb)
		}
		var out SystemInstallation
		if err := json.Unmarshal(l.out.Bytes(), &out); err != nil || out.Warning != c.want {
			t.Errorf("%s: --json warning %q, %v; want %q", c.group, out.Warning, err, c.want)
		}
	}
}
