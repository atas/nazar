package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/peertrust"
	"github.com/atas/nazar/internal/testutil"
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
	testTerminalRel  = "etc/systemd/user/nazar-terminal.service"
	testTermWantsRel = "etc/systemd/user/default.target.wants/nazar-terminal.service"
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
	tmp := testutil.RealDir(t)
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
	h.a.systemctl, h.a.sysSystemctl, h.a.sysCommand = l.fakeSystemctl, l.fakeSysSystemctl, l.fakeSysCommand
	h.a.getent, h.a.chown, h.a.oldAgentAnswers = l.fakeGetent, l.fakeChown, l.fakeOldAgent
	return l
}

// fakeSystemctl is systemctl --user: it notes the call, and starting the
// helper's unit brings the stub agent up.
func (l *linuxInstall) fakeSystemctl(args ...string) error {
	call := strings.Join(args, " ")
	l.systemctl = append(l.systemctl, call)
	if call == l.failOnCall {
		return errors.New("systemctl --user " + call + ": exit status 1: boom")
	}
	if call == "start nazar-terminal.service" && !l.noAgent && !l.agentUp {
		l.agentUp = true
		l.startAgent()
	}
	return nil
}

// fakeSysSystemctl is the system's systemctl: it notes the call.
func (l *linuxInstall) fakeSysSystemctl(args ...string) error {
	call := strings.Join(args, " ")
	l.sysctl = append(l.sysctl, call)
	if call == l.sysctlFail {
		return errors.New("systemctl " + call + ": exit status 1: boom")
	}
	return nil
}

// fakeSysCommand is a program install --system runs: it notes the call,
// and the account tools change the user database.
func (l *linuxInstall) fakeSysCommand(argv0 string, args ...string) error {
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

// fakeGetent reads the user database.
func (l *linuxInstall) fakeGetent(db, key string) (string, bool, error) {
	line, ok := l.db[db+":"+key]
	return line, ok, nil
}

// fakeChown notes the owner a file was given, and changes none.
func (l *linuxInstall) fakeChown(f *os.File, uid, gid int) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	l.owners = append(l.owners, ownerRec{fi, uid, gid})
	return nil
}

// fakeOldAgent notes the old install's socket that was probed, and
// answers as oldAgent says.
func (l *linuxInstall) fakeOldAgent(old *os.File, uid int) bool {
	if uid != l.uid {
		l.t.Errorf("the old agent's socket is checked against uid %d, want the user's %d", uid, l.uid)
	}
	l.probed = append(l.probed, filepath.Join(old.Name(), "run", "control.sock"))
	return l.oldAgent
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
	l.asRoot()
	l.mustRun(l.t, "install", "--system")
}

// asRoot makes the next commands run as root, as under sudo.
func (l *linuxInstall) asRoot() { l.a.euid = func() int { return 0 } }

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
	l.serve(l.t, replyFor)
}

// programs writes a nazar and a nazar-agent in dir, with different bytes.
func (l *linuxInstall) programs(dir string) (cli, agent string) {
	l.t.Helper()
	cli, agent = filepath.Join(dir, "nazar"), filepath.Join(dir, "nazar-agent")
	testutil.WriteFile(l.t, cli, "the cli "+dir, 0o755)
	testutil.WriteFile(l.t, agent, "the agent "+dir, 0o755)
	return cli, agent
}

func (l *linuxInstall) sysPath(rel string) string { return filepath.Join(l.sysRoot, rel) }

func (l *linuxInstall) lib() string { return l.sysPath("usr/lib/nazar") }

func (l *linuxInstall) state() string { return l.sysPath("var/lib/nazar/" + strconv.Itoa(l.uid)) }

func (l *linuxInstall) oldUnitPath() string {
	return filepath.Join(l.home, ".config", "systemd", "user", "nazar-agent.service")
}

func (l *linuxInstall) oldAutostartPath() string {
	return filepath.Join(l.home, ".config", "autostart", "nazar-agent.desktop")
}

func (l *linuxInstall) binDir() string { return filepath.Join(l.home, ".local", "bin") }

func (l *linuxInstall) unit() string { return "nazar-agent@" + strconv.Itoa(l.uid) + ".service" }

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

// ran are the system commands install --system ran whose line contains
// name, in order.
func (l *linuxInstall) ran(name string) []string {
	var calls []string
	for _, c := range l.sys {
		if strings.Contains(c, name) {
			calls = append(calls, c)
		}
	}
	return calls
}

// gone reports each of paths that exists (as anything, a link included)
// and goes on: lstatGone for a list, without stopping the test.
func (l *linuxInstall) gone(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s exists (%v)", p, err)
		}
	}
}

// userWroteNothing: no unit, no ~/.nazar, no links and no systemctl call.
func (l *linuxInstall) userWroteNothing() {
	l.t.Helper()
	l.gone(l.t, filepath.Join(l.home, ".config"), layout.Root(l.home), filepath.Join(l.home, ".local"))
	if len(l.systemctl) != 0 {
		l.t.Errorf("systemctl --user ran: %q", l.systemctl)
	}
}

// systemWroteNothing: nothing under the system root, no program run, no
// owner set and no systemctl call.
func (l *linuxInstall) systemWroteNothing() {
	l.t.Helper()
	l.gone(l.t, l.sysRoot)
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
