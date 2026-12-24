package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/peertrust"
	"github.com/atas/nazar/internal/testutil"
	"github.com/atas/nazar/loaders"
	linuxfiles "github.com/atas/nazar/packaging/linux"
)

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
	l.mustRun(t, "--json", "install", "--system")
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
	testutil.WriteFile(t, filepath.Join(l.state(), "config", "config.yaml"), "version: 1\n", 0o640)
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
	testutil.Symlink(t, elsewhere, cfg)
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
		testutil.WriteFile(t, l.sysPath(testPolicyRel), old, 0o644)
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
	testutil.WriteFile(t, mine, "the admin's script", 0o755)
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
	testutil.WriteFile(t, l.sysPath("var/lib/nazar/4000"), "a file, not a folder", 0o600)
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
	testutil.Symlink(t, "/opt/other/nazar", mine)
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
	l.mustRun(t, "uninstall", "--system")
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
	l.mustRun(t, "--json", "uninstall", "--system")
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
		l.mustRun(t, "--json", "install", "--system")
		var out SystemInstallation
		if err := json.Unmarshal(l.out.Bytes(), &out); err != nil || out.Warning != c.want {
			t.Errorf("%s: --json warning %q, %v; want %q", c.group, out.Warning, err, c.want)
		}
	}
}
