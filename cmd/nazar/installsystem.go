package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/boundedio"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/hexsum"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/peertrust"
	"github.com/atas/nazar/loaders"
	linuxfiles "github.com/atas/nazar/packaging/linux"
)

// `sudo <nazar> install --system` and `uninstall --system`: the accounts,
// the programs, the units and the state folder (design 15.7; installlinux.go
// has the overview).

const (
	// Where install --system puts its files, under a.sysRoot.
	policyFile           = "/usr/share/polkit-1/actions/dev.nazar.authenticate.policy"
	udevRuleFile         = "/etc/udev/rules.d/70-nazar-tpm.rules"
	agentUnitFile        = "/etc/systemd/system/" + linuxfiles.AgentUnitName
	sessionUnitFile      = "/etc/systemd/user/" + linuxfiles.SessionUnitName
	sessionWantsLink     = "/etc/systemd/user/graphical-session.target.wants/" + linuxfiles.SessionUnitName
	terminalUnitFile     = "/etc/systemd/user/" + linuxfiles.TerminalUnitName
	terminalWantsLink    = "/etc/systemd/user/default.target.wants/" + linuxfiles.TerminalUnitName
	sessionAutostartFile = "/etc/xdg/autostart/nazar-session.desktop"
	systemBinDir         = "/usr/local/bin"
	stateRoot            = "/var/lib/nazar"

	// maxProgramSize bounds the two programs install --system copies.
	maxProgramSize = 256 << 20
)

// runSystemSystemctl runs /usr/bin/systemctl against the system manager.
func runSystemSystemctl(args ...string) error {
	return runProgram("systemctl", "/usr/bin/systemctl", args...)
}

// runSysCommand runs one of install --system's programs by absolute path.
func runSysCommand(argv0 string, args ...string) error {
	if !filepath.IsAbs(argv0) {
		return fmt.Errorf("%s: not an absolute path", argv0)
	}
	return runProgram(argv0, argv0, args...)
}

// runGetent asks the machine's user database (/usr/bin/getent, so every
// source the machine uses counts, not /etc/passwd alone) for one entry of
// passwd or group. No entry is found=false, not an error.
func runGetent(db, key string) (string, bool, error) {
	out, err := exec.Command("/usr/bin/getent", db, key).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 2 {
			return "", false, nil
		}
		return "", false, fmt.Errorf("/usr/bin/getent %s %s: %v", db, key, err)
	}
	line, _, _ := strings.Cut(string(out), "\n")
	return line, line != "", nil
}

// account is one entry of the passwd database.
type account struct {
	name     string
	uid, gid int
	home     string
	shell    string
}

// passwd looks up an account by name or by uid in digits.
func (a *app) passwd(key string) (account, bool, error) {
	line, found, err := a.getent("passwd", key)
	if err != nil || !found {
		return account{}, false, err
	}
	f := strings.Split(line, ":")
	if len(f) != 7 {
		return account{}, false, fmt.Errorf("the passwd entry of %s has %d fields, not 7", key, len(f))
	}
	uid, err1 := strconv.ParseUint(f[2], 10, 31)
	gid, err2 := strconv.ParseUint(f[3], 10, 31)
	if err1 != nil || err2 != nil {
		return account{}, false, fmt.Errorf("the passwd entry of %s has no numeric uid and gid", key)
	}
	return account{name: f[0], uid: int(uid), gid: int(gid), home: f[5], shell: f[6]}, true, nil
}

// groupMembers looks up a group: whether it exists, and the members its
// entry lists (people who have it as their primary group are not listed).
func (a *app) groupMembers(name string) ([]string, bool, error) {
	line, found, err := a.getent("group", name)
	if err != nil || !found {
		return nil, false, err
	}
	f := strings.Split(line, ":")
	if len(f) != 4 {
		return nil, false, fmt.Errorf("the group entry of %s has %d fields, not 4", name, len(f))
	}
	var members []string
	for _, m := range strings.Split(f[3], ",") {
		if m != "" {
			members = append(members, m)
		}
	}
	return members, true, nil
}

// noLoginShells are the shells a system account has.
var noLoginShells = []string{"/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/false", "/usr/bin/false"}

// systemAccount reports why acct can't be the agent's user, or "". The
// agent's user must be nobody's login: a person who could log in as it
// could read every vault.
func systemAccount(acct account) string {
	switch {
	case acct.uid == 0:
		return "it is root"
	case acct.uid >= 1000:
		return fmt.Sprintf("its uid %d is a person's, not a system account's", acct.uid)
	case !slices.Contains(noLoginShells, acct.shell):
		return fmt.Sprintf("it has a login shell (%s)", acct.shell)
	}
	return ""
}

// SystemInstallation is install --system's and uninstall --system's --json
// reply.
type SystemInstallation struct {
	control.TypeMeta
	// Lib is the folder of the programs, State the state folder of the
	// user who ran sudo, Unit that user's agent.
	Lib   string `json:"lib"`
	State string `json:"state,omitempty"`
	Unit  string `json:"unit,omitempty"`
	// Files are the files written, or removed by uninstall, outside Lib.
	Files     []string        `json:"files"`
	Links     []string        `json:"links"`
	Migration *LinuxMigration `json:"migration,omitempty"`
	// Warning: who else is in the tss group (tssWarning).
	Warning     string   `json:"warning,omitempty"`
	Next        string   `json:"next,omitempty"`
	Kept        []string `json:"kept,omitempty"`
	Uninstalled bool     `json:"uninstalled"`
}

// tssWarning is install --system's warning when the tss group lists
// members other than the agent's user, or "". Install puts nobody in tss
// and takes out only the person whose old install it migrates, so anyone
// an administrator, another program or nazar 0.1.6 (for another user) put
// there is still in it. It is a warning and not a refusal: other TPM
// software has its reasons, and the keys stay closed to them (the vault is
// not theirs to read). Names come from the group database and are quoted
// when they are not plain.
func tssWarning(members []string) string {
	var others []string
	for _, m := range members {
		if m != agentUser {
			others = append(others, term(m))
		}
	}
	if len(others) == 0 {
		return ""
	}
	verb := "is"
	if len(others) > 1 {
		verb = "are"
	}
	return fmt.Sprintf("%s %s in the tss group: any program of theirs can reach the TPM, including clearing it, which loses every key and secret; take out whoever has no need with: sudo gpasswd -d <name> tss",
		strings.Join(others, ", "), verb)
}

// sudoUser is the person install --system runs for: the account SUDO_UID
// and SUDO_USER name. The command needs root, through sudo, from a person:
// that person's uid is the agent instance, and their primary group reads
// the state.
func (a *app) sudoUser() (account, error) {
	needSudo := control.NewProblem(control.CodeError, "install --system: run it with sudo")
	name, uidText := a.getenv("SUDO_USER"), a.getenv("SUDO_UID")
	if a.euid() != 0 || name == "" || name == "root" || !uidRE.MatchString(uidText) {
		return account{}, needSudo
	}
	uid, err := strconv.ParseUint(uidText, 10, 31)
	if err != nil || uid == 0 {
		return account{}, needSudo
	}
	who, found, err := a.passwd(uidText)
	if err != nil {
		return account{}, control.NewProblem(control.CodeError, "install --system: %v", err)
	}
	if !found || who.name != name || who.uid != int(uid) {
		return account{}, control.NewProblem(control.CodeError, "install --system: the user database has no account %s with uid %s", name, uidText)
	}
	if who.name == agentUser {
		return account{}, control.NewProblem(control.CodeError, "install --system: %s is the agent's own account; run it with sudo as yourself", agentUser)
	}
	if !filepath.IsAbs(who.home) {
		return account{}, control.NewProblem(control.CodeError, "install --system: the home of %s in the user database is not an absolute path", name)
	}
	return who, nil
}

// systemFiles are the files install --system writes outside the lib
// folder, in the order it writes them; uninstall --system removes them, and
// the wantsLinks.
var systemFiles = []struct {
	path string
	data []byte
}{
	{agentUnitFile, linuxfiles.AgentUnit},
	{sessionUnitFile, linuxfiles.SessionUnit},
	{terminalUnitFile, linuxfiles.TerminalUnit},
	{sessionAutostartFile, linuxfiles.SessionAutostart},
	{policyFile, linuxfiles.Policy},
	{udevRuleFile, linuxfiles.UdevRule},
}

// wantsLinks are the links that start the two helpers at login, each to its
// unit: the terminal helper at every login, the session helper with a
// desktop.
var wantsLinks = []string{sessionWantsLink, terminalWantsLink}

// uidRE is a uid in plain digits.
var uidRE = regexp.MustCompile(`^[0-9]{1,10}$`)

// readProgram reads one of the two programs install copies.
func readProgram(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := boundedio.ReadAll(f, maxProgramSize)
	if errors.Is(err, boundedio.ErrTooLarge) || err == nil && len(data) == 0 {
		return nil, fmt.Errorf("%s is empty or larger than %d bytes", path, maxProgramSize)
	}
	return data, err
}

// stateUIDs are the uids that have a state folder: the numeric folders of
// /var/lib/nazar, in order. Each has an agent instance.
func (a *app) stateUIDs() []int {
	ents, err := os.ReadDir(a.rooted(stateRoot))
	if err != nil {
		return nil
	}
	var uids []int
	for _, e := range ents {
		if !e.IsDir() || !uidRE.MatchString(e.Name()) {
			continue
		}
		if n, err := strconv.ParseUint(e.Name(), 10, 31); err == nil && n != 0 && strconv.FormatUint(n, 10) == e.Name() {
			uids = append(uids, int(n))
		}
	}
	sort.Ints(uids)
	return uids
}

// systemInstall is one run of install --system: what check found, then
// what each step made.
type systemInstall struct {
	a *app
	// who ran sudo, and the agent's account (haveNazar: it exists).
	who, nazar account
	haveNazar  bool
	// The programs, read once, so what is hashed is what is installed.
	cli, agent []byte
	sys        layout.System
	// links are the links in /usr/local/bin.
	links []string
	mig   *migrationPlan

	files    []string
	migrated *LinuxMigration
	warning  string
	unit     string
}

// installSystem is what needs root (design 15.7): the nazar user, the
// programs and the record in /usr/lib/nazar, the units, the polkit action
// and the udev rule, the state folder of the person who ran sudo, the
// migration of that person's old ~/.nazar, and the start of their agent.
// It is also the upgrade. Every check runs before the first write. No
// person is ever added to a group.
func (a *app) installSystem() int {
	if a.sysCommand == nil || a.euid == nil || a.executable == nil || a.sysSystemctl == nil || a.chown == nil || a.getent == nil || a.oldAgentAnswers == nil {
		return a.errorf("install: not available in this build")
	}
	in := &systemInstall{a: a}
	defer func() {
		if in.mig != nil {
			in.mig.src.Close()
		}
	}()
	for _, step := range []func() error{in.check, in.ensureAccount, in.installPrograms, in.installUnits, in.makeState, in.startAgents} {
		if err := step(); err != nil {
			var p *control.Problem
			if errors.As(err, &p) {
				return a.fail(err)
			}
			return a.errorf("install --system: %v", err)
		}
	}
	const next = "next, as yourself: nazar install"
	out := SystemInstallation{TypeMeta: control.Meta("SystemInstallation"), Lib: in.sys.Lib, State: in.sys.State, Unit: in.unit, Files: in.files, Links: in.links, Migration: in.migrated, Warning: in.warning, Next: next}
	return a.emit(out, func() { a.printSystemInstallation(out, in.who.name) })
}

// check is everything before the first write: who ran sudo, the agent's
// account, the two programs, the link slots and the old ~/.nazar.
func (in *systemInstall) check() (err error) {
	a := in.a
	if in.who, err = a.sudoUser(); err != nil {
		return err
	}
	// The agent's account. One that exists must be a system account.
	if in.nazar, in.haveNazar, err = a.passwd(agentUser); err != nil {
		return err
	}
	if in.haveNazar {
		if why := systemAccount(in.nazar); why != "" {
			return fmt.Errorf("the account %s can't be nazar-agent's: %s; nazar-agent needs that name for a system account of its own, so nothing was installed", agentUser, why)
		}
	}
	// The programs: this CLI and the nazar-agent next to it.
	cli, err := a.executable()
	if err != nil {
		return fmt.Errorf("can't tell where this nazar runs from: %v", err)
	}
	if filepath.Base(cli) != cliExeName {
		return fmt.Errorf("run it from the program named nazar, not %s", cli)
	}
	if in.cli, err = readProgram(cli); err != nil {
		return err
	}
	if in.agent, err = readProgram(filepath.Join(filepath.Dir(cli), appExeName)); err != nil {
		return fmt.Errorf("no nazar-agent next to %s: %v", cli, err)
	}
	in.sys = a.systemOf(in.who.uid)
	if in.links, err = claimLinks(a.rooted(systemBinDir), isLinuxCLILink, "move it away"); err != nil {
		return control.AsProblem(err) // said as it is, with no "install --system:" before it
	}
	for _, l := range wantsLinks {
		l = a.rooted(l)
		if fi, err := os.Lstat(l); err == nil && fi.Mode()&fs.ModeSymlink == 0 {
			return fmt.Errorf("%s exists and is not a link; move it away", l)
		}
	}
	in.mig, err = a.planMigration(in.who, in.sys)
	return err
}

// ensureGroup makes the system group name when it is missing.
func (a *app) ensureGroup(name string) error {
	if _, found, err := a.groupMembers(name); err != nil || found {
		return err
	}
	return a.sysCommand("/usr/sbin/groupadd", "--system", name)
}

// ensureAccount makes the agent's group and user when they are missing.
func (in *systemInstall) ensureAccount() (err error) {
	a := in.a
	if in.haveNazar {
		return nil
	}
	if err := a.ensureGroup(agentUser); err != nil {
		return err
	}
	if err := a.sysCommand("/usr/sbin/useradd", "--system", "--gid", agentUser, "--home-dir", stateRoot, "--no-create-home", "--shell", "/usr/sbin/nologin", agentUser); err != nil {
		return err
	}
	if in.nazar, in.haveNazar, err = a.passwd(agentUser); err != nil {
		return err
	}
	if !in.haveNazar {
		return fmt.Errorf("the account %s is not in the user database after useradd made it", agentUser)
	}
	if why := systemAccount(in.nazar); why != "" {
		return fmt.Errorf("the account %s useradd made can't be nazar-agent's: %s", agentUser, why)
	}
	return nil
}

// installPrograms writes the programs, the loaders and the record into
// /usr/lib/nazar, and the links into /usr/local/bin.
func (in *systemInstall) installPrograms() error {
	a := in.a
	lib, err := a.openRootDir(in.sys.Lib)
	if err != nil {
		return err
	}
	defer lib.Close()
	if err := a.putFile(lib, cliExeName, in.cli, 0o755, owner{}); err != nil {
		return err
	}
	if err := a.putFile(lib, appExeName, in.agent, 0o755, owner{}); err != nil {
		return err
	}
	if err := a.installLoaders(in.sys.LoaderDir()); err != nil {
		return err
	}
	rec := peertrust.Record{
		CLI:      peertrust.Binary{Path: filepath.Join(layout.SystemLib, cliExeName), SHA256: hexsum.Of(in.cli)},
		Agent:    peertrust.Binary{Path: filepath.Join(layout.SystemLib, appExeName), SHA256: hexsum.Of(in.agent)},
		AgentUID: in.nazar.uid,
	}
	if err := peertrust.Write(in.sys.Lib, rec); err != nil {
		return err
	}
	if err := a.sysMkdirAll(a.rooted(systemBinDir)); err != nil {
		return err
	}
	return relink(a.rooted(systemBinDir), in.links, filepath.Join(in.sys.Lib, cliExeName))
}

// installUnits writes the units, the autostart entry, the polkit action
// and the udev rule, and makes the tss group. The device goes to the
// group; no person does.
func (in *systemInstall) installUnits() error {
	a := in.a
	for _, f := range systemFiles {
		if err := a.putSysFile(a.rooted(f.path), f.data, 0o644); err != nil {
			return err
		}
		in.files = append(in.files, a.rooted(f.path))
	}
	for _, l := range wantsLinks {
		l = a.rooted(l)
		if err := a.sysMkdirAll(filepath.Dir(l)); err != nil {
			return err
		}
		os.Remove(l) // a link, or nothing: check saw to it
		if err := os.Symlink("../"+filepath.Base(l), l); err != nil {
			return err
		}
		in.files = append(in.files, l)
	}
	if err := a.ensureGroup("tss"); err != nil {
		return err
	}
	for _, c := range [][]string{
		{"/usr/bin/udevadm", "control", "--reload-rules"},
		{"/usr/bin/udevadm", "trigger", "--subsystem-match=tpmrm", "--action=change"},
	} {
		if err := a.sysCommand(c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// makeState makes the state folder of the person who ran sudo (design
// 15.2; the vault is the agent's to make) and copies the old ~/.nazar into
// it, when there is one.
func (in *systemInstall) makeState() error {
	a := in.a
	states, err := a.openRootDir(a.rooted(stateRoot))
	if err != nil {
		return err
	}
	defer states.Close()
	shared := owner{in.nazar.uid, in.who.gid} // the agent's, and the person's group reads
	state, err := a.subDir(states, strconv.Itoa(in.who.uid), 0o750, shared)
	if err != nil {
		return err
	}
	defer state.Close()
	for _, n := range []string{"config", "keys", "log"} {
		d, err := a.subDir(state, n, 0o750|fs.ModeSetgid, shared)
		if err != nil {
			return err
		}
		d.Close()
	}
	if in.mig != nil {
		if in.migrated, err = a.migrateOld(in.mig, in.who, in.nazar, state); err != nil {
			return err
		}
	}
	// Who else is in tss, after the migration took this person out.
	tssMembers, _, err := a.groupMembers("tss")
	if err != nil {
		return err
	}
	in.warning = tssWarning(tssMembers)
	return nil
}

// startAgents makes every instance run the new program, and enables and
// starts this person's.
func (in *systemInstall) startAgents() error {
	a := in.a
	in.unit = agentInstance(in.who.uid)
	calls := [][]string{{"daemon-reload"}}
	for _, uid := range a.stateUIDs() {
		calls = append(calls, []string{"try-restart", agentInstance(uid)})
	}
	calls = append(calls, []string{"enable", "--now", in.unit})
	for _, call := range calls {
		if err := a.sysSystemctl(call...); err != nil {
			return fmt.Errorf("everything is installed but %s is not started: %v", in.unit, err)
		}
	}
	return nil
}

// printSystemInstallation is the human view of install --system, run for
// user.
func (a *app) printSystemInstallation(out SystemInstallation, user string) {
	fmt.Fprintf(a.stdout, "installed nazar in %s\n", term(out.Lib))
	fmt.Fprintf(a.stdout, "  agent %s, running as the %s user\n", term(out.Unit), agentUser)
	fmt.Fprintf(a.stdout, "  state %s\n", term(out.State))
	fmt.Fprintf(a.stdout, "  links %s\n", term(strings.Join(out.Links, ", ")))
	if m := out.Migration; m != nil {
		fmt.Fprintf(a.stdout, "migrated %d files from %s\n", m.Copied, term(m.From))
		printLines(a.stdout, "  skipped ", m.Skipped)
		if m.TSSRemoved {
			fmt.Fprintf(a.stdout, "  removed %s from the tss group\n", term(user))
		}
		for _, n := range m.Notes {
			fmt.Fprintf(a.stdout, "  %s\n", n)
		}
	}
	if out.Warning != "" {
		fmt.Fprintf(a.stdout, "warning: %s\n", out.Warning)
	}
	fmt.Fprintln(a.stdout, out.Next)
}

// installLoaders writes nazar run's loaders into dir, root's, readable by
// everyone: the agent compares them and a receiver of any user loads them.
func (a *app) installLoaders(dir string) error {
	if err := loaders.Install(dir); err != nil {
		return err
	}
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		mode := fs.FileMode(0o644)
		var f *os.File
		if d.IsDir() {
			mode = 0o755
			f, err = openDir(p)
		} else {
			var fd int
			fd, err = unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			f = os.NewFile(uintptr(fd), p)
		}
		if err != nil {
			return &fs.PathError{Op: "open", Path: p, Err: err}
		}
		defer f.Close()
		return a.own(f, owner{}, mode)
	})
}

// uninstallSystem stops and disables every agent instance and removes what
// install --system wrote for the machine (design 15.7). The state in
// /var/lib/nazar, the nazar user and the tss group stay, and it says so:
// the state is every user's keys. An agent that could not be stopped is
// still running, so nothing is removed then.
func (a *app) uninstallSystem() int {
	if a.euid == nil || a.sysSystemctl == nil {
		return a.errorf("uninstall: not available in this build")
	}
	if a.euid() != 0 {
		return a.errorf("uninstall --system: run it with sudo")
	}
	for _, uid := range a.stateUIDs() {
		if err := stopUnit(a.rooted(agentUnitFile), func() error { return a.sysSystemctl("disable", "--now", agentInstance(uid)) }); err != nil {
			return a.errorf("uninstall --system: can't stop %s, so nothing was removed: %v", agentInstance(uid), err)
		}
	}
	lib := a.rooted(layout.SystemLib)
	var files []string
	for _, f := range systemFiles {
		files = append(files, a.rooted(f.path))
	}
	for _, l := range wantsLinks {
		files = append(files, a.rooted(l))
	}
	for _, p := range files {
		if err := removeIfPresent(p); err != nil {
			return a.fail(err)
		}
	}
	links := removeLinks(a.rooted(systemBinDir), func(t string) bool { return t == filepath.Join(lib, cliExeName) })
	if err := os.RemoveAll(lib); err != nil {
		return a.fail(err)
	}
	if err := a.sysSystemctl("daemon-reload"); err != nil {
		return a.errorf("uninstall --system: the files are removed, but: %v", err)
	}
	kept := []string{a.rooted(stateRoot) + " (every user's keys, secrets and config)", "the " + agentUser + " user and group", "the tss group"}
	out := SystemInstallation{TypeMeta: control.Meta("SystemInstallation"), Lib: lib, Files: files, Links: links, Kept: kept, Uninstalled: true}
	return a.emit(out, func() {
		fmt.Fprintf(a.stdout, "removed nazar from this machine: %s, its units, the polkit action and the udev rule\n", term(lib))
		fmt.Fprintf(a.stdout, "  kept %s\n", term(strings.Join(kept, ", ")))
	})
}
