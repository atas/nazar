package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/peertrust"
	"github.com/atas/nazar/loaders"
	linuxfiles "github.com/atas/nazar/packaging/linux"
)

// Install on Linux (design 15.7). nazar-agent runs as the system user
// `nazar`, one instance per person, so the install has two parts:
//
//   - `sudo <nazar> install --system` puts the programs, the units, the
//     polkit action and the udev rule on the machine, makes the state folder
//     of the person who ran sudo, migrates an old ~/.nazar and starts that
//     person's agent. It is also the upgrade.
//   - `nazar install`, as yourself, makes the ~/.nazar links and the links
//     in the bin folder and starts the session helper.
//
// This file has no _linux suffix on purpose: everything it touches outside
// the home and the system root (a.sysRoot) goes through seams, so its tests
// run on every OS and never touch a real machine. The seams' production
// values run only on Linux (main sets them there).

const (
	// agentUser is the system user, and group, the agent runs as.
	agentUser = "nazar"
	// sessionService is the session helper's user unit.
	sessionService = linuxfiles.SessionUnitName
	// oldAgentService is the user unit of the per-user agent, which design
	// 15 removed. `nazar install` stops and removes it.
	oldAgentService = "nazar-agent.service"

	// Where install --system puts its files, under a.sysRoot.
	policyFile           = "/usr/share/polkit-1/actions/dev.nazar.authenticate.policy"
	udevRuleFile         = "/etc/udev/rules.d/70-nazar-tpm.rules"
	agentUnitFile        = "/etc/systemd/system/" + linuxfiles.AgentUnitName
	sessionUnitFile      = "/etc/systemd/user/" + linuxfiles.SessionUnitName
	sessionWantsLink     = "/etc/systemd/user/graphical-session.target.wants/" + linuxfiles.SessionUnitName
	sessionAutostartFile = "/etc/xdg/autostart/nazar-session.desktop"
	systemBinDir         = "/usr/local/bin"
	stateRoot            = "/var/lib/nazar"

	// agentAnswerWait is how long install waits for the agent's control
	// socket to answer.
	agentAnswerWait = 10 * time.Second
	agentAnswerPoll = 200 * time.Millisecond

	// A migration takes at most maxMigrateFiles files of at most
	// maxMigrateSize bytes each from the old ~/.nazar.
	maxMigrateFiles = 4096
	maxMigrateSize  = 1 << 20
	// maxProgramSize bounds the two programs install --system copies.
	maxProgramSize = 256 << 20
)

// homeLinks are the links `nazar install` makes in ~/.nazar (design 15.2).
var homeLinks = []string{"config", "keys", "log", "run"}

// agentInstance is the system unit that serves uid.
func agentInstance(uid int) string {
	return strings.Replace(linuxfiles.AgentUnitName, "@", "@"+strconv.Itoa(uid), 1)
}

// runSystemctl runs /usr/bin/systemctl --user (absolute path, never $PATH).
func runSystemctl(args ...string) error {
	return runSystemSystemctl(append([]string{"--user"}, args...)...)
}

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

// chownFile gives an open file or folder to uid and gid.
func chownFile(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }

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

// LinuxInstallation is install's and uninstall's --json reply on Linux.
type LinuxInstallation struct {
	control.TypeMeta
	// Unit is the session helper's user unit, Agent the system unit that
	// serves this user.
	Unit  string `json:"unit"`
	Agent string `json:"agent"`
	// Root is ~/.nazar, the folder of the four links.
	Root  string   `json:"root"`
	Links []string `json:"links"`
	// Moved is where an old install's ~/.nazar went.
	Moved       string   `json:"moved,omitempty"`
	Kept        []string `json:"kept,omitempty"`
	PathHint    string   `json:"pathHint,omitempty"`
	Warning     string   `json:"warning,omitempty"`
	Uninstalled bool     `json:"uninstalled"`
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

// LinuxMigration is what install --system took from an old ~/.nazar.
type LinuxMigration struct {
	From    string   `json:"from"`
	Copied  int      `json:"copied"`
	Skipped []string `json:"skipped"`
	// TSSRemoved: the user was taken out of the tss group.
	TSSRemoved bool     `json:"tssRemoved"`
	Notes      []string `json:"notes"`
}

// migrationNotes are what the user must know after a migration. The
// migrated keys are the old vault's own blobs, so a copy of that vault
// still works on this TPM for whoever can reach it.
var migrationNotes = []string{
	"every key is blocked until you run: nazar config apply",
	"the migrated keys and secrets are the ones any program of yours could read and copy before: rotate the secrets that matter and make new keys",
	"the audit log starts fresh",
}

// tssRebootNote is the note of a migration that took the user out of tss.
// Leaving the group changes no process that runs already. Logging out is
// not enough either: the user's systemd manager keeps the groups it
// started with while any session of the user is open or lingering is on,
// and every user service and `systemd-run --user` program it starts later
// gets them too. So the user is told to reboot, and nothing here says the
// TPM is closed to them yet.
const tssRebootNote = "reboot now: programs that are running, and your systemd user manager, which starts new ones, keep the tss group until then; with a copy of the old vault they can use the migrated keys with no prompt"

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

// rooted is a system path under a.sysRoot ("" in production).
func (a *app) rooted(p string) string { return filepath.Join(a.sysRoot, p) }

// systemOf is the system layout of uid under a.sysRoot: what install
// --system writes for that user.
func (a *app) systemOf(uid int) layout.System {
	s := layout.SystemFor(uid)
	return layout.System{State: a.rooted(s.State), Run: a.rooted(s.Run), Lib: a.rooted(s.Lib)}
}

// oldUnitFile and oldAutostartFile are the per-user agent's unit and
// autostart entry, which the old install wrote.
func (a *app) oldUnitFile() string {
	return filepath.Join(a.home(), ".config", "systemd", "user", oldAgentService)
}

func (a *app) oldAutostartFile() string {
	return filepath.Join(a.home(), ".config", "autostart", "nazar-agent.desktop")
}

// isLinuxCLILink: a link target that names a nazar CLI of some version:
// an absolute path whose file is called nazar. The string is judged, never
// followed, because an upgrade may have removed the old version's folder.
func isLinuxCLILink(target string) bool {
	return filepath.IsAbs(target) && filepath.Base(target) == cliExeName
}

// oldRoot says whether ~/.nazar at root is the per-user install's folder:
// a real folder that holds that install's record, its vault or loaders, or
// a real file or folder where the new layout has a link.
func oldRoot(root string) bool {
	for _, n := range []string{"install.json", "vault", "loaders"} {
		if _, err := os.Lstat(filepath.Join(root, n)); err == nil {
			return true
		}
	}
	for _, n := range homeLinks {
		if fi, err := os.Lstat(filepath.Join(root, n)); err == nil && fi.Mode()&fs.ModeSymlink == 0 {
			return true
		}
	}
	return false
}

// installLinux is `nazar install` as the user: the ~/.nazar links, the
// links in the bin folder and the session helper. The machine's part must
// be there already, and be this CLI's. Every check runs before the first
// write or systemctl call, so a refusal changes nothing, and running it
// again repairs the setup.
func (a *app) installLinux(args []string) int {
	opts, err := a.parseInstall("install", args)
	if err != nil {
		return a.fail(err)
	}
	if opts.system {
		return a.installSystem()
	}
	if a.systemctl == nil || a.euid == nil || a.executable == nil {
		return a.errorf("install: not available in this build")
	}
	if a.euid() == 0 {
		return a.errorf("install: run it as yourself, not as root; only install --system takes sudo")
	}
	if !filepath.IsAbs(a.home()) {
		return a.errorf("install: $HOME must be an absolute path")
	}
	cli, err := a.executable()
	if err != nil {
		return a.errorf("install: can't tell where this nazar runs from: %v", err)
	}
	sys := a.system()
	if err := a.checkMachineInstall(cli, sys); err != nil {
		return a.fail(err)
	}
	links := []string{}
	if !opts.noLinks {
		if links, err = claimLinks(opts.binDir, isLinuxCLILink, "move it away or use --bin-dir"); err != nil {
			return a.fail(err)
		}
	}
	root := layout.Root(a.home())
	moved, err := planOldRoot(root)
	if err != nil {
		return a.fail(err)
	}

	// The checks are done: from here on it writes.
	if err := a.retireOldAgent(); err != nil {
		return a.fail(err)
	}
	if err := linkHome(root, moved, sys); err != nil {
		return a.fail(err)
	}
	if err := relink(opts.binDir, links, filepath.Join(sys.Lib, cliExeName)); err != nil {
		return a.fail(err)
	}
	for _, call := range [][]string{{"daemon-reload"}, {"start", sessionService}} {
		if err := a.systemctl(call...); err != nil {
			return a.errorf("install: the links are made but %s is not started: %v", sessionService, err)
		}
	}
	agent := agentInstance(a.uid())
	if err := a.waitForAgent(); err != nil {
		return a.errorf("install: nazar-agent did not answer in %v: %v; see its log: journalctl -u %s", agentAnswerWait, err, agent)
	}
	out := LinuxInstallation{TypeMeta: control.Meta("Installation"), Unit: sessionService, Agent: agent, Root: root, Links: links, Moved: moved,
		PathHint: a.pathHint(opts.binDir, opts.noLinks)}
	// The helper's unit is wanted by graphical-session.target, which the
	// desktop activates at login (GNOME and KDE do; Xfce, MATE, sway, i3
	// and Hyprland may not without extra setup). Where it doesn't, only the
	// autostart entry starts the helper, and sway, Hyprland and other
	// window managers run no autostart entries. This install started the
	// helper itself, so everything looks fine until the next login: where
	// the target is not active in this session, install says so.
	if a.systemctl("is-active", graphicalTarget) != nil {
		out.Warning = noGraphicalTargetWarning
	}
	return a.emit(out, func() { a.printLinuxInstallation(out) })
}

// checkMachineInstall checks the machine's part of the install: the record
// names the CLI the agent accepts, so one that is missing or names another
// CLI means install --system has not run for this version; and this user
// has a state folder.
func (a *app) checkMachineInstall(cli string, sys layout.System) error {
	rec, err := peertrust.Read(a.recordDir())
	switch {
	case errors.Is(err, peertrust.ErrNotInstalled):
		return control.NewProblem(control.CodeError, "install: nazar is not installed on this machine yet; run: sudo %s install --system", cli)
	case err != nil:
		return control.NewProblem(control.CodeError, "install: %v; run: sudo %s install --system", err, cli)
	}
	hash, err := peertrust.HashFile(cli)
	if err != nil {
		return err
	}
	if hash != rec.CLI.SHA256 {
		return control.NewProblem(control.CodeError, "install: the nazar installed on this machine is not this one (an upgrade?); run: sudo %s install --system", cli)
	}
	if fi, err := os.Stat(filepath.Dir(sys.ConfigFile())); err != nil || !fi.IsDir() {
		return control.NewProblem(control.CodeError, "install: nazar is not set up for you on this machine yet; run: sudo %s install --system", cli)
	}
	return nil
}

// planOldRoot looks at ~/.nazar at root and writes nothing: when it is the
// per-user install's folder (oldRoot), moved is where install will move it,
// a name that must be free.
func planOldRoot(root string) (moved string, err error) {
	fi, err := os.Lstat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !fi.IsDir() {
		return "", control.NewProblem(control.CodeError, "install: %s is not a folder; move it away", root)
	}
	if !oldRoot(root) {
		return "", nil
	}
	moved = root + ".v1"
	if _, err := os.Lstat(moved); !errors.Is(err, fs.ErrNotExist) {
		return "", control.NewProblem(control.CodeError, "install: %s is the old install's folder and %s exists already; move one of them away", root, moved)
	}
	return moved, nil
}

// retireOldAgent stops the per-user agent of the old install, then removes
// its unit and autostart entry. A unit that is not there has nothing to
// stop.
func (a *app) retireOldAgent() error {
	oldUnit := a.oldUnitFile()
	_, statErr := os.Lstat(oldUnit)
	if err := a.systemctl("disable", "--now", oldAgentService); err != nil && statErr == nil {
		return control.NewProblem(control.CodeError, "install: can't stop the old %s, so nothing was changed: %v", oldAgentService, err)
	}
	for _, p := range []string{oldUnit, a.oldAutostartFile()} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// linkHome makes ~/.nazar at root with its four links into sys, after
// moving an old install's folder to moved (planOldRoot).
func linkHome(root, moved string, sys layout.System) error {
	if moved != "" {
		if err := os.Rename(root, moved); err != nil {
			return err
		}
	}
	if err := os.Mkdir(root, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	for _, n := range homeLinks {
		to := filepath.Join(sys.State, n)
		if n == "run" {
			to = sys.Run
		}
		l := filepath.Join(root, n)
		// oldRoot found no real file here: the name is free or a link.
		if fi, err := os.Lstat(l); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			if err := os.Remove(l); err != nil {
				return err
			}
		}
		if err := os.Symlink(to, l); err != nil {
			return control.NewProblem(control.CodeError, "install: %v; only links are replaced in %s", err, root)
		}
	}
	return nil
}

// printLinuxInstallation is the human view of `nazar install`.
func (a *app) printLinuxInstallation(out LinuxInstallation) {
	fmt.Fprintf(a.stdout, "installed\n  agent %s (a system service, running as the %s user)\n", term(out.Agent), agentUser)
	fmt.Fprintf(a.stdout, "  session helper %s (it shows nazar's dialogs in your session)\n", term(out.Unit))
	fmt.Fprintf(a.stdout, "  %s, with links to your config, public keys, log and sockets\n", term(out.Root))
	if out.Moved != "" {
		fmt.Fprintf(a.stdout, "  the old install's folder is now %s; it still holds the old vault, so delete it once this setup works: rm -rf %s\n", term(out.Moved), term(out.Moved))
	}
	if len(out.Links) > 0 {
		fmt.Fprintf(a.stdout, "  links %s\n", term(strings.Join(out.Links, ", ")))
	}
	if out.PathHint != "" {
		fmt.Fprintf(a.stdout, "  %s\n", term(out.PathHint))
	}
	if out.Warning != "" {
		fmt.Fprintf(a.stdout, "  warning: %s\n", term(out.Warning))
	}
}

// graphicalTarget is the systemd user target that starts the session
// helper at login (the unit's WantedBy).
const graphicalTarget = "graphical-session.target"

// windowManagerStart is the startup command install's warning and
// docs/CLI.md give sway, Hyprland and other window managers. It is one
// shell on purpose: sway's exec and Hyprland's exec-once do not wait, so
// on two lines the start can win the race, and the helper keeps the
// environment it started with (no display) for the whole session. An
// unset WAYLAND_DISPLAY (an X11 window manager) is skipped, not an error.
const windowManagerStart = "sh -c 'dbus-update-activation-environment --systemd WAYLAND_DISPLAY && systemctl --user start nazar-session.service'"

// noGraphicalTargetWarning is install's warning when graphicalTarget is
// not active in the session install ran in.
const noGraphicalTargetWarning = "graphical-session.target is not active in this session, so at your next login only the autostart entry " + sessionAutostartFile + " starts " + sessionService + ", which shows nazar's dialogs: Xfce, MATE, Cinnamon and i3 with dex run it; sway, Hyprland and other window managers don't, so add this to their startup commands as one command, which starts the helper only once systemd has the display: " + windowManagerStart

// waitForAgent asks the agent for its status until it answers, through the
// check every command makes of who listens on the socket, so an answer also
// says this CLI and the agent trust each other.
func (a *app) waitForAgent() error {
	ctx, cancel := context.WithTimeout(context.Background(), agentAnswerWait)
	defer cancel()
	for waited := time.Duration(0); ; waited += agentAnswerPoll {
		var st control.Status
		err := a.client().Call(ctx, control.NewRequest(control.CmdStatus, nil), control.KindStatus, &st)
		if err == nil {
			return nil
		}
		if waited >= agentAnswerWait || ctx.Err() != nil {
			return err
		}
		a.pause(agentAnswerPoll)
	}
}

// uninstallLinux is `nazar uninstall` as the user: it stops the session
// helper and removes the links `nazar install` made, in ~/.nazar and in the
// bin folder. Only links go. The state in /var/lib/nazar is not the user's
// to remove, and the agent is the machine's (uninstall --system). A helper
// that could not be stopped is still running, so nothing is removed then.
func (a *app) uninstallLinux(args []string) int {
	opts, err := a.parseInstall("uninstall", args)
	if err != nil {
		return a.fail(err)
	}
	if opts.system {
		return a.uninstallSystem()
	}
	if a.systemctl == nil || a.euid == nil {
		return a.errorf("uninstall: not available in this build")
	}
	if a.euid() == 0 {
		return a.errorf("uninstall: run it as yourself, not as root; only uninstall --system takes sudo")
	}
	if !filepath.IsAbs(a.home()) {
		return a.errorf("uninstall: $HOME must be an absolute path")
	}
	_, statErr := os.Lstat(a.rooted(sessionUnitFile))
	if err := a.systemctl("stop", sessionService); err != nil && statErr == nil {
		return a.errorf("uninstall: can't stop %s, so nothing was removed: %v", sessionService, err)
	}
	root := layout.Root(a.home())
	for _, n := range homeLinks {
		l := filepath.Join(root, n)
		if fi, err := os.Lstat(l); err == nil && fi.Mode()&fs.ModeSymlink != 0 {
			if err := os.Remove(l); err != nil {
				return a.fail(err)
			}
		}
	}
	os.Remove(root) // goes only when it is empty
	removed := removeLinks(opts.binDir, isLinuxCLILink)
	sys := a.system()
	kept := []string{sys.State}
	for _, p := range []string{root, root + ".v1"} {
		if _, err := os.Lstat(p); err == nil {
			kept = append(kept, p)
		}
	}
	agent := agentInstance(a.uid())
	out := LinuxInstallation{TypeMeta: control.Meta("Installation"), Unit: sessionService, Agent: agent, Root: root, Links: removed, Kept: kept, Uninstalled: true}
	return a.emit(out, func() {
		fmt.Fprintf(a.stdout, "removed your links and stopped %s\n", term(sessionService))
		fmt.Fprintf(a.stdout, "  kept %s\n", term(strings.Join(kept, ", ")))
		fmt.Fprintf(a.stdout, "  %s still runs; it is the machine's to remove: sudo nazar uninstall --system\n", term(agent))
	})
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
	data, err := io.ReadAll(io.LimitReader(f, maxProgramSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > maxProgramSize {
		return nil, fmt.Errorf("%s is empty or larger than %d bytes", path, maxProgramSize)
	}
	return data, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// sysMkdirAll makes a root-owned folder and the missing ones above it,
// 0755 whatever root's umask is.
func (a *app) sysMkdirAll(dir string) error {
	fi, err := os.Lstat(dir)
	if err == nil {
		// A link is followed here: /usr/local/bin may be one on some
		// systems, and every folder on the way is root's.
		if fi.Mode()&fs.ModeSymlink != 0 {
			fi, err = os.Stat(dir)
		}
		if err == nil && !fi.IsDir() {
			return fmt.Errorf("%s is not a folder", dir)
		}
		return err
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if parent := filepath.Dir(dir); parent != dir {
		if err := a.sysMkdirAll(parent); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	return os.Chmod(dir, 0o755)
}

// openDir opens a folder by path, never through a link at its last name.
func openDir(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// openDirAt opens the folder name in dir, never through a link.
func openDirAt(dir *os.File, name string) (*os.File, error) {
	path := filepath.Join(dir.Name(), name)
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// owner is the user and group install gives a file or folder; the zero
// value is root's.
type owner struct{ uid, gid int }

// subDir makes the folder name in dir when it is missing, opens it without
// following a link, and gives it the owner and the mode through the open
// folder. So a name someone swapped for a link is refused, never chowned
// through.
func (a *app) subDir(dir *os.File, name string, mode fs.FileMode, o owner) (*os.File, error) {
	if err := unix.Mkdirat(int(dir.Fd()), name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, &fs.PathError{Op: "mkdir", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	f, err := openDirAt(dir, name)
	if err != nil {
		return nil, err
	}
	// The owner first: a chown may clear the setgid bit.
	if err := a.chown(f, o.uid, o.gid); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// putFile writes the file name in dir: a new file under a temporary name,
// made with O_EXCL and O_NOFOLLOW, given its mode and owner through the
// open file, then renamed over name. A reader sees the old file or the
// new one, and a link at name is replaced, not written through.
func (a *app) putFile(dir *os.File, name string, data []byte, mode fs.FileMode, o owner) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := ".nazar-new-" + hex.EncodeToString(rnd[:])
	dfd := int(dir.Fd())
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return &fs.PathError{Op: "create", Path: filepath.Join(dir.Name(), tmp), Err: err}
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), tmp))
	fail := func(err error) error {
		f.Close()
		unix.Unlinkat(dfd, tmp, 0)
		return err
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := a.chown(f, o.uid, o.gid); err != nil {
		return fail(err)
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		unix.Unlinkat(dfd, tmp, 0)
		return err
	}
	if err := unix.Renameat(dfd, tmp, dfd, name); err != nil {
		unix.Unlinkat(dfd, tmp, 0)
		return &fs.PathError{Op: "rename", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	return nil
}

// putSysFile writes a root-owned file at a system path, making the folders
// above it.
func (a *app) putSysFile(path string, data []byte, mode fs.FileMode) error {
	if err := a.sysMkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return a.putFile(dir, filepath.Base(path), data, mode, owner{})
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

// openRootDir makes the root-owned folder at path (and the missing ones
// above it), opens it without following a link at its last name and gives
// it root and 0755 through the open folder.
func (a *app) openRootDir(path string) (*os.File, error) {
	if err := a.sysMkdirAll(path); err != nil {
		return nil, err
	}
	dir, err := openDir(path)
	if err != nil {
		return nil, err
	}
	if err = a.chown(dir, 0, 0); err == nil {
		err = dir.Chmod(0o755)
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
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
	// links are the links in /usr/local/bin, wants the session unit's.
	links []string
	wants string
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
	in.wants = a.rooted(sessionWantsLink)
	if fi, err := os.Lstat(in.wants); err == nil && fi.Mode()&fs.ModeSymlink == 0 {
		return fmt.Errorf("%s exists and is not a link; move it away", in.wants)
	}
	in.mig, err = a.planMigration(in.who, in.sys)
	return err
}

// ensureAccount makes the agent's group and user when they are missing.
func (in *systemInstall) ensureAccount() (err error) {
	a := in.a
	if in.haveNazar {
		return nil
	}
	if _, found, err := a.groupMembers(agentUser); err != nil {
		return err
	} else if !found {
		if err := a.sysCommand("/usr/sbin/groupadd", "--system", agentUser); err != nil {
			return err
		}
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
		CLI:      peertrust.Binary{Path: filepath.Join(layout.SystemLib, cliExeName), SHA256: sha256Hex(in.cli)},
		Agent:    peertrust.Binary{Path: filepath.Join(layout.SystemLib, appExeName), SHA256: sha256Hex(in.agent)},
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
	in.files = []string{a.rooted(agentUnitFile), a.rooted(sessionUnitFile), a.rooted(sessionAutostartFile), a.rooted(policyFile), a.rooted(udevRuleFile)}
	for i, data := range [][]byte{linuxfiles.AgentUnit, linuxfiles.SessionUnit, linuxfiles.SessionAutostart, linuxfiles.Policy, linuxfiles.UdevRule} {
		if err := a.putSysFile(in.files[i], data, 0o644); err != nil {
			return err
		}
	}
	if err := a.sysMkdirAll(filepath.Dir(in.wants)); err != nil {
		return err
	}
	os.Remove(in.wants) // a link, or nothing: check saw to it
	if err := os.Symlink("../"+linuxfiles.SessionUnitName, in.wants); err != nil {
		return err
	}
	in.files = append(in.files, in.wants)
	if _, found, err := a.groupMembers("tss"); err != nil {
		return err
	} else if !found {
		if err := a.sysCommand("/usr/sbin/groupadd", "--system", "tss"); err != nil {
			return err
		}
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
		for _, s := range m.Skipped {
			fmt.Fprintf(a.stdout, "  skipped %s\n", term(s))
		}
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
		if err := a.chown(f, 0, 0); err != nil {
			return err
		}
		return f.Chmod(mode)
	})
}

// migrationPlan is an old ~/.nazar install --system will copy from: the
// open folder, and whether the old install's record is in it.
type migrationPlan struct {
	src    *os.File
	from   string
	record bool
}

// planMigration looks for the per-user install in who's home (design
// 15.8): ~/.nazar with that install's record or a real vault folder, while
// the new state has no vault yet. It opens the home and ~/.nazar without
// following a link and writes nothing. An old agent that still answers is
// a refusal: it would go on writing the vault being copied. Its socket is
// reached from the open ~/.nazar, never by a path of the user's that root
// would follow (socketAnswers).
func (a *app) planMigration(who account, sys layout.System) (*migrationPlan, error) {
	if _, err := os.Lstat(sys.Vault()); !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	home, err := openDir(who.home)
	if err != nil {
		return nil, nil // no home to migrate from
	}
	defer home.Close()
	src, err := openDirAt(home, ".nazar")
	if err != nil {
		return nil, nil
	}
	var st unix.Stat_t
	record := unix.Fstatat(int(src.Fd()), "install.json", &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG
	vault := unix.Fstatat(int(src.Fd()), "vault", &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR
	if !record && !vault {
		src.Close()
		return nil, nil
	}
	from := layout.Root(who.home)
	if a.oldAgentAnswers(src, who.uid) {
		src.Close()
		return nil, control.NewProblem(control.CodeError, "install --system: the old agent still runs for %s; stop the old agent first: systemctl --user disable --now %s", who.name, oldAgentService)
	}
	return &migrationPlan{src: src, from: from, record: record}, nil
}

// The names migration takes. A vault item is <hex>.item (the vault's own
// naming); a key file is a public key or a certificate with a plain name.
var (
	itemNameRE = regexp.MustCompile(`^[0-9a-f]{1,240}\.item$`)
	keyNameRE  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._@+-]{0,200}\.(pub|crt)$`)
)

// migrator copies files out of an old ~/.nazar as data.
type migrator struct {
	a       *app
	uid     int // the owner every file taken must have
	from    string
	copied  int
	seen    int
	skipped []string
}

func (m *migrator) skip(rel, why string) {
	m.skipped = append(m.skipped, filepath.Join(m.from, rel)+": "+why)
}

// read returns the bytes of the file name in dir, or ok=false after naming
// why it was skipped.
func (m *migrator) read(dir *os.File, rel, name string) ([]byte, bool) {
	rel = filepath.Join(rel, name)
	data, err := m.readFile(dir, rel, name)
	if err != nil {
		m.skip(rel, err.Error())
		return nil, false
	}
	return data, true
}

// readFile is read without the skip: the error is why the file was not
// taken. The file is opened without following a link and without blocking
// on a pipe or device, and must be a regular file of the user's, of at most
// maxMigrateSize bytes. So a link to a file the user can't read, or a hard
// link to someone else's file, is never copied into a place the user's
// agent reads from.
func (m *migrator) readFile(dir *os.File, rel, name string) ([]byte, error) {
	if m.seen >= maxMigrateFiles {
		return nil, fmt.Errorf("more than %d files", maxMigrateFiles)
	}
	m.seen++
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EMLINK) {
			return nil, errors.New("a link")
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	tooLarge := fmt.Errorf("larger than %d bytes", maxMigrateSize)
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return nil, errors.New("not a regular file")
	case int(st.Uid) != m.uid:
		return nil, fmt.Errorf("owned by uid %d, not yours", st.Uid)
	case st.Size > maxMigrateSize:
		return nil, tooLarge
	}
	data, err := io.ReadAll(io.LimitReader(f, maxMigrateSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxMigrateSize {
		return nil, tooLarge
	}
	return data, nil
}

// folder copies the files of the folder sub of src whose names match re
// into dst. A folder that is missing, or is a link, gives nothing.
func (m *migrator) folder(src *os.File, sub string, re *regexp.Regexp, dst *os.File, mode fs.FileMode, o owner) error {
	dir, err := openDirAt(src, sub)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			m.skip(sub, "not a folder")
		}
		return nil
	}
	defer dir.Close()
	names, err := dir.Readdirnames(maxMigrateFiles + 1)
	if err != nil && err != io.EOF {
		m.skip(sub, err.Error())
		return nil
	}
	if len(names) > maxMigrateFiles {
		m.skip(sub, fmt.Sprintf("more than %d files; the rest were not looked at", maxMigrateFiles))
		names = names[:maxMigrateFiles]
	}
	sort.Strings(names)
	for _, name := range names {
		if !re.MatchString(name) {
			m.skip(filepath.Join(sub, name), "not a file nazar migrates")
			continue
		}
		data, ok := m.read(dir, sub, name)
		if !ok {
			continue
		}
		if err := m.a.putFile(dst, name, data, mode, o); err != nil {
			return err
		}
		m.copied++
	}
	return nil
}

// migrateOld copies an old ~/.nazar into the new state folder (design 15.8):
// the vault's items, config.yaml, and the public keys and certificates.
// It reads the home as data and never writes into it. The vault is built
// under another name and renamed into place last, after the marker that
// makes the agent drop the old approved config, the pins and the
// remembered state: any program of the user could have written those. A
// run that stops halfway leaves no vault, so the next run migrates again.
func (a *app) migrateOld(p *migrationPlan, who, nazar account, state *os.File) (*LinuxMigration, error) {
	out := &LinuxMigration{From: p.from, Skipped: []string{}, Notes: slices.Clone(migrationNotes)}
	m := &migrator{a: a, uid: who.uid, from: p.from}
	shared, agents := owner{nazar.uid, who.gid}, owner{nazar.uid, nazar.gid}
	if err := m.leaveTSS(p, who, out); err != nil {
		return nil, err
	}
	if err := m.config(p.src, state, shared); err != nil {
		return nil, err
	}
	if err := m.keys(p.src, state, shared); err != nil {
		return nil, err
	}
	if err := m.vault(p.src, state, agents); err != nil {
		return nil, err
	}
	out.Copied, out.Skipped = m.copied, append(out.Skipped, m.skipped...)
	return out, nil
}

// leaveTSS takes who out of the tss group, which the old install put them
// in. Before anything is copied, so a failure here is tried again by the
// next run.
func (m *migrator) leaveTSS(p *migrationPlan, who account, out *LinuxMigration) error {
	if !p.record {
		return nil
	}
	members, _, err := m.a.groupMembers("tss")
	if err != nil {
		return err
	}
	if slices.Contains(members, who.name) {
		if err := m.a.sysCommand("/usr/bin/gpasswd", "-d", who.name, "tss"); err != nil {
			return fmt.Errorf("can't take %s out of the tss group, so nothing was migrated: %v", who.name, err)
		}
		out.TSSRemoved = true
		out.Notes = slices.Insert(out.Notes, 0, tssRebootNote)
	}
	return nil
}

// config copies config.yaml into the state's config folder. An old install
// with no config folder gives nothing.
func (m *migrator) config(src, state *os.File, o owner) error {
	from, err := openDirAt(src, "config")
	if err != nil {
		return nil
	}
	defer from.Close()
	data, ok := m.read(from, "config", "config.yaml")
	if !ok {
		return nil
	}
	to, err := openDirAt(state, "config")
	if err != nil {
		return err
	}
	defer to.Close()
	if err := m.a.putFile(to, "config.yaml", data, 0o640, o); err != nil {
		return err
	}
	m.copied++
	return nil
}

// keys copies the public keys and certificates into the state's keys
// folder.
func (m *migrator) keys(src, state *os.File, o owner) error {
	to, err := openDirAt(state, "keys")
	if err != nil {
		return err
	}
	defer to.Close()
	return m.folder(src, "keys", keyNameRE, to, 0o644, o)
}

// vault copies the vault's items. The vault is built under another name
// and renamed into place last, after the marker.
func (m *migrator) vault(src, state *os.File, o owner) error {
	const building = "vault.migrating"
	if err := os.RemoveAll(filepath.Join(state.Name(), building)); err != nil {
		return err
	}
	to, err := m.a.subDir(state, building, 0o700, o)
	if err != nil {
		return err
	}
	defer to.Close()
	if err := m.folder(src, "vault", itemNameRE, to, 0o600, o); err != nil {
		return err
	}
	if err := m.a.putFile(state, filepath.Base(layout.System{}.Migrated()), nil, 0o600, o); err != nil {
		return err
	}
	if err := unix.Renameat(int(state.Fd()), building, int(state.Fd()), "vault"); err != nil {
		return &fs.PathError{Op: "rename", Path: filepath.Join(state.Name(), "vault"), Err: err}
	}
	return nil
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
	unitFile := a.rooted(agentUnitFile)
	_, statErr := os.Lstat(unitFile)
	for _, uid := range a.stateUIDs() {
		if err := a.sysSystemctl("disable", "--now", agentInstance(uid)); err != nil && statErr == nil {
			return a.errorf("uninstall --system: can't stop %s, so nothing was removed: %v", agentInstance(uid), err)
		}
	}
	lib := a.rooted(layout.SystemLib)
	files := []string{unitFile, a.rooted(sessionUnitFile), a.rooted(sessionWantsLink), a.rooted(sessionAutostartFile), a.rooted(policyFile), a.rooted(udevRuleFile)}
	for _, p := range files {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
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
