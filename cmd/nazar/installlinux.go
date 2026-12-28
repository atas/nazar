package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/peertrust"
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
//     in the bin folder and starts the helpers: the terminal helper, and
//     the session helper when there is a desktop.
//
// This file has no _linux suffix on purpose: everything it touches outside
// the home and the system root (a.sysRoot) goes through seams, so its tests
// run on every OS and never touch a real machine. The seams' production
// values run only on Linux (main sets them there).

const (
	// agentUser is the system user, and group, the agent runs as.
	agentUser = "nazar"
	// sessionService and terminalService are the helpers' user units.
	sessionService  = linuxfiles.SessionUnitName
	terminalService = linuxfiles.TerminalUnitName
	// oldAgentService is the user unit of the per-user agent, which design
	// 15 removed. `nazar install` stops and removes it.
	oldAgentService = "nazar-agent.service"

	// agentAnswerWait is how long install waits for the agent's control
	// socket to answer.
	agentAnswerWait = 10 * time.Second
	agentAnswerPoll = 200 * time.Millisecond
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

// LinuxInstallation is install's and uninstall's --json reply on Linux.
type LinuxInstallation struct {
	control.TypeMeta
	// Unit is the session helper's user unit, "" when there is no desktop
	// for it, Terminal the terminal helper's, and Agent the system unit that
	// serves this user.
	Unit     string `json:"unit,omitempty"`
	Terminal string `json:"terminal"`
	Agent    string `json:"agent"`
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
	p, err := a.planLinuxInstall(opts)
	if err != nil {
		return a.fail(err)
	}
	links, root, moved, sys := p.links, p.root, p.moved, p.sys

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
	// The dialogs and notifications are for a desktop. On a server there is
	// none, and nothing else needs it.
	target := a.systemctl("is-active", graphicalTarget) == nil
	calls := [][]string{{"daemon-reload"}, {"start", terminalService}}
	unit := ""
	if target || a.getenv("DISPLAY") != "" || a.getenv("WAYLAND_DISPLAY") != "" {
		unit = sessionService
		calls = append(calls, []string{"start", unit})
	}
	for _, call := range calls {
		if err := a.systemctl(call...); err != nil {
			return a.errorf("install: the links are made but nazar's helpers are not started: %v", err)
		}
	}
	agent := agentInstance(a.uid())
	if err := a.waitForAgent(); err != nil {
		return a.errorf("install: nazar-agent did not answer in %v: %v; see its log: journalctl -u %s", agentAnswerWait, err, agent)
	}
	out := LinuxInstallation{TypeMeta: control.Meta("Installation"), Unit: unit, Terminal: terminalService, Agent: agent, Root: root, Links: links, Moved: moved,
		PathHint: a.pathHint(opts.binDir, opts.noLinks)}
	// The helper's unit is wanted by graphical-session.target, which the
	// desktop activates at login (GNOME and KDE do; Xfce, MATE, sway, i3
	// and Hyprland may not without extra setup). Where it doesn't, only the
	// autostart entry starts the helper, and sway, Hyprland and other
	// window managers run no autostart entries. This install started the
	// helper itself, so everything looks fine until the next login: where
	// the target is not active in this session, install says so.
	if unit != "" && !target {
		out.Warning = noGraphicalTargetWarning
	}
	return a.emit(out, func() { a.printLinuxInstallation(out) })
}

// linuxInstallPlan is a user's install whose checks have passed: the links
// to make in the bin folder, ~/.nazar (root), where an old install's
// ~/.nazar moves to ("" for none) and the system layout.
type linuxInstallPlan struct {
	links       []string
	root, moved string
	sys         layout.System
}

// planLinuxInstall checks everything the user's install needs and writes
// nothing.
func (a *app) planLinuxInstall(opts installFlags) (p linuxInstallPlan, err error) {
	if a.executable == nil {
		return p, control.NewProblem(control.CodeError, "install: not available in this build")
	}
	if err := a.checkUserRun("install"); err != nil {
		return p, err
	}
	cli, err := a.executable()
	if err != nil {
		return p, control.NewProblem(control.CodeError, "install: can't tell where this nazar runs from: %v", err)
	}
	p.sys = a.system()
	if err := a.checkMachineInstall(cli, p.sys); err != nil {
		return p, err
	}
	p.links = []string{}
	if !opts.noLinks {
		if p.links, err = claimLinks(opts.binDir, isLinuxCLILink, "move it away or use --bin-dir"); err != nil {
			return p, err
		}
	}
	p.root = layout.Root(a.home())
	p.moved, err = planOldRoot(p.root)
	return p, err
}

// checkUserRun is what the user's install and uninstall (name) both need:
// the seams of this build, a user who is not root, and a home.
func (a *app) checkUserRun(name string) error {
	if a.systemctl == nil || a.euid == nil {
		return control.NewProblem(control.CodeError, "%s: not available in this build", name)
	}
	if a.euid() == 0 {
		return control.NewProblem(control.CodeError, "%s: run it as yourself, not as root; only %s --system takes sudo", name, name)
	}
	if !filepath.IsAbs(a.home()) {
		return control.NewProblem(control.CodeError, "%s: $HOME must be an absolute path", name)
	}
	return nil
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
		return control.NewProblem(control.CodeError, "install: nazar is not set up for you on this machine yet; run: sudo %s install --system; without sudo rights, ask an administrator (docs/CLI.md, On a server)", cli)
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
	if err := stopUnit(oldUnit, func() error { return a.systemctl("disable", "--now", oldAgentService) }); err != nil {
		return control.NewProblem(control.CodeError, "install: can't stop the old %s, so nothing was changed: %v", oldAgentService, err)
	}
	for _, p := range []string{oldUnit, a.oldAutostartFile()} {
		if err := removeIfPresent(p); err != nil {
			return err
		}
	}
	return nil
}

// stopUnit runs stop, which stops a systemd unit, and returns its error
// only when unitFile, looked at before the stop, exists: a unit that is not
// there has nothing to stop.
func stopUnit(unitFile string, stop func() error) error {
	_, statErr := os.Lstat(unitFile)
	if err := stop(); err != nil && statErr == nil {
		return err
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
		if err := removeLink(l); err != nil {
			return err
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
	if out.Unit != "" {
		fmt.Fprintf(a.stdout, "  session helper %s (it shows nazar's dialogs in your session)\n", term(out.Unit))
	} else {
		fmt.Fprintln(a.stdout, "  no desktop: gate login asks for your password in the terminal (your account needs one); gate dialog needs a desktop")
	}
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
	var err error
	a.pollFor(agentAnswerWait, agentAnswerPoll, func() bool {
		var st control.Status
		err = a.client().Call(ctx, control.NewRequest(control.CmdStatus, nil), control.KindStatus, &st)
		return err == nil || ctx.Err() != nil
	})
	return err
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
	if err := a.checkUserRun("uninstall"); err != nil {
		return a.fail(err)
	}
	for _, u := range []struct{ name, file string }{{sessionService, sessionUnitFile}, {terminalService, terminalUnitFile}} {
		if err := stopUnit(a.rooted(u.file), func() error { return a.systemctl("stop", u.name) }); err != nil {
			return a.errorf("uninstall: can't stop %s, so nothing was removed: %v", u.name, err)
		}
	}
	root := layout.Root(a.home())
	for _, n := range homeLinks {
		if err := removeLink(filepath.Join(root, n)); err != nil {
			return a.fail(err)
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
	out := LinuxInstallation{TypeMeta: control.Meta("Installation"), Unit: sessionService, Terminal: terminalService, Agent: agent, Root: root, Links: removed, Kept: kept, Uninstalled: true}
	return a.emit(out, func() {
		fmt.Fprintf(a.stdout, "removed your links and stopped %s and %s\n", term(sessionService), term(terminalService))
		fmt.Fprintf(a.stdout, "  kept %s\n", term(strings.Join(kept, ", ")))
		fmt.Fprintf(a.stdout, "  %s still runs; it is the machine's to remove: sudo nazar uninstall --system\n", term(agent))
	})
}
