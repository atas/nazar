//go:build linux

// Command nazar-agent is nazar's agent on Linux: the unchanged core
// (core/daemon) on the Linux platform (core/platform/linux), as
// nazar-agent.app hosts it on macOS through bridge/. It has two modes
// (design 15).
//
// `nazar-agent <uid>` is the system agent. It runs as the nazar system
// user, started by the system unit nazar-agent@<uid>.service, and serves
// the one user with that uid. Only the nazar user can read the vault, in
// /var/lib/nazar/<uid>/vault, and reach the TPM, so a program running as
// the served user has to go through the agent. The agent listens on
// agent.sock, control.sock and session.sock in /run/nazar/<uid>, open to
// connect, and closes any peer whose uid is not the served one before it
// reads a byte. It tells callers apart from /proc, which it can read for
// another user's processes because it holds CAP_SYS_PTRACE and nothing
// else. It refuses to start as root, as the served user, for uid 0, for a
// uid with no passwd entry, or without that capability. The served user's
// home is a string to it: it opens no path under it. There is no per-user
// agent any more.
//
// `nazar-agent session` is the session helper (session_linux.go). It runs
// as the user, inside the desktop session, and does for the agent the
// three things that need the session: the Allow/Deny window of the dialog
// gate, the block notification and the text of ~/.ssh/known_hosts. It
// holds no key and no secret.
//
// This is the one program that names the real outside things: /dev/tpmrm0,
// the system bus (polkit, logind), and for the helper the session bus and
// the desktop's zenity or kdialog (seams_release.go). The nazartest build
// takes each from a NAZAR_TEST_* variable instead, for the end-to-end test
// (seams_nazartest.go); the release build reads none of them.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/godbus/dbus/v5"
	"github.com/google/go-tpm/tpm2/transport"

	"github.com/atas/nazar/core/atomicfile"
	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/aws"
	"github.com/atas/nazar/core/daemon"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/peertrust"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/linux"
	"github.com/atas/nazar/core/platform/linux/polkit"
	"github.com/atas/nazar/core/platform/linux/procfs"
	"github.com/atas/nazar/core/platform/linux/sessionlink"
	"github.com/atas/nazar/core/platform/linux/vault"
	"github.com/atas/nazar/core/platform/mounts"
	"github.com/atas/nazar/core/platform/pipes"
	"github.com/atas/nazar/core/unixsock"
)

// tpmDevice is the kernel's resource-managed TPM. The udev rule of `nazar
// install --system` gives it to the tss group, and the agent's unit puts
// the nazar user in that group. No person is in it.
const tpmDevice = "/dev/tpmrm0"

// capSysPtrace is CAP_SYS_PTRACE's number (linux/capability.h): the one
// capability the agent holds, to read /proc for the served user's
// processes.
const capSysPtrace = 19

const usageLine = "usage: nazar-agent <uid> (the system agent, started by nazar-agent@<uid>.service), nazar-agent session (the session helper) or nazar-agent terminal (the terminal helper)"

var (
	errRoot       = errors.New("refusing to run as root: the agent runs as the nazar system user (sudo nazar install --system sets up nazar-agent@<uid>.service)")
	errHelperRoot = errors.New("refusing to run a helper as root: it runs as the user it helps")
)

// The start checks' view of the process and the machine. Variables for the
// tests; the nazartest build wraps systemFor.
var (
	getuid        = os.Getuid
	lookupHome    = passwdHome
	effectiveCaps = procCaps
	// systemFor gives the folders of the system layout for a served uid.
	systemFor = layout.SystemFor
	// trustDir is the install record's folder for a layout: root's.
	trustDir = func(sys layout.System) peertrust.Dir {
		d := peertrust.System()
		d.Path = sys.Lib
		return d
	}
	// stdinStops makes the agent stop when its stdin closes. Only the
	// nazartest build sets it: a test can't signal an agent of another
	// user.
	stdinStops = false
)

// passwdHome is the home folder of uid in the user database (getpwuid),
// never $HOME. An error when the uid has no entry.
func passwdHome(uid int) (string, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return "", fmt.Errorf("looking up uid %d: %w", uid, err)
	}
	if !filepath.IsAbs(u.HomeDir) {
		return "", fmt.Errorf("the home of uid %d in the user database is %q, not an absolute path", uid, u.HomeDir)
	}
	return u.HomeDir, nil
}

// procCaps is this process's effective capability set, from
// /proc/self/status.
func procCaps() (uint64, error) {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, err
	}
	return parseCapEff(string(b))
}

// parseCapEff reads the CapEff line of a /proc/<pid>/status text.
func parseCapEff(status string) (uint64, error) {
	for _, line := range strings.Split(status, "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			return strconv.ParseUint(strings.TrimSpace(v), 16, 64)
		}
	}
	return 0, errors.New("no CapEff line in /proc/self/status")
}

// parts is everything the Platform is made of that lives outside this
// process: openParts (one per build) opens them. Subject nil is the served
// user's display session.
type parts struct {
	TPM            transport.TPMCloser
	Polkit, Logind *dbus.Conn
	Subject        func() (polkit.Subject, error)
	// DataDirs are the data dirs desktop entries are read from; nil is the
	// system's (desktop.DefaultDataDirs). Only the nazartest build sets it.
	DataDirs []string
	// AWS is the Roles Anywhere client; nil is AWS itself. Only the
	// nazartest build sets it, to the test's fake endpoint.
	AWS *aws.Client
}

// closeBuses closes the bus connections. The TPM is the platform's to
// close once linux.New has it.
func (p *parts) closeBuses() {
	for _, c := range []*dbus.Conn{p.Polkit, p.Logind} {
		if c != nil {
			c.Close()
		}
	}
}

// openParts opens the agent's outside things (openAgentParts, one per
// build). A variable so the tests can see that a refusal comes before it.
var openParts = openAgentParts

// tpmError words a failure to open the device: the one fix is the system
// install, which sets the device's group and the unit's.
func tpmError(err error) error {
	return fmt.Errorf("can't open %s: %v; run: sudo %s install --system", tpmDevice, err, cliPath())
}

// cliPath is the nazar CLI installed next to this binary (both are in
// /usr/lib/nazar), for the messages; "nazar" when this binary's path
// cannot be read.
func cliPath() string {
	exe, err := os.Executable()
	if err != nil {
		return "nazar"
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	return filepath.Join(filepath.Dir(exe), "nazar")
}

var logger = log.New(os.Stderr, "nazar-agent: ", log.LstdFlags)

func main() { os.Exit(agentMain(os.Args[1:], os.Stderr)) }

// servedUID reads the agent's one argument: a uid in plain digits.
func servedUID(arg string) (int, bool) {
	if len(arg) > 10 {
		return 0, false
	}
	uid, err := strconv.ParseUint(arg, 10, 31)
	return int(uid), err == nil
}

// agentMain is main as the tests call it. Every refusal is one line on
// stderr and exit 1, and comes before anything outside the process is
// opened.
func agentMain(args []string, stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintln(stderr, "nazar-agent:", err)
		return 1
	}
	if len(args) == 1 {
		if h, ok := helpers[args[0]]; ok {
			return helperMain(h, stderr)
		}
	}
	if len(args) != 1 {
		return fail(errors.New(usageLine))
	}
	uid, ok := servedUID(args[0])
	if !ok {
		return fail(errors.New(usageLine))
	}
	self := getuid()
	switch {
	case self == 0:
		return fail(errRoot)
	case uid == 0:
		return fail(errors.New("refusing to serve uid 0: root has no agent"))
	case uid == self:
		return fail(fmt.Errorf("refusing to run as uid %d, the user it serves: the agent runs as the nazar system user, so that the user's programs can't read the vault (sudo nazar install --system)", uid))
	}
	home, err := lookupHome(uid)
	if err != nil {
		return fail(fmt.Errorf("refusing to serve uid %d: %v", uid, err))
	}
	if caps, err := effectiveCaps(); err != nil || caps&(1<<capSysPtrace) == 0 {
		return fail(errors.New("refusing to start without CAP_SYS_PTRACE: the agent can't tell who calls it (nazar-agent@.service gives it; sudo nazar install --system)"))
	}
	sys := systemFor(uid)
	p, err := openParts(sys, uid)
	if err != nil {
		return fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if stdinStops {
		go func() {
			io.Copy(io.Discard, os.Stdin)
			stop()
		}()
	}
	logger.SetOutput(stderr)
	if err := run(ctx, home, uid, sys, p, logger.Printf); err != nil {
		return fail(err)
	}
	return 0
}

// prepareState checks the folders install made for the served user and
// makes the one that is the agent's alone: the vault, 0700. The config,
// keys and log folders carry the user's group, which only root can give
// them, so the agent never makes them.
func prepareState(sys layout.System) error {
	for _, dir := range []string{filepath.Dir(sys.ConfigFile()), sys.KeysDir(), filepath.Dir(sys.AuditLog()), sys.Run} {
		fi, err := os.Lstat(dir)
		if err == nil && !fi.IsDir() {
			err = errors.New("not a folder")
		}
		if err != nil {
			return fmt.Errorf("%s: %v; run: sudo %s install --system", dir, err, cliPath())
		}
	}
	if err := os.Mkdir(sys.Vault(), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

// purgeMigrated runs once after install migrated an old ~/.nazar (design
// 15.8). Any program of the user could write that vault, so what it says
// was approved is not believed: every item under config/ (the approved
// config, the prompt record) and state/ (the app pins, the remembered
// helpers) is deleted, and the marker after them. Keys and secrets stay.
// The daemon then starts with nothing approved: every key is blocked until
// one `nazar config apply`. An error stops the start.
func purgeMigrated(sys layout.System, v platform.Vault, logf func(string, ...any)) error {
	if _, err := os.Lstat(sys.Migrated()); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("migration: %w", err)
	}
	n := 0
	for _, prefix := range []string{"config/", "state/"} {
		names, err := v.List(prefix)
		if err != nil {
			return fmt.Errorf("migration: %w", err)
		}
		for _, name := range names {
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			if err := v.Delete(name); err != nil && !errors.Is(err, platform.ErrNotFound) {
				return fmt.Errorf("migration: %w", err)
			}
			n++
		}
	}
	if err := os.Remove(sys.Migrated()); err != nil {
		return fmt.Errorf("migration: %w", err)
	}
	logf("migration: dropped %d approved and remembered items of the old agent; every key is blocked until you run: nazar config apply", n)
	return nil
}

// knownHostsCopy gives the daemon the known_hosts file to read at each
// use. The agent can't read the user's home, so it asks the session helper
// for the text (hosts), writes it 0600 in the run folder, replacing the
// last copy whole, and returns that path. With no answer it returns a path
// that does not exist, and the prompt names the host by its key's
// fingerprint. The run folder is the agent's, so nobody else can put a
// file at either path.
func knownHostsCopy(sys layout.System, hosts func() ([]byte, bool), logf func(string, ...any)) func() string {
	none := filepath.Join(sys.Run, "known_hosts.none")
	return func() string {
		data, ok := hosts()
		if !ok {
			return none
		}
		err := atomicfile.Write(sys.KnownHosts(), data, 0o600)
		if err != nil {
			logf("known_hosts: %v", err)
			return none
		}
		return sys.KnownHosts()
	}
}

// run builds the platform and the daemon on p and serves uid until ctx
// ends, then closes the platform (the TPM with it) and the buses. The
// vault is the file vault in the state folder, which only the agent's user
// enters. The config file, the public keys and the log are in folders the
// served user's group reads and only the agent writes. The control socket
// trusts the CLI the system install recorded (core/peertrust), and the
// session socket the helper it recorded. The dialog gate and the block
// warning go to the helper, and the login gate to polkit for the served
// user's display session. nazar run's loaders are install's, in root's lib
// folder: the agent checks them and never writes them.
func run(ctx context.Context, home string, uid int, sys layout.System, p parts, logf func(string, ...any)) error {
	defer p.closeBuses()
	closeTPM := true
	defer func() {
		if closeTPM {
			p.TPM.Close()
		}
	}()
	if err := prepareState(sys); err != nil {
		return err
	}
	v, err := vault.Open(sys.Vault())
	if err != nil {
		return err
	}
	if err := purgeMigrated(sys, v, logf); err != nil {
		return err
	}
	record := trustDir(sys)
	procs := procfs.NewFor(uid)

	verify := peertrust.HelperVerifier(record, procs, uid, logf)
	screen, stopScreen, err := serveHelper(sys.SessionSocket(), "session", verify, logf)
	if err != nil {
		return err
	}
	defer stopScreen()
	term, stopTerm, err := serveHelper(sys.TerminalSocket(), "terminal", verify, logf)
	if err != nil {
		return err
	}
	defer stopTerm()

	plat, err := linux.New(linux.Options{
		TPM:      p.TPM,
		Vault:    v,
		Polkit:   p.Polkit,
		Logind:   p.Logind,
		Subject:  p.Subject,
		Screen:   screen,
		Terminal: term,
		DataDirs: p.DataDirs,
		UID:      uid,
	})
	if err != nil {
		return err
	}
	closeTPM = false
	defer func() {
		if err := plat.Close(); err != nil {
			logf("close: %v", err)
		}
	}()
	o := daemonOptions(home, uid, sys, logf)
	o.Platform, o.Vault, o.Exec, o.AWS = plat, v, plat, p.AWS
	o.VerifyCLI = peertrust.CLIVerifier(record, procs, uid, logf)
	o.KnownHostsPath = knownHostsCopy(sys, func() ([]byte, bool) {
		if data, ok := term.KnownHosts(); ok {
			return data, true
		}
		return screen.KnownHosts()
	}, logf)
	d, err := daemon.New(o)
	if err != nil {
		return err
	}
	// A screen lock ends every remembered approval (THREAT-MODEL 7.3):
	// logind's Lock signal, a locked hint, or a lock state that became
	// unknown.
	plat.OnScreenLock(d.ScreenLocked)
	logf("serving uid %d: state %s, sockets %s", uid, sys.State, sys.Run)
	return d.Run(ctx)
}

// serveHelper listens on the socket of the helper called name and serves it
// until stop. A helper is taken only when check passes it: only from the served
// user and only when it runs the recorded nazar-agent.
func serveHelper(socket, name string, check func(*net.UnixConn) error, logf func(string, ...any)) (s *sessionlink.Server, stop func(), err error) {
	s = sessionlink.NewServer(func(c *net.UnixConn) error {
		err := check(c)
		if err == nil {
			logf("%s: a helper connected", name)
		}
		return err
	})
	sl, err := unixsock.ListenShared(socket)
	if err != nil {
		return nil, nil, err
	}
	go s.Serve(sl)
	return s, func() {
		sl.Close()
		s.Close()
	}, nil
}

// daemonOptions are the daemon's options that come from the system layout
// alone: the folders, the sockets, the file modes and nazar run's loaders.
// The caller adds the platform, the vault and the peer checks.
func daemonOptions(home string, uid int, sys layout.System, logf func(string, ...any)) daemon.Options {
	loaderDir, err := filepath.EvalSymlinks(sys.LoaderDir())
	if err != nil {
		logf("nazar run is off: no loaders in %s: %v", sys.LoaderDir(), err)
		loaderDir = ""
	}
	return daemon.Options{
		AuditSink:         &audit.FileSink{Path: sys.AuditLog(), MaxBytes: audit.DefaultFileMax, Mode: 0o640},
		Home:              home,
		Logf:              logf,
		Pipes:             pipes.New(),
		Mounts:            mounts.New(),
		LoaderDir:         loaderDir,
		UID:               uid,
		VaultDir:          sys.Vault(),
		SharedSockets:     true,
		RunDir:            sys.Run,
		ControlSocket:     sys.ControlSocket(),
		AgentSocket:       sys.AgentSocket(),
		ConfigPath:        sys.ConfigFile(),
		PubKeyDir:         sys.KeysDir(),
		ConfigFileMode:    0o640,
		ConfigOverControl: true,
	}
}
