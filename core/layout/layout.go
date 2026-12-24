// Package layout is where nazar keeps its files: one folder in the home,
// like ~/.gnupg (spec 4.2).
//
//	~/.nazar/            0700
//	├── config/          0700: config.yaml (0600), the file the user approves
//	├── keys/            public keys (<name>.pub), k8s CA certs (k8s-ca-<context>.crt)
//	└── run/             0700: agent.sock, control.sock, the run sockets; recreated on every start
//
// That is macOS. The per-user Linux agent of nazar 0.1.6 and older used the
// same folder, with vault/ (the file vault) and log/ (audit.log) in it too.
//
// On Linux the agent runs as its own system user and serves one uid
// (design 15.2). Its state is not in the home:
//
//	/usr/lib/nazar/            root: the programs, the loaders, install.json
//	/var/lib/nazar/<uid>/      one user's state, the agent's to write
//	├── vault/                 the agent only: the file vault's items
//	├── config/                config.yaml, readable by the user's group
//	├── keys/                  public keys and CA certs, readable by the user's group
//	└── log/                   audit.log, readable by the user's group
//	/run/nazar/<uid>/          agent.sock, control.sock, session.sock, the run sockets
//
// ~/.nazar is then four links (config, keys, log, run) into those folders,
// so the paths in ssh configs keep working. The System functions give these
// paths; nothing here makes them (install does).
//
// Every default path of the core, the CLI and the agent comes from here.
package layout

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/atas/nazar/core/unixsock"
)

// The same paths as ~ text, for messages, config defaults and docs; each is
// what its function gives for the home "~" (layout_test).
const (
	ConfigFileTilde  = "~/.nazar/config/config.yaml"
	KeysDirTilde     = "~/.nazar/keys"
	AgentSocketTilde = "~/.nazar/run/agent.sock"
)

// Root is ~/.nazar.
func Root(home string) string { return filepath.Join(home, ".nazar") }

// ConfigDir is ~/.nazar/config.
func ConfigDir(home string) string { return filepath.Join(Root(home), "config") }

// ConfigFile is ~/.nazar/config/config.yaml.
func ConfigFile(home string) string { return filepath.Join(ConfigDir(home), "config.yaml") }

// KeysDir is ~/.nazar/keys.
func KeysDir(home string) string { return filepath.Join(Root(home), "keys") }

// RunDir is ~/.nazar/run.
func RunDir(home string) string { return filepath.Join(Root(home), "run") }

// AgentSocket is ~/.nazar/run/agent.sock, ssh_agent.socket's default.
func AgentSocket(home string) string { return filepath.Join(RunDir(home), "agent.sock") }

// ControlSocket is ~/.nazar/run/control.sock.
func ControlSocket(home string) string { return filepath.Join(RunDir(home), "control.sock") }

// VaultDir is ~/.nazar/vault, where the per-user Linux agent of nazar
// 0.1.6 and older kept its file vault. The system agent's vault is
// System.Vault, and install migrates from here (design 15.8). macOS keeps
// the vault in the Keychain and never makes it.
func VaultDir(home string) string { return filepath.Join(Root(home), "vault") }

// AuditLog is ~/.nazar/log/audit.log, the path of nazar-agent's audit log
// on Linux as the user sees it: ~/.nazar/log is a link to the folder of
// System.AuditLog, which only the agent writes. macOS logs to the unified
// log and never makes it.
func AuditLog(home string) string { return filepath.Join(Root(home), "log", "audit.log") }

// LoaderDir is ~/.nazar/loaders, where the per-user Linux agent of nazar
// 0.1.6 and older wrote nazar run's loaders. They are now root's, in
// System.LoaderDir, written by install --system. On macOS they are in the
// agent's bundle.
func LoaderDir(home string) string { return filepath.Join(Root(home), "loaders") }

// Prepare makes the folders of the home that nazar-agent needs at start:
// ~/.nazar, config/ and run/, 0700 when it makes them. ~/.nazar and run/
// must then be real folders of this user with no group or other access
// (unixsock.CheckPrivateDir): the sockets are reached through both. An
// existing config/ is kept as it is.
func Prepare(home string) error {
	for _, dir := range []string{Root(home), ConfigDir(home), RunDir(home)} {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if dir == ConfigDir(home) {
			continue
		}
		if err := unixsock.CheckPrivateDir(dir); err != nil {
			return err
		}
	}
	return nil
}

// SystemLib is where install puts the programs, the loaders and the trust
// record on Linux. It is root's.
const SystemLib = "/usr/lib/nazar"

// SystemState is /var/lib/nazar/<uid>, the state of the user with that uid.
func SystemState(uid int) string { return filepath.Join("/var/lib/nazar", strconv.Itoa(uid)) }

// SystemVault is /var/lib/nazar/<uid>/vault. Only the agent's user enters it.
func SystemVault(uid int) string { return filepath.Join(SystemState(uid), "vault") }

// SystemConfigFile is /var/lib/nazar/<uid>/config/config.yaml.
func SystemConfigFile(uid int) string {
	return filepath.Join(SystemState(uid), "config", "config.yaml")
}

// SystemKeysDir is /var/lib/nazar/<uid>/keys.
func SystemKeysDir(uid int) string { return filepath.Join(SystemState(uid), "keys") }

// SystemAuditLog is /var/lib/nazar/<uid>/log/audit.log.
func SystemAuditLog(uid int) string { return filepath.Join(SystemState(uid), "log", "audit.log") }

// SystemRun is /run/nazar/<uid>, the folder of that user's sockets.
func SystemRun(uid int) string { return filepath.Join("/run/nazar", strconv.Itoa(uid)) }

// SystemAgentSocket is /run/nazar/<uid>/agent.sock.
func SystemAgentSocket(uid int) string { return filepath.Join(SystemRun(uid), "agent.sock") }

// SystemControlSocket is /run/nazar/<uid>/control.sock.
func SystemControlSocket(uid int) string { return filepath.Join(SystemRun(uid), "control.sock") }

// SystemSessionSocket is /run/nazar/<uid>/session.sock, where the session
// helper connects.
func SystemSessionSocket(uid int) string { return filepath.Join(SystemRun(uid), "session.sock") }

// System is the three folders of the Linux system layout for one user, and
// the paths in them. SystemFor gives the real ones. The nazartest builds
// name others, so a test never needs root's folders.
type System struct {
	State string // /var/lib/nazar/<uid>
	Run   string // /run/nazar/<uid>
	Lib   string // /usr/lib/nazar
}

// SystemFor is the system layout of the user with that uid.
func SystemFor(uid int) System {
	return System{State: SystemState(uid), Run: SystemRun(uid), Lib: SystemLib}
}

// Vault is the file vault's folder. Only the agent's user enters it.
func (s System) Vault() string { return filepath.Join(s.State, "vault") }

// ConfigFile is config.yaml.
func (s System) ConfigFile() string { return filepath.Join(s.State, "config", "config.yaml") }

// KeysDir holds the public keys and CA certificates.
func (s System) KeysDir() string { return filepath.Join(s.State, "keys") }

// AuditLog is the audit log.
func (s System) AuditLog() string { return filepath.Join(s.State, "log", "audit.log") }

// Migrated is the marker install leaves after it copied an old ~/.nazar
// (design 15.8). The agent purges the approved state at its next start and
// removes the marker.
func (s System) Migrated() string { return filepath.Join(s.State, "migrated-v1") }

// AgentSocket, ControlSocket and SessionSocket are the three sockets.
func (s System) AgentSocket() string   { return filepath.Join(s.Run, "agent.sock") }
func (s System) ControlSocket() string { return filepath.Join(s.Run, "control.sock") }
func (s System) SessionSocket() string { return filepath.Join(s.Run, "session.sock") }

// KnownHosts is the agent's copy of the user's ~/.ssh/known_hosts, which
// the session helper hands over.
func (s System) KnownHosts() string { return filepath.Join(s.Run, "known_hosts") }

// LoaderDir holds nazar run's loaders. Install writes them, root owns them.
func (s System) LoaderDir() string { return filepath.Join(s.Lib, "loaders") }

// Tilde shortens path with ~ when it is home or lies under it. A sibling
// that merely shares home as a string prefix (/Users/uevil) is left alone,
// and so is every path when home is empty or the root.
func Tilde(home, path string) string {
	home = strings.TrimRight(home, "/")
	if home == "" {
		return path
	}
	if path == home {
		return "~"
	}
	if strings.HasPrefix(path, home+"/") {
		return "~" + path[len(home):]
	}
	return path
}
