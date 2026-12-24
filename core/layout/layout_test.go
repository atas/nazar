package layout

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/atas/nazar/core/unixsock"
)

func TestTildeFormsAreTheFunctions(t *testing.T) {
	for got, want := range map[string]string{
		ConfigFile("~"):  ConfigFileTilde,
		KeysDir("~"):     KeysDirTilde,
		AgentSocket("~"): AgentSocketTilde,
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

func TestPrepare(t *testing.T) {
	home := fakeHome(t)
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	if err := Prepare(home); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{Root(home), ConfigDir(home), RunDir(home)} {
		if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v, want a folder, mode 700", dir, fi, err)
		}
	}
	if err := Prepare(home); err != nil {
		t.Errorf("second run: %v", err)
	}
	// A deleted run/ comes back.
	if err := os.Remove(RunDir(home)); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(home); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(RunDir(home)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("run/ after a delete: %v %v", fi, err)
	}
	// A ~/.nazar or a run/ open to others is refused, not fixed.
	for _, dir := range []string{RunDir(home), Root(home)} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := Prepare(home); err == nil || !strings.Contains(err.Error(), "mode") {
			t.Errorf("%s 0755: %v, want a mode error", dir, err)
		}
		if fi, _ := os.Lstat(dir); fi.Mode().Perm() != 0o755 {
			t.Errorf("%s was changed to %o", dir, fi.Mode().Perm())
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A link for ~/.nazar is refused: the sockets would be reached through it.
	moved := filepath.Join(home, "elsewhere")
	if err := os.Rename(Root(home), moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, Root(home)); err != nil {
		t.Fatal(err)
	}
	if err := Prepare(home); err == nil {
		t.Error("a link at ~/.nazar was accepted")
	}
}

// The vault is a folder of ~/.nazar, next to run/ (Prepare does not make
// it: the vault makes its own folder, with its own checks).
func TestVaultDir(t *testing.T) {
	if got := VaultDir("~"); got != "~/.nazar/vault" {
		t.Errorf("VaultDir: %s", got)
	}
	if got, want := filepath.Dir(VaultDir("/home/u")), Root("/home/u"); got != want {
		t.Errorf("VaultDir's parent: %s, want %s", got, want)
	}
}

// A real-length home keeps the sockets within sun_path (macOS: 103 bytes, unixsock checks it).
func TestSocketsFitSunPath(t *testing.T) {
	home := "/Users/" + strings.Repeat("u", 32)
	for _, p := range []string{AgentSocket(home), ControlSocket(home), filepath.Join(RunDir(home), strings.Repeat("a", 32)+".sock")} {
		if len(p) > unixsock.MaxPathLen {
			t.Errorf("%s is %d bytes", p, len(p))
		}
	}
}

// fakeHome is a temp home short enough for a socket.
func fakeHome(t *testing.T) string {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "nzl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	return home
}

func TestAuditLog(t *testing.T) {
	if got, want := AuditLog("/h"), "/h/.nazar/log/audit.log"; got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	// Prepare stays as it is on macOS: only the file sink makes this folder.
	home := fakeHome(t)
	if err := Prepare(home); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Dir(AuditLog(home))); !os.IsNotExist(err) {
		t.Fatalf("Prepare made the log folder: %v", err)
	}
}

func TestSystemLayout(t *testing.T) {
	if SystemLib != "/usr/lib/nazar" {
		t.Errorf("SystemLib %s", SystemLib)
	}
	for got, want := range map[string]string{
		SystemState(1000):         "/var/lib/nazar/1000",
		SystemVault(1000):         "/var/lib/nazar/1000/vault",
		SystemConfigFile(1000):    "/var/lib/nazar/1000/config/config.yaml",
		SystemKeysDir(1000):       "/var/lib/nazar/1000/keys",
		SystemAuditLog(1000):      "/var/lib/nazar/1000/log/audit.log",
		SystemRun(1000):           "/run/nazar/1000",
		SystemAgentSocket(1000):   "/run/nazar/1000/agent.sock",
		SystemControlSocket(1000): "/run/nazar/1000/control.sock",
		SystemSessionSocket(1000): "/run/nazar/1000/session.sock",
		SystemState(0):            "/var/lib/nazar/0",
		SystemRun(65534):          "/run/nazar/65534",
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
	// Two users never share a folder, and a run socket fits sun_path.
	if SystemState(1) == SystemState(10) || SystemRun(1) == SystemRun(10) {
		t.Error("two uids share a folder")
	}
	if p := filepath.Join(SystemRun(4294967294), strings.Repeat("a", 32)+".sock"); len(p) > unixsock.MaxPathLen {
		t.Errorf("%s is longer than a socket path can be", p)
	}
}

// The System type gives the same paths as the System functions, and the
// rest of the layout from its three folders.
func TestSystemFor(t *testing.T) {
	s := SystemFor(1000)
	for got, want := range map[string]string{
		s.State:           SystemState(1000),
		s.Run:             SystemRun(1000),
		s.Lib:             SystemLib,
		s.Vault():         SystemVault(1000),
		s.ConfigFile():    SystemConfigFile(1000),
		s.KeysDir():       SystemKeysDir(1000),
		s.AuditLog():      SystemAuditLog(1000),
		s.AgentSocket():   SystemAgentSocket(1000),
		s.ControlSocket(): SystemControlSocket(1000),
		s.SessionSocket(): SystemSessionSocket(1000),
		s.Migrated():      "/var/lib/nazar/1000/migrated-v1",
		s.KnownHosts():    "/run/nazar/1000/known_hosts",
		s.LoaderDir():     "/usr/lib/nazar/loaders",
	} {
		if got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}
