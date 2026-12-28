package daemon

import (
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/fake"
	"github.com/atas/nazar/internal/testutil"
)

// Design 15: the agent as its own system user, serving another uid. These
// are the core's seams for it. Every one defaults to what the per-user
// agent does, which the rest of this package's tests hold.

// startConfigOverControl is a daemon that serves config.read and
// config.write, with the CLI check of a value command.
func startConfigOverControl(t *testing.T) *env {
	t.Helper()
	return startWith(t, func(f *fake.Fake, o *Options) {
		o.ConfigOverControl = true
		o.VerifyCLI = genuineCLI(f)
		o.Now = f.Now
	})
}

func (e *env) configRead(t *testing.T) (control.ConfigFile, *control.Problem) {
	t.Helper()
	return ask[control.ConfigFile](t, e, control.CmdConfigRead, nil, control.KindConfigFile)
}

func (e *env) configWrite(t *testing.T, data, base string) (control.ConfigFile, *control.Problem) {
	t.Helper()
	return ask[control.ConfigFile](t, e, control.CmdConfigWrite, map[string]string{"data": b64(data), "base": base}, control.KindConfigFile)
}

// tighter is rules with a stronger gate: a tightening against rules.
var tighter = strings.Replace(rules, "gate: dialog", "gate: login", 1)

func TestControlAndConfigSizesAgree(t *testing.T) {
	if control.MaxConfigFileSize != config.MaxFileSize {
		t.Fatalf("control.MaxConfigFileSize %d, config.MaxFileSize %d", control.MaxConfigFileSize, config.MaxFileSize)
	}
	if control.ConfigFileMissing != contentHash(nil) {
		t.Fatalf("control.ConfigFileMissing %q, the daemon's %q", control.ConfigFileMissing, contentHash(nil))
	}
}

func TestConfigReadReturnsTheFileAndItsHash(t *testing.T) {
	e := startConfigOverControl(t)
	e.asCLI(fake.NazarCLIProc("config", "edit"))
	f, p := e.configRead(t)
	if p != nil || f.Hash != "missing" || len(f.Data) != 0 {
		t.Fatalf("no file: %+v %+v, want the hash missing and no data", f, p)
	}
	e.writeConfig(t, rules)
	f, p = e.configRead(t)
	if p != nil || string(f.Data) != rules || f.Hash != contentHash([]byte(rules)) {
		t.Fatalf("%+v %+v", f, p)
	}
}

// A loosening sent with config.write is a hand edit: staged, not in force,
// until the user approves it.
func TestConfigWriteLooseningIsStagedUntilApproved(t *testing.T) {
	e := startConfigOverControl(t)
	e.asCLI(fake.NazarCLIProc("config", "edit"))
	e.f.SetDefaults(fake.Answer{}, fake.Answer{}) // every prompt is denied
	f, p := e.configWrite(t, rules, "missing")
	if p != nil || f.Hash != contentHash([]byte(rules)) || len(f.Data) != 0 {
		t.Fatalf("write: %+v %+v", f, p)
	}
	if got := e.readConfig(t); got != rules {
		t.Fatalf("the file holds %q", got)
	}
	waitFor(t, func() bool {
		p, ok := e.d.stager.Pending()
		return ok && string(p.Config.Raw) == rules
	})
	// The CLI's apply asks, never the background prompt: that one has no
	// terminal to ask in where there is no desktop.
	settle()
	if n := e.logins(); n != 0 {
		t.Fatalf("%d prompts before the apply", n)
	}
	// Denied: nothing is in force.
	if _, p := e.applyHash(t, f.Hash); p == nil || p.Code != control.CodeRefused {
		t.Fatalf("denied apply: %+v", p)
	}
	if n := len(e.configAudit(t, audit.Denied)); n != 1 {
		t.Fatalf("%d denied lines", n)
	}
	if c := e.d.stager.Active(); len(c.SSHAgent.Keys) != 0 || string(c.Raw) == rules {
		t.Fatalf("a loosening written with config.write is in force: %q", c.Raw)
	}
	if _, ok := e.d.engine.Load().Config().SSHAgent.Keys["github"]; ok {
		t.Fatal("the policy engine runs the unapproved rules")
	}
	// One audit line names the write and its caller.
	var wrote []map[string]string
	for _, l := range e.configAudit(t, audit.Allowed) {
		if strings.Contains(l["reason"], "config.yaml written") {
			wrote = append(wrote, l)
		}
	}
	if len(wrote) != 1 || !strings.Contains(wrote[0]["chain"], "nazar") {
		t.Fatalf("audit lines of the write: %v", wrote)
	}
	// Approved, it applies.
	e.f.Advance(2 * ConfigApplyCooldown)
	e.f.SetDefaults(fake.Answer{Allow: true}, fake.Answer{})
	if diff, p := e.apply(t); p != nil {
		t.Fatalf("apply: %+v %+v", diff, p)
	}
	waitFor(t, func() bool { return string(e.d.stager.Active().Raw) == rules })
}

// While a change waits for its apply, no other write may take its place in
// the prompt the user is about to see.
func TestConfigWriteLeavesAWaitingChangeAlone(t *testing.T) {
	e := startConfigOverControl(t)
	e.asCLI(fake.NazarCLIProc("config", "edit"))
	e.f.SetDefaults(fake.Answer{Allow: true}, fake.Answer{})
	mine, p := e.configWrite(t, rules, "missing")
	if p != nil {
		t.Fatal(p)
	}
	evil := strings.Replace(rules, "gate: dialog", "gate: login", 1) + "# not mine\n"
	if _, p := e.configWrite(t, evil, mine.Hash); p == nil || !strings.Contains(p.Message, "waiting for approval") {
		t.Fatalf("a write over a waiting change: %+v", p)
	}
	if got := e.readConfig(t); got != rules {
		t.Fatalf("the file holds %q", got)
	}
	if _, p := e.applyHash(t, mine.Hash); p != nil {
		t.Fatalf("the waiting change's apply: %+v", p)
	}
}

// An edit that needs no approval has no apply to come, so it holds nothing.
func TestConfigWriteHoldsOnlyALoosening(t *testing.T) {
	e := startConfigOverControl(t)
	e.approved(t, rules)
	e.asCLI(fake.NazarCLIProc("config", "edit"))
	base := contentHash([]byte(rules))
	for _, data := range []string{rules + "# a comment\n", "not: [valid", tighter} {
		f, p := e.configWrite(t, data, base)
		if p != nil {
			t.Fatalf("%q: %+v", data, p)
		}
		base = f.Hash
	}
}

// A tightening sent with config.write is in force at the next look at the
// file, with no prompt.
func TestConfigWriteTighteningApplies(t *testing.T) {
	e := startConfigOverControl(t)
	e.approved(t, rules)
	e.asCLI(fake.NazarCLIProc("config", "edit"))
	before := e.logins()
	f, p := e.configWrite(t, tighter, contentHash([]byte(rules)))
	if p != nil || f.Hash != contentHash([]byte(tighter)) {
		t.Fatalf("write: %+v %+v", f, p)
	}
	e.d.Reload()
	if got := string(e.d.stager.Active().Raw); got != tighter {
		t.Fatalf("after Reload the active config is %q", got)
	}
	e.wantLogins(t, before, "a tightening asked for approval")
}

// The write replaces the file only when it still is what the edit started
// from.
func TestConfigWriteRefusesAStaleBase(t *testing.T) {
	e := startConfigOverControl(t)
	e.approved(t, rules)
	e.asCLI(fake.NazarCLIProc("config", "edit"))
	base, p := e.configRead(t)
	if p != nil {
		t.Fatal(p)
	}
	other := rev(rules, 1)
	e.writeConfig(t, other) // someone else changes the file meanwhile
	for _, b := range []string{base.Hash, "missing", contentHash([]byte(tighter))} {
		f, p := e.configWrite(t, tighter, b)
		if p == nil || !strings.Contains(p.Message, "changed") {
			t.Fatalf("base %q: %+v %+v, want a refusal that says the file changed", b, f, p)
		}
		if p.Code == control.CodeStaged {
			t.Fatalf("base %q: exit code of a staged change", b)
		}
		if got := e.readConfig(t); got != other {
			t.Fatalf("base %q: the file was changed to %q", b, got)
		}
	}
	// With the file's own hash it goes through.
	if _, p := e.configWrite(t, tighter, contentHash([]byte(other))); p != nil {
		t.Fatal(p)
	}
	if got := e.readConfig(t); got != tighter {
		t.Fatalf("the file holds %q", got)
	}
	// A file that is not there has the base "missing" and no other.
	if err := os.Remove(layout.ConfigFile(e.home)); err != nil {
		t.Fatal(err)
	}
	if _, p := e.configWrite(t, tighter, contentHash([]byte(tighter))); p == nil {
		t.Fatal("a write over a missing file with a file's hash was accepted")
	}
	if _, err := os.Stat(layout.ConfigFile(e.home)); err == nil {
		t.Fatal("the file was made")
	}
}

func TestConfigWriteChecksItsArguments(t *testing.T) {
	e := startConfigOverControl(t)
	e.asCLI(fake.NazarCLIProc("config", "edit"))
	bad := func(args map[string]string) {
		t.Helper()
		var f control.ConfigFile
		p := control.AsProblem(e.call(t, control.CmdConfigWrite, args, control.KindConfigFile, &f))
		if p == nil || p.Code != control.CodeUsage {
			t.Errorf("%v: %+v, want a usage error", args, p)
		}
		if _, err := os.Stat(layout.ConfigFile(e.home)); err == nil {
			t.Fatalf("%v: the file was made", args)
		}
	}
	bad(nil)
	bad(map[string]string{"base": "missing"})
	bad(map[string]string{"data": b64(rules)})
	bad(map[string]string{"data": b64(rules), "base": ""})
	bad(map[string]string{"data": "not base64!", "base": "missing"})
	bad(map[string]string{"data": b64(rules), "base": "missing", "path": "/tmp/x"})
	bad(map[string]string{"data": b64(strings.Repeat("#", config.MaxFileSize+1)), "base": "missing"})
	var f control.ConfigFile
	if p := control.AsProblem(e.call(t, control.CmdConfigRead, map[string]string{"path": "/etc/passwd"}, control.KindConfigFile, &f)); p == nil || p.Code != control.CodeUsage {
		t.Errorf("config.read with an argument: %+v", p)
	}
	// The largest file the parser takes is the largest that can be sent.
	if _, p := e.configWrite(t, strings.Repeat("#", config.MaxFileSize), "missing"); p != nil {
		t.Fatalf("a file of config.MaxFileSize: %+v", p)
	}
}

// Both commands are answered to the genuine nazar CLI only.
func TestConfigReadAndWriteRefuseAPeerThatIsNotTheCLI(t *testing.T) {
	e := startConfigOverControl(t)
	e.approved(t, rules)
	e.asCLI(scriptProc("-c", "x")) // a script of the user, in a terminal tab
	f, p := e.configRead(t)
	if p == nil || p.Code != control.CodeRefused || p.Message != errNotCLI || len(f.Data) != 0 || f.Hash != "" {
		t.Fatalf("config.read: %+v %+v", f, p)
	}
	f, p = e.configWrite(t, tighter, contentHash([]byte(rules)))
	if p == nil || p.Code != control.CodeRefused || p.Message != errNotCLI || f.Hash != "" {
		t.Fatalf("config.write: %+v %+v", f, p)
	}
	if got := e.readConfig(t); got != rules {
		t.Fatalf("the file was changed to %q", got)
	}
	// A daemon with no CLI check answers them to nobody.
	e2 := startWith(t, func(f *fake.Fake, o *Options) { o.ConfigOverControl = true })
	e2.asCLI(fake.NazarCLIProc("config", "edit"))
	if _, p := e2.configRead(t); p == nil || p.Code != control.CodeRefused {
		t.Fatalf("config.read with no VerifyCLI: %+v", p)
	}
	if _, p := e2.configWrite(t, rules, "missing"); p == nil || p.Code != control.CodeRefused {
		t.Fatalf("config.write with no VerifyCLI: %+v", p)
	}
	if got := e2.readConfig(t); got != "" {
		t.Fatalf("the file was written: %q", got)
	}
}

// Without the option the two commands do not exist, for the CLI or anyone.
func TestConfigReadAndWriteAreUnknownByDefault(t *testing.T) {
	e := startSecrets(t)
	for _, cli := range []bool{true, false} {
		if cli {
			e.asCLI(fake.NazarCLIProc("config", "edit"))
		}
		var unknown control.ConfigFile
		want := control.AsProblem(e.call(t, "no.such", nil, control.KindConfigFile, &unknown))
		if want == nil || want.Code != control.CodeUsage {
			t.Fatalf("an unknown command: %+v", want)
		}
		_, p := e.configRead(t)
		if p == nil || p.Code != want.Code || p.Message != strings.Replace(want.Message, "no.such", "config.read", 1) {
			t.Errorf("cli=%v config.read: %+v, want it unknown", cli, p)
		}
		_, p = e.configWrite(t, rules, "missing")
		if p == nil || p.Code != want.Code || p.Message != strings.Replace(want.Message, "no.such", "config.write", 1) {
			t.Errorf("cli=%v config.write: %+v, want it unknown", cli, p)
		}
	}
	if got := e.readConfig(t); got != "" {
		t.Fatalf("the file was written: %q", got)
	}
}

// ConfigFileMode is the mode of a config.yaml the daemon writes, new or
// replaced. Without it a new file is 0600 and a replaced one keeps its mode.
func TestConfigFileMode(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	e := startWith(t, func(f *fake.Fake, o *Options) {
		o.ConfigOverControl, o.VerifyCLI, o.ConfigFileMode = true, genuineCLI(f), 0o640
	})
	e.asCLI(fake.NazarCLIProc("config", "edit"))
	// Two edits that need no approval: a write waits for none.
	const first, second = "apiVersion: nazar/v1\nkind: Config\n", "apiVersion: nazar/v1\nkind: Config\n# edited\n"
	mode := func(e *env) fs.FileMode {
		t.Helper()
		fi, err := os.Stat(layout.ConfigFile(e.home))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Mode().Perm()
	}
	if _, p := e.configWrite(t, first, "missing"); p != nil {
		t.Fatal(p)
	}
	if m := mode(e); m != 0o640 {
		t.Errorf("a new file: mode %o, want 640", m)
	}
	if err := os.Chmod(layout.ConfigFile(e.home), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, p := e.configWrite(t, second, contentHash([]byte(first))); p != nil {
		t.Fatal(p)
	}
	if m := mode(e); m != 0o640 {
		t.Errorf("a replaced file: mode %o, want 640", m)
	}

	d := startConfigOverControl(t)
	d.asCLI(fake.NazarCLIProc("config", "edit"))
	if _, p := d.configWrite(t, first, "missing"); p != nil {
		t.Fatal(p)
	}
	if m := mode(d); m != 0o600 {
		t.Errorf("default, a new file: mode %o, want 600", m)
	}
	if err := os.Chmod(layout.ConfigFile(d.home), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, p := d.configWrite(t, second, contentHash([]byte(first))); p != nil {
		t.Fatal(p)
	}
	if m := mode(d); m != 0o644 {
		t.Errorf("default, a replaced file: mode %o, want it kept at 644", m)
	}
}

// sharedHome makes the folders a daemon with SharedSockets expects to find:
// it makes none itself.
func sharedHome(t *testing.T, o *Options) {
	t.Helper()
	if err := os.Mkdir(layout.Root(o.Home), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(layout.RunDir(o.Home), 0o711); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(layout.RunDir(o.Home), 0o711); err != nil {
		t.Fatal(err)
	}
}

// With SharedSockets the sockets are open to connect, and the daemon serves
// one uid: a connection from any other (here the test's own, with UID set
// to another number) is closed before a byte is read, on both sockets.
func TestSharedSocketsServeOnlyTheServedUID(t *testing.T) {
	e := startWith(t, func(f *fake.Fake, o *Options) {
		sharedHome(t, o)
		o.SharedSockets, o.UID = true, os.Getuid()+1
	})
	for _, p := range []string{e.c.Socket, e.d.AgentSocket()} {
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode().Type() != fs.ModeSocket || fi.Mode().Perm() != 0o666 {
			t.Fatalf("%s: %v %v, want a socket of mode 666", p, fi, err)
		}
	}
	var peers atomic.Int32
	e.f.PeerFunc = func(fd int) (platform.ProcessRef, error) {
		peers.Add(1)
		return platform.ProcessRef{}, errors.New("no peer")
	}
	testutil.WantClosedUnread(t, e.c.Socket, []byte(`{"apiVersion":"nazar/v1","kind":"Request","command":"status"}`+"\n"))
	testutil.WantClosedUnread(t, e.d.AgentSocket(), []byte{0, 0, 0, 1, 11}) // SSH_AGENTC_REQUEST_IDENTITIES
	if n := peers.Load(); n != 0 {
		t.Fatalf("the peer of a refused connection was looked up %d times", n)
	}
	if len(e.f.Shown()) != 0 {
		t.Fatal("a refused peer raised a prompt")
	}
}

// The same daemon serving the test's own uid answers on both sockets, and
// starts in a home it must not prepare: ~/.nazar is left as it was found.
func TestSharedSocketsServeTheServedUID(t *testing.T) {
	e := startWith(t, func(f *fake.Fake, o *Options) {
		sharedHome(t, o)
		o.SharedSockets, o.UID = true, os.Getuid()
	})
	var st control.Status
	if err := e.call(t, control.CmdStatus, nil, control.KindStatus, &st); err != nil {
		t.Fatalf("status from the served uid: %v", err)
	}
	conn := testutil.Dial(t, e.d.AgentSocket())
	conn.Write([]byte{0, 0, 0, 1, 11})
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	head := make([]byte, 5)
	if _, err := io.ReadFull(conn, head); err != nil || head[4] != 12 { // SSH_AGENT_IDENTITIES_ANSWER
		t.Fatalf("the agent socket did not answer the served uid: %x %v", head, err)
	}
	// Prepare would have refused a ~/.nazar others can enter, and would
	// have made config/. Neither happened.
	if fi, err := os.Stat(layout.Root(e.home)); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("~/.nazar: %v %v, want it left at 755", fi, err)
	}
	if _, err := os.Stat(layout.ConfigDir(e.home)); err == nil {
		t.Error("config/ was made in a home that is not the agent's")
	}
}

// Without SharedSockets nothing changes: private sockets in a 0700 folder
// the daemon prepares, and a UID alone does not open them.
func TestSocketsArePrivateByDefault(t *testing.T) {
	e := start(t)
	for _, p := range []string{e.c.Socket, e.d.AgentSocket()} {
		if fi, err := os.Lstat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v, want mode 600", p, fi, err)
		}
	}
	if fi, err := os.Stat(layout.RunDir(e.home)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("run/: %v %v, want mode 700", fi, err)
	}
	if e.d.o.UID != os.Getuid() || e.d.o.RunDir != layout.RunDir(e.home) {
		t.Fatalf("defaults: UID %d, run folder %s", e.d.o.UID, e.d.o.RunDir)
	}
}

// Run sockets are made and swept in RunDir, shared or private like the
// other sockets.
func TestRunDir(t *testing.T) {
	var dir string
	e := startWith(t, func(f *fake.Fake, o *Options) {
		sharedHome(t, o)
		dir = filepath.Join(o.Home, "r")
		if err := os.Mkdir(dir, 0o711); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o711); err != nil {
			t.Fatal(err)
		}
		// A run socket a stopped agent left, in RunDir and in ~/.nazar/run.
		for _, d := range []string{dir, layout.RunDir(o.Home)} {
			testutil.StaleSocket(t, filepath.Join(d, strings.Repeat("ab", 16)+".sock"))
		}
		o.SharedSockets, o.UID, o.RunDir = true, os.Getuid(), dir
	})
	left := strings.Repeat("ab", 16) + ".sock"
	if _, err := os.Lstat(filepath.Join(dir, left)); err == nil {
		t.Error("the run socket left in RunDir was not swept")
	}
	if _, err := os.Lstat(filepath.Join(layout.RunDir(e.home), left)); err != nil {
		t.Error("a socket outside RunDir was swept")
	}
	p, err := e.d.runSocket()
	if err != nil || filepath.Dir(p) != dir {
		t.Fatalf("runSocket %q %v, want it in %s", p, err, dir)
	}
	l, err := e.d.listen(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if fi, err := os.Lstat(p); err != nil || fi.Mode().Perm() != 0o666 {
		t.Fatalf("run socket: %v %v, want mode 666", fi, err)
	}
	// A run socket refuses a peer of another uid like the other sockets.
	if !e.d.servedPeer(dialPair(t, l)) {
		t.Error("a peer of the served uid was refused on a run socket")
	}
	other := &Daemon{o: Options{SharedSockets: true, UID: os.Getuid() + 1}}
	if other.servedPeer(dialPair(t, l)) {
		t.Error("a peer of another uid was accepted on a run socket")
	}
}

// dialPair connects to l and returns the accepted end.
func dialPair(t *testing.T, l *net.UnixListener) *net.UnixConn {
	t.Helper()
	testutil.Dial(t, l.Addr().String())
	s, err := l.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// The private daemon accepts every peer the control and agent sockets
// would: servedPeer is the shared mode's check only.
func TestServedPeerIsOnlyForSharedSockets(t *testing.T) {
	e := start(t)
	p, err := e.d.runSocket()
	if err != nil {
		t.Fatal(err)
	}
	l, err := e.d.listen(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if fi, err := os.Lstat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("run socket: %v %v, want mode 600", fi, err)
	}
	if !e.d.servedPeer(dialPair(t, l)) {
		t.Error("the private daemon refused a run socket peer by uid")
	}
}

// KnownHostsPath, when set, is where the ssh agent reads known_hosts from.
func TestKnownHostsPathOption(t *testing.T) {
	e := start(t)
	if got, want := e.d.agent.KnownHosts(), filepath.Join(e.home, ".ssh", "known_hosts"); got != want {
		t.Errorf("default known_hosts %s, want %s", got, want)
	}
	n := 0
	e2 := startWith(t, func(f *fake.Fake, o *Options) {
		o.KnownHostsPath = func() string { n++; return "/run/nazar/1000/known_hosts" }
	})
	if got := e2.d.agent.KnownHosts(); got != "/run/nazar/1000/known_hosts" || n != 1 {
		t.Errorf("known_hosts %s after %d calls", got, n)
	}
}

// AgentSocket fixes where the agent socket is: the file can't move it.
func TestAgentSocketOption(t *testing.T) {
	var sock string
	e := startWith(t, func(f *fake.Fake, o *Options) {
		sock = filepath.Join(o.Home, "s", "agent.sock")
		o.AgentSocket = sock
	})
	if got := e.d.AgentSocket(); got != sock {
		t.Fatalf("agent socket %s, want %s", got, sock)
	}
	e.writeConfig(t, rules+"  socket: /tmp/elsewhere.sock\n")
	chk := e.check(t)
	found := false
	for _, p := range chk.Problems {
		if strings.Contains(p.Message, "can't be set on Linux") && strings.Contains(p.Message, sock) {
			found = true
		}
	}
	if !found {
		t.Fatalf("config check: %+v, want the socket refused", chk.Problems)
	}
	if got := e.d.AgentSocket(); got != sock {
		t.Fatalf("the agent socket moved to %s", got)
	}
}

// The run host is the served user's, from the user database. TMPDIR is the
// agent's own, so it is used only when the agent serves its own user.
func TestRunHostServesTheServedUID(t *testing.T) {
	t.Setenv("TMPDIR", "/tmp/agent-tmp")
	own := os.Getuid()
	h, err := defaultRunHost(own, own)
	if err != nil || h.Home == "" || h.User == "" || h.TmpDir != "/tmp/agent-tmp" {
		t.Fatalf("own user: %+v %v", h, err)
	}
	if _, err := defaultRunHost(own, own+1); err == nil {
		t.Fatal("a uid that is not the served one got a host")
	}
	if own == 0 {
		return
	}
	// root has an entry everywhere: an agent serving it (as an example of
	// another user) takes nothing from its own environment.
	h, err = defaultRunHost(0, 0)
	if err != nil || h.User != "root" || h.Home == "" || h.TmpDir != "" {
		t.Fatalf("another user: %+v %v, want root's entry and no TMPDIR", h, err)
	}
	if _, err := defaultRunHost(0, own); err == nil {
		t.Fatal("the agent's own uid got a host from an agent serving another")
	}
	// The daemon's default follows Options.UID.
	o := Options{}
	o.defaults()
	if h, err := o.RunHost(own); err != nil || h.User == "" {
		t.Fatalf("the default run host for the agent's own uid: %+v %v", h, err)
	}
	if _, err := o.RunHost(0); err == nil {
		t.Fatal("the default run host served another uid")
	}
}

// "Can the user change this path" for a user the agent is not: by owner,
// mode and group, and a path the agent may not look at counts as writable,
// so the warning shows.
func TestWritableByAnotherUser(t *testing.T) {
	in := func(gid uint32) bool { return gid == 50 }
	for _, c := range []struct {
		owner, group, mode uint32
		want               bool
	}{
		{1000, 1000, 0o755, true},  // the user's own
		{1000, 1000, 0o555, true},  // the user's own, read-only: they can chmod it
		{0, 0, 0o755, false},       // root's
		{0, 0, 0o757, true},        // anyone writes
		{0, 0, 0o1777, true},       // /tmp
		{0, 50, 0o775, true},       // a group of the user writes
		{0, 51, 0o775, false},      // another group writes
		{0, 50, 0o755, false},      // a group of the user, no write bit
		{1001, 1001, 0o700, false}, // another user's
	} {
		if got := writableBy(1000, in, c.owner, c.group, c.mode); got != c.want {
			t.Errorf("owner %d group %d mode %o: writable %v, want %v", c.owner, c.group, c.mode, got, c.want)
		}
	}
}

func TestCanChangeForAnotherUser(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root")
	}
	dir := testutil.RealDir(t)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "tool")
	testutil.WriteFile(t, file, "", 0o755)
	shut := filepath.Join(dir, "shut")
	if err := os.MkdirAll(filepath.Join(shut, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(shut, 0o755) })

	own := &Daemon{o: Options{UID: os.Getuid()}}
	other := &Daemon{o: Options{UID: os.Getuid() + 1}}
	// The agent's own user: as before, by access(2) and ownership.
	if !own.canChange(file) || !own.canChange(dir) {
		t.Error("the agent's own user can't change its own file")
	}
	// Another user: the test's files are not theirs and nobody else writes
	// them.
	if other.canChange(file) || other.canChange(dir) {
		t.Error("another user counts as able to change a file that is not theirs")
	}
	if err := os.Chmod(file, 0o757); err != nil {
		t.Fatal(err)
	}
	if !other.canChange(file) {
		t.Error("a file anyone can write is not writable by the served user")
	}
	// A path the agent may not look at: unknown, so it counts as writable.
	if !other.canChange(filepath.Join(shut, "bin", "tool")) {
		t.Error("a path the agent can't stat must count as writable by the user")
	}
	if !other.userWritable(filepath.Join(shut, "bin", "tool")) {
		t.Error("userWritable: a path the agent can't stat must count as writable")
	}
	// A path that is simply not there is not.
	if other.canChange(filepath.Join(dir, "missing")) {
		t.Error("a missing file counts as writable")
	}
}
