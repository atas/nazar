//go:build linux

package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/configstage"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/peertrust"
	"github.com/atas/nazar/core/platform/linux/vault"
	"github.com/atas/nazar/core/ssh/knownhosts"
)

// seams sets the start checks' seams for one test: the process's uid, the
// passwd homes and the effective capability set. A nil homes map fails
// the test if a home is looked up.
func seams(t *testing.T, uid int, homes map[int]string, caps uint64) {
	t.Helper()
	u, h, c := getuid, lookupHome, effectiveCaps
	t.Cleanup(func() { getuid, lookupHome, effectiveCaps = u, h, c })
	getuid = func() int { return uid }
	lookupHome = func(id int) (string, error) {
		if homes == nil {
			t.Errorf("the home of uid %d was looked up", id)
		}
		if home, ok := homes[id]; ok {
			return home, nil
		}
		return "", errors.New("user: unknown userid")
	}
	effectiveCaps = func() (uint64, error) { return caps, nil }
	// A refusal comes before anything outside the process is opened.
	o := openParts
	t.Cleanup(func() { openParts = o })
	openParts = func(layout.System, int) (parts, error) {
		t.Error("the agent went on to open the TPM and the buses")
		return parts{}, errors.New("no")
	}
}

// refused runs the agent with args and wants one line on stderr, exit 1,
// and the words in the line.
func refused(t *testing.T, args []string, words ...string) {
	t.Helper()
	var stderr bytes.Buffer
	if code := agentMain(args, &stderr); code != 1 {
		t.Fatalf("exit %d, want 1; stderr %q", code, stderr.String())
	}
	got := stderr.String()
	if !strings.HasPrefix(got, "nazar-agent: ") || strings.Count(got, "\n") != 1 || !strings.HasSuffix(got, "\n") {
		t.Fatalf("stderr %q is not one line from nazar-agent", got)
	}
	for _, w := range words {
		if !strings.Contains(got, w) {
			t.Fatalf("stderr %q does not say %q", got, w)
		}
	}
}

const ptrace = uint64(1) << capSysPtrace

// The agent refuses to run as root before it looks anything up: polkit
// approves root without asking, so no gate would mean anything, and a bug
// in the agent would be root's.
func TestAgentRefusesRoot(t *testing.T) {
	seams(t, 0, nil, ^uint64(0))
	refused(t, []string{"1000"}, "root")
}

// It refuses to run as the user it serves: that is the per-user agent this
// branch removed, where every program of the user can read the vault.
func TestAgentRefusesToRunAsTheServedUser(t *testing.T) {
	seams(t, 1000, nil, ptrace)
	refused(t, []string{"1000"}, "uid 1000", "the user it serves")
}

// It serves no root: uid 0 is not a person's account.
func TestAgentRefusesToServeRoot(t *testing.T) {
	seams(t, 995, nil, ptrace)
	refused(t, []string{"0"}, "uid 0")
}

// A uid with no passwd entry has no home and no sessions to serve.
func TestAgentRefusesUnknownUser(t *testing.T) {
	seams(t, 995, map[int]string{}, ptrace)
	refused(t, []string{"1000"}, "1000")
}

// Without CAP_SYS_PTRACE in its effective set the agent can read nothing
// of a caller's process, so it could identify nobody. It says so at once
// and does not start. Other capabilities do not stand in for it.
func TestAgentRefusesWithoutThePtraceCapability(t *testing.T) {
	for _, caps := range []uint64{0, ^ptrace, 1 << 21} {
		seams(t, 995, map[int]string{1000: "/home/u"}, caps)
		refused(t, []string{"1000"}, "CAP_SYS_PTRACE")
	}
	// The set could not be read: the same refusal.
	seams(t, 995, map[int]string{1000: "/home/u"}, ptrace)
	effectiveCaps = func() (uint64, error) { return 0, errors.New("no /proc") }
	refused(t, []string{"1000"}, "CAP_SYS_PTRACE")
}

// The one argument is the served uid, in digits, or the word session.
func TestAgentRefusesOtherArguments(t *testing.T) {
	for _, args := range [][]string{nil, {}, {"1000", "1001"}, {"nazartest"}, {"-1"}, {"+5"}, {"1e3"}, {" 1000"}, {"99999999999999999999"}, {"--help"}} {
		seams(t, 995, nil, ptrace)
		refused(t, args, "usage: nazar-agent <uid>")
	}
}

// The real capability read: this test process's own set parses, and the
// bit is tested as the kernel numbers it.
func TestEffectiveCaps(t *testing.T) {
	if _, err := procCaps(); err != nil {
		t.Fatal(err)
	}
	got, err := parseCapEff("Name:\tx\nCapPrm:\t0000000000080000\nCapEff:\t0000000000080000\nCapBnd:\t0\n")
	if err != nil || got != ptrace {
		t.Fatalf("parseCapEff = %x, %v; want the CAP_SYS_PTRACE bit %x", got, err, ptrace)
	}
	for _, bad := range []string{"", "Name:\tx\n", "CapEff:\tzz\n", "CapEff:\n"} {
		if got, err := parseCapEff(bad); err == nil {
			t.Fatalf("parseCapEff(%q) = %x, nil", bad, got)
		}
	}
}

// The state folders install makes must be there; only the vault is the
// agent's to make, 0700.
func TestPrepareState(t *testing.T) {
	sys := layout.System{State: t.TempDir(), Run: t.TempDir(), Lib: t.TempDir()}
	err := prepareState(sys)
	if err == nil || !strings.Contains(err.Error(), "install --system") {
		t.Fatalf("a state folder with nothing in it: %v", err)
	}
	if _, err := os.Lstat(sys.Vault()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the vault was made in a state folder install has not set up: %v", err)
	}
	for _, d := range []string{filepath.Dir(sys.ConfigFile()), sys.KeysDir(), filepath.Dir(sys.AuditLog())} {
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := prepareState(sys); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(sys.Vault()); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("the vault: %v, %v", fi, err)
	}
	// A run folder that is missing is install's (or systemd's) to make.
	sys.Run = filepath.Join(sys.Run, "absent")
	if err := prepareState(sys); err == nil {
		t.Fatal("a missing run folder passed")
	}
}

// approvedBody loosens: it gives a key a rule.
const approvedBody = "apiVersion: nazar/v1\nkind: Config\nssh_agent:\n  keys:\n    github:\n      rules:\n        - apps: [any]\n          gate: none\n"

// Migrated state is not trusted (design 15.8): any program of the user
// could have written the old vault's approved config, pins and remembered
// state. With the marker there, the agent deletes every config/ and state/
// item before it reads any, keeps the keys and secrets, and removes the
// marker. The config.yaml that came along is then only staged: nothing is
// in force until the user approves it.
func TestMigrationPurge(t *testing.T) {
	sys := layout.System{State: t.TempDir()}
	v, err := vault.Open(sys.Vault())
	if err != nil {
		t.Fatal(err)
	}
	env := config.Env{Home: "/home/u", NoCodeSigning: true}
	// The old agent's state: an approved config in force, and the rest.
	s, err := configstage.Open(env, v, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := s.Observe([]byte(approvedBody)); !r.Staged {
		t.Fatalf("the fixture's config was not staged: %+v", r)
	}
	p, _ := s.Pending()
	if err := s.ApplyAuthenticated(p); err != nil {
		t.Fatal(err)
	}
	keep := []string{"ssh/github", "secrets/API", "k8s/ca/prod", "configuration", "statement"}
	drop := []string{"config/prompts", "config/approved-paths", "state/trust", "state/helpers", "state/x/y"}
	for _, n := range append(slices.Clone(keep), drop...) {
		if err := v.Put(n, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := v.Get(configstage.ApprovedVaultItem); err != nil {
		t.Fatalf("the fixture has no approved config: %v", err)
	}

	// No marker: nothing is touched.
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, f) }
	if err := purgeMigrated(sys, v, logf); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get(configstage.ApprovedVaultItem); err != nil || len(logged) != 0 {
		t.Fatalf("a purge with no marker: %v, logged %q", err, logged)
	}

	if err := os.WriteFile(sys.Migrated(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := purgeMigrated(sys, v, logf); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(sys.Migrated()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the marker is still there: %v", err)
	}
	left, err := v.List("")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(left)
	slices.Sort(keep)
	if !slices.Equal(left, keep) {
		t.Fatalf("after the purge the vault holds %q, want %q", left, keep)
	}
	if len(logged) == 0 {
		t.Fatal("the purge was not logged")
	}

	// What the daemon then starts from: nothing approved, and the
	// config.yaml that came along waits for approval.
	s = configstage.OpenOrDefault(env, v, nil, nil, nil)
	if len(s.Active().SSHAgent.Keys) != 0 {
		t.Fatalf("a rule is in force after the purge: %+v", s.Active().SSHAgent.Keys)
	}
	if r := s.Observe([]byte(approvedBody)); !r.Staged || r.Applied {
		t.Fatalf("the migrated config.yaml: %+v, want staged and not applied", r)
	}
	if len(s.Active().SSHAgent.Keys) != 0 {
		t.Fatal("the migrated config.yaml is in force without approval")
	}
}

// A marker that can't be removed stops the start: the purge would
// otherwise run again and again, or worse, be skipped.
func TestMigrationPurgeFailsClosed(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root removes anything")
	}
	state := t.TempDir()
	sys := layout.System{State: state}
	v, err := vault.Open(sys.Vault())
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put("config/approved", []byte("x")); err != nil {
		t.Fatal(err)
	}
	// A marker that is a folder with something in it can't be removed.
	if err := os.MkdirAll(filepath.Join(sys.Migrated(), "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := purgeMigrated(sys, v, func(string, ...any) {}); err == nil {
		t.Fatal("the purge passed with a marker it could not remove")
	}
	if _, err := v.Get("config/approved"); err == nil {
		t.Fatal("the approved config survived a purge that failed after it")
	}
}

// The agent's copy of known_hosts: what the helper handed over, written
// 0600 in the run folder and replaced whole. With no answer the path is
// one that does not exist, so a host is named by its key's fingerprint.
func TestKnownHostsCopy(t *testing.T) {
	sys := layout.System{Run: t.TempDir()}
	answer, ok := []byte("example.com ssh-ed25519 AAAA\n"), true
	path := knownHostsCopy(sys, func() ([]byte, bool) { return answer, ok }, func(string, ...any) {})
	if got := path(); got != sys.KnownHosts() {
		t.Fatalf("path %q, want %q", got, sys.KnownHosts())
	}
	fi, err := os.Lstat(sys.KnownHosts())
	if err != nil || fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
		t.Fatalf("the copy: %v, %v", fi, err)
	}
	if b, _ := os.ReadFile(sys.KnownHosts()); string(b) != string(answer) {
		t.Fatalf("the copy holds %q", b)
	}
	answer = []byte("other.example ssh-ed25519 BBBB\n")
	if b, _ := os.ReadFile(path()); string(b) != string(answer) {
		t.Fatalf("after a new answer the copy holds %q", b)
	}
	if ents, _ := os.ReadDir(sys.Run); len(ents) != 1 {
		t.Fatalf("temporary files left in the run folder: %v", ents)
	}
	// No answer: not the old copy.
	ok = false
	got := path()
	if got == sys.KnownHosts() || filepath.Dir(got) != sys.Run {
		t.Fatalf("with no answer the path is %q", got)
	}
	if _, err := os.Lstat(got); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the no-answer path exists: %v", err)
	}
}

// The helper reads the user's own known_hosts: a missing file is empty, a
// file past the cap is an error and not a part of it.
func TestHelperReadsKnownHosts(t *testing.T) {
	home := t.TempDir()
	if b, err := readKnownHosts(home); err != nil || len(b) != 0 {
		t.Fatalf("no ~/.ssh: %q, %v", b, err)
	}
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, ".ssh", "known_hosts")
	if err := os.WriteFile(file, []byte("example.com ssh-ed25519 AAAA\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readKnownHosts(home); err != nil || string(b) != "example.com ssh-ed25519 AAAA\n" {
		t.Fatalf("%q, %v", b, err)
	}
	if err := os.Truncate(file, knownhosts.MaxFileSize+1); err != nil {
		t.Fatal(err)
	}
	if b, err := readKnownHosts(home); err == nil {
		t.Fatalf("a file past the cap came back, %d bytes", len(b))
	}
}

// The helper refuses root: it would show root's windows and read root's
// known_hosts for some user's agent.
func TestHelperRefusesRoot(t *testing.T) {
	seams(t, 0, nil, 0)
	refused(t, []string{"session"}, "root")
}

// With no state folder nazar is not set up for this user: the helper ends
// quietly, exit 0, so its unit does not restart it for nothing.
func TestHelperWithoutAStateFolderEndsQuietly(t *testing.T) {
	seams(t, 1000, map[int]string{1000: t.TempDir()}, 0)
	sys := layout.System{State: filepath.Join(t.TempDir(), "absent"), Run: filepath.Join(t.TempDir(), "absent"), Lib: t.TempDir()}
	s := systemFor
	t.Cleanup(func() { systemFor = s })
	systemFor = func(int) layout.System { return sys }
	var stderr bytes.Buffer
	if code := agentMain([]string{"session"}, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("exit %d, stderr %q; want 0 and nothing", code, stderr.String())
	}
}

// The user has a state folder and the session socket is not there: the
// agent is starting, or its unit is starting it again after a crash, and
// systemd has removed the run folder. The helper must wait. If it ended
// here its unit would not start it again (exit 0), and the session would
// have no helper until the next login. The same holds for a socket file
// nobody listens on. Once a listener is there the helper connects; this
// one is not the agent, so the helper ends with exit 1 and that reason.
func TestHelperWaitsForTheSessionSocket(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, sys layout.System)
	}{
		{"no run folder", func(*testing.T, layout.System) {}},
		{"a socket nobody listens on", func(t *testing.T, sys layout.System) {
			if err := os.Mkdir(sys.Run, 0o755); err != nil {
				t.Fatal(err)
			}
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: sys.SessionSocket(), Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			l.SetUnlinkOnClose(false)
			l.Close()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "nzh") // short: sun_path is 108 bytes
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(dir) })
			sys := layout.System{State: dir, Run: filepath.Join(dir, "run"), Lib: filepath.Join(dir, "lib")}
			seams(t, os.Getuid(), map[int]string{os.Getuid(): dir}, 0)
			s, td, sw := systemFor, trustDir, socketWait
			t.Cleanup(func() { systemFor, trustDir, socketWait = s, td, sw })
			systemFor = func(int) layout.System { return sys }
			trustDir = func(layout.System) peertrust.Dir { return peertrust.Dir{Path: sys.Lib, Owner: os.Getuid()} }
			socketWait = 10 * time.Millisecond
			tc.make(t, sys)

			type result struct {
				code   int
				stderr string
			}
			done := make(chan result, 1)
			go func() {
				var stderr bytes.Buffer
				code := agentMain([]string{"session"}, &stderr)
				done <- result{code, stderr.String()}
			}()
			// Many tries long: the helper is still there.
			select {
			case r := <-done:
				t.Fatalf("the helper did not wait for the socket: exit %d, stderr %q", r.code, r.stderr)
			case <-time.After(300 * time.Millisecond):
			}
			// The agent comes up. A listener is put in place in one step,
			// as a rename, so the helper never meets a half-made one.
			if err := os.MkdirAll(sys.Run, 0o755); err != nil {
				t.Fatal(err)
			}
			tmp := sys.SessionSocket() + ".new"
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: tmp, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			l.SetUnlinkOnClose(false)
			defer l.Close()
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					defer c.Close()
				}
			}()
			if err := os.Rename(tmp, sys.SessionSocket()); err != nil {
				t.Fatal(err)
			}
			select {
			case r := <-done:
				if r.code != 1 || !strings.Contains(r.stderr, peertrust.ErrNotInstalled.Error()) {
					t.Fatalf("exit %d, stderr %q; want the helper to reach the listener and refuse it", r.code, r.stderr)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the helper did not connect once the socket was there")
			}
		})
	}
}

// A listener on the session socket that is not the nazar user's agent gets
// nothing from the helper: no byte is sent, and the helper exits 1. Here
// the listener is this test, the helper's own user, and even a record that
// names that uid as the nazar user does not make it the agent. With no
// record at all the answer is the same.
func TestHelperRefusesAListenerThatIsNotTheAgent(t *testing.T) {
	for _, withRecord := range []bool{true, false} {
		helperRefusesListener(t, withRecord)
	}
}

func helperRefusesListener(t *testing.T, withRecord bool) {
	dir, err := os.MkdirTemp("/tmp", "nzh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sys := layout.System{State: dir, Run: dir, Lib: filepath.Join(dir, "lib")}
	seams(t, os.Getuid(), map[int]string{os.Getuid(): dir}, 0)
	s := systemFor
	t.Cleanup(func() { systemFor = s })
	systemFor = func(int) layout.System { return sys }
	td := trustDir
	t.Cleanup(func() { trustDir = td })
	trustDir = func(layout.System) peertrust.Dir { return peertrust.Dir{Path: sys.Lib, Owner: os.Getuid()} }
	want := peertrust.ErrNotInstalled
	if withRecord {
		want = peertrust.ErrAgentMismatch
		if err := os.Mkdir(sys.Lib, 0o755); err != nil {
			t.Fatal(err)
		}
		hash := strings.Repeat("a", 64)
		rec := peertrust.Record{CLI: peertrust.Binary{SHA256: hash}, Agent: peertrust.Binary{SHA256: hash}, AgentUID: os.Getuid()}
		if err := peertrust.Write(sys.Lib, rec); err != nil {
			t.Fatal(err)
		}
	}
	l, err := net.Listen("unix", sys.SessionSocket())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			got <- nil
			return
		}
		defer c.Close()
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		got <- buf[:n]
	}()
	var stderr bytes.Buffer
	if code := agentMain([]string{"session"}, &stderr); code != 1 || !strings.Contains(stderr.String(), want.Error()) {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	if b := <-got; len(b) != 0 {
		t.Fatalf("the helper sent %q to a listener that is not the agent", b)
	}
}
