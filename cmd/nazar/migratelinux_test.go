package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/internal/testutil"
)

// Vault items are named by the hex of their name.
const (
	itemKey    = "6b65792f676974687562.item"           // key/github
	itemConfig = "636f6e6669672f617070726f766564.item" // config/approved
)

// oldInstall makes bob's home the per-user install's: ~/.nazar with the
// record, the vault, the config, the keys, the log, the loaders and the run
// folder.
func (l *linuxInstall) oldInstall() string {
	l.t.Helper()
	root := layout.Root(l.home)
	testutil.WriteFile(l.t, filepath.Join(root, "install.json"), `{"cli":{},"agent":{}}`, 0o644)
	testutil.WriteFile(l.t, filepath.Join(root, "vault", itemKey), "the key blob", 0o600)
	testutil.WriteFile(l.t, filepath.Join(root, "vault", itemConfig), "the approved config", 0o600)
	testutil.WriteFile(l.t, filepath.Join(root, "config", "config.yaml"), "version: 1\nssh: {}\n", 0o600)
	testutil.WriteFile(l.t, filepath.Join(root, "keys", "github.pub"), "ecdsa-sha2-nistp256 AAAA github\n", 0o644)
	testutil.WriteFile(l.t, filepath.Join(root, "keys", "k8s-ca-prod.crt"), "-----BEGIN CERTIFICATE-----\n", 0o644)
	testutil.WriteFile(l.t, filepath.Join(root, "log", "audit.log"), "an entry any program could have written\n", 0o600)
	testutil.WriteFile(l.t, filepath.Join(root, "loaders", "node", "env.cjs"), "// old\n", 0o600)
	if err := os.MkdirAll(filepath.Join(root, "run"), 0o700); err != nil {
		l.t.Fatal(err)
	}
	for _, d := range []string{root, filepath.Join(root, "vault"), filepath.Join(root, "config")} {
		if err := os.Chmod(d, 0o700); err != nil {
			l.t.Fatal(err)
		}
	}
	return root
}

func TestMigrationCopiesTheOldState(t *testing.T) {
	l := newLinuxInstall(t)
	root := l.oldInstall()
	l.db["group:tss"] = "tss:x:106:alice,bob"
	before := fileTree(t, l.home)
	l.systemInstall()
	// The home was read, never written.
	if got := fileTree(t, l.home); got != before {
		t.Fatalf("the home changed:\n%s\nwas:\n%s", got, before)
	}
	if want := []string{filepath.Join(root, "run", "control.sock")}; !slices.Equal(l.probed, want) {
		t.Fatalf("probed %q, want %q", l.probed, want)
	}
	nazarOnly := fmt.Sprintf("%d:%d", testNazarUID, testNazarGID)
	nazarBob := fmt.Sprintf("%d:%d", testNazarUID, testBobGID)
	state := l.state()
	for _, f := range []struct {
		rel, body string
		mode      fs.FileMode
		owner     string
	}{
		{"vault/" + itemKey, "the key blob", 0o600, nazarOnly},
		{"vault/" + itemConfig, "the approved config", 0o600, nazarOnly},
		{"config/config.yaml", "version: 1\nssh: {}\n", 0o640, nazarBob},
		{"keys/github.pub", "ecdsa-sha2-nistp256 AAAA github\n", 0o644, nazarBob},
		{"keys/k8s-ca-prod.crt", "-----BEGIN CERTIFICATE-----\n", 0o644, nazarBob},
	} {
		p := filepath.Join(state, f.rel)
		if b, err := os.ReadFile(p); err != nil || string(b) != f.body {
			t.Errorf("%s: %q %v", f.rel, b, err)
			continue
		}
		l.wantEntry(p, f.mode, f.owner)
	}
	l.wantEntry(filepath.Join(state, "vault"), 0o700, nazarOnly)
	// The marker: the agent drops the old approved config, the pins and
	// the remembered state when it finds it (purgeMigrated), so the vault
	// item of the approved config above is not believed.
	marker := l.a.systemOf(l.uid).Migrated()
	if fi, err := os.Lstat(marker); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("no marker: %v", err)
	}
	l.wantEntry(marker, 0o600, nazarOnly)
	// The log and the loaders are not migrated, and nothing is left over.
	var names []string
	filepath.WalkDir(state, func(p string, d fs.DirEntry, err error) error {
		if rel, _ := filepath.Rel(state, p); rel != "." {
			names = append(names, rel)
		}
		return nil
	})
	wantNames := []string{"config", "config/config.yaml", "keys", "keys/github.pub", "keys/k8s-ca-prod.crt", "log", "migrated-v1", "vault", "vault/" + itemConfig, "vault/" + itemKey}
	if !slices.Equal(names, wantNames) {
		t.Fatalf("the state holds %q, want %q", names, wantNames)
	}
	// bob leaves tss, and only there.
	var gpasswd []string
	for _, c := range l.sys {
		if strings.Contains(c, "gpasswd") {
			gpasswd = append(gpasswd, c)
		}
	}
	if !slices.Equal(gpasswd, []string{"/usr/bin/gpasswd -d bob tss"}) {
		t.Fatalf("gpasswd calls %q", gpasswd)
	}
	wantOut := "migrated 5 files from " + root + "\n" +
		"  removed bob from the tss group\n" +
		"  reboot now: programs that are running, and your systemd user manager, which starts new ones, keep the tss group until then; with a copy of the old vault they can use the migrated keys with no prompt\n" +
		"  every key is blocked until you run: nazar config apply\n" +
		"  the migrated keys and secrets are the ones any program of yours could read and copy before: rotate the secrets that matter and make new keys\n" +
		"  the audit log starts fresh\n" +
		"next, as yourself: nazar install\n"
	if !strings.HasSuffix(l.out.String(), wantOut) {
		t.Fatalf("output:\n%s\nwant it to end:\n%s", l.out, wantOut)
	}
	// Leaving the group changes no running process, and the user's
	// systemd manager outlives a logout. So install must not say the TPM
	// is closed to the user's programs, and must not send them to a logout.
	for _, claim := range []string{"only the nazar user", "reaches the TPM now", "log out"} {
		if strings.Contains(l.out.String(), claim) {
			t.Errorf("install says %q after taking bob out of tss:\n%s", claim, l.out)
		}
	}

	// Once only: with a vault in the state, the home is not looked at
	// again, whatever it holds now, and no marker comes back.
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(root, "vault", "aa.item"), "planted later", 0o600)
	l.sys, l.probed = nil, nil
	l.systemInstall()
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a second migration wrote the marker: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(state, "vault", "aa.item")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a second migration copied an item: %v", err)
	}
	if len(l.probed) != 0 || strings.Contains(l.out.String(), "migrated") {
		t.Fatalf("migrated twice: probed %q\n%s", l.probed, l.out)
	}
}

// --json carries what was migrated. A user who is not in tss is not taken
// out of it, and a home with a vault but no record (the user was never put
// in tss by nazar) keeps its groups.
func TestMigrationReply(t *testing.T) {
	l := newLinuxInstall(t)
	root := l.oldInstall()
	l.a.euid = func() int { return 0 }
	l.mustRun(t, "--json", "install", "--system")
	var out SystemInstallation
	if err := json.Unmarshal(l.out.Bytes(), &out); err != nil || out.Migration == nil {
		t.Fatalf("%s %v", l.out, err)
	}
	m := out.Migration
	if m.From != root || m.Copied != 5 || len(m.Skipped) != 0 || m.TSSRemoved || len(m.Notes) != 3 || !strings.Contains(m.Notes[0], "nazar config apply") {
		t.Fatalf("%+v", m)
	}
	for _, c := range l.sys {
		if strings.Contains(c, "gpasswd") {
			t.Fatalf("bob is not in tss, yet: %q", c)
		}
	}

	l = newLinuxInstall(t)
	root = l.oldInstall()
	if err := os.Remove(filepath.Join(root, "install.json")); err != nil {
		t.Fatal(err)
	}
	l.db["group:tss"] = "tss:x:106:bob"
	l.systemInstall()
	for _, c := range l.sys {
		if strings.Contains(c, "gpasswd") {
			t.Fatalf("no record of the old install, yet: %q", c)
		}
	}
	if _, err := os.Lstat(filepath.Join(l.state(), "vault", itemKey)); err != nil {
		t.Fatalf("a vault without a record was not migrated: %v", err)
	}
	// gpasswd fails: nothing is migrated, so the next run tries again.
	l = newLinuxInstall(t)
	l.oldInstall()
	l.db["group:tss"] = "tss:x:106:bob"
	l.sysFail["/usr/bin/gpasswd"] = true
	l.a.euid = func() int { return 0 }
	if code := l.run("install", "--system"); code != control.ExitError || !strings.Contains(l.errb.String(), "can't take bob out of the tss group") {
		t.Fatalf("exit %d %q", code, l.errb)
	}
	for _, p := range []string{filepath.Join(l.state(), "vault"), l.a.systemOf(l.uid).Migrated(), filepath.Join(l.state(), "config", "config.yaml")} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was written: %v", p, err)
		}
	}
	if len(l.sysctl) != 0 {
		t.Fatalf("the agent was started: %q", l.sysctl)
	}
}

// Root reads the old ~/.nazar as data. A link in it is never followed:
// the user could point one at a file only root reads, and the copy would
// land where their agent reads it, and the public keys where they read
// them. Each is skipped and named.
func TestMigrationDoesNotFollowLinks(t *testing.T) {
	secret := func(l *linuxInstall) string {
		p := filepath.Join(l.home, "roots-secret")
		testutil.WriteFile(t, p, "root's secret", 0o600)
		return p
	}
	t.Run("a link named like a file", func(t *testing.T) {
		l := newLinuxInstall(t)
		root := l.oldInstall()
		target := secret(l)
		const linked = "aabbcc.item"
		for _, p := range []string{filepath.Join(root, "vault", linked), filepath.Join(root, "keys", "evil.pub")} {
			testutil.Symlink(t, target, p)
		}
		cfg := filepath.Join(root, "config", "config.yaml")
		if err := os.Remove(cfg); err != nil {
			t.Fatal(err)
		}
		testutil.Symlink(t, target, cfg)
		l.systemInstall()
		for _, rel := range []string{"vault/" + linked, "keys/evil.pub", "config/config.yaml"} {
			if _, err := os.Lstat(filepath.Join(l.state(), rel)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s was copied through a link (%v)", rel, err)
			}
			if want := "  skipped " + filepath.Join(root, rel) + ": a link\n"; !strings.Contains(l.out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, l.out)
			}
		}
		// The real files next to them still come along.
		if b, _ := os.ReadFile(filepath.Join(l.state(), "vault", itemKey)); string(b) != "the key blob" {
			t.Errorf("a real item was not copied: %q", b)
		}
		filepath.WalkDir(l.state(), func(p string, d fs.DirEntry, err error) error {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "root's secret") {
				t.Errorf("%s holds the linked file's content", p)
			}
			return nil
		})
		if !strings.Contains(l.out.String(), "migrated 4 files") {
			t.Errorf("output:\n%s", l.out)
		}
	})
	t.Run("a folder that is a link", func(t *testing.T) {
		l := newLinuxInstall(t)
		root := l.oldInstall()
		// The vault folder is a link to a folder of item-named files.
		elsewhere := filepath.Join(l.home, "elsewhere")
		testutil.WriteFile(t, filepath.Join(elsewhere, "ddeeff.item"), "root's secret", 0o600)
		testutil.WriteFile(t, filepath.Join(elsewhere, "x.pub"), "root's secret", 0o600)
		for _, n := range []string{"vault", "keys"} {
			if err := os.RemoveAll(filepath.Join(root, n)); err != nil {
				t.Fatal(err)
			}
			testutil.Symlink(t, elsewhere, filepath.Join(root, n))
		}
		l.systemInstall()
		for _, rel := range []string{"vault/ddeeff.item", "keys/x.pub"} {
			if _, err := os.Lstat(filepath.Join(l.state(), rel)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s was copied through a linked folder (%v)", rel, err)
			}
		}
		if ents, _ := os.ReadDir(filepath.Join(l.state(), "vault")); len(ents) != 0 {
			t.Errorf("the vault holds %d items", len(ents))
		}
		for _, n := range []string{"vault", "keys"} {
			if want := "  skipped " + filepath.Join(root, n) + ": not a folder\n"; !strings.Contains(l.out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, l.out)
			}
		}
	})
	t.Run("~/.nazar is a link", func(t *testing.T) {
		l := newLinuxInstall(t)
		root := l.oldInstall()
		real := filepath.Join(l.home, "real-nazar")
		if err := os.Rename(root, real); err != nil {
			t.Fatal(err)
		}
		testutil.Symlink(t, real, root)
		l.systemInstall()
		if strings.Contains(l.out.String(), "migrated") || len(l.probed) != 0 {
			t.Fatalf("migrated through a linked ~/.nazar:\n%s", l.out)
		}
		if _, err := os.Lstat(filepath.Join(l.state(), "vault")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a vault was made: %v", err)
		}
	})
}

// Only regular files of the user's are taken, of a bounded size and
// number, under the names nazar itself gives its files. A hard link to
// someone else's file has that someone's uid, so the owner check is what
// keeps it out.
func TestMigrationSkipsWhatIsNotTheUsersData(t *testing.T) {
	t.Run("files of another owner", func(t *testing.T) {
		// bob's uid is not the uid that owns the files of this home.
		l := newLinuxInstall(t)
		root := l.oldInstall()
		l.uid = os.Getuid() + 7
		l.setUser("bob", l.uid, l.home)
		l.systemInstall()
		if !strings.Contains(l.out.String(), "migrated 0 files from "+root+"\n") {
			t.Fatalf("output:\n%s", l.out)
		}
		for _, rel := range []string{"vault/" + itemKey, "vault/" + itemConfig, "config/config.yaml", "keys/github.pub", "keys/k8s-ca-prod.crt"} {
			if _, err := os.Lstat(filepath.Join(l.state(), rel)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s of another owner was copied (%v)", rel, err)
			}
			if want := fmt.Sprintf("  skipped %s: owned by uid %d, not yours\n", filepath.Join(root, rel), os.Getuid()); !strings.Contains(l.out.String(), want) {
				t.Errorf("output lacks %q:\n%s", want, l.out)
			}
		}
		// The migration still counts as done: marker and an empty vault.
		if _, err := os.Lstat(l.a.systemOf(l.uid).Migrated()); err != nil {
			t.Errorf("no marker: %v", err)
		}
	})
	t.Run("oversized, odd names, not files", func(t *testing.T) {
		l := newLinuxInstall(t)
		root := l.oldInstall()
		big := strings.Repeat("x", maxMigrateSize+1)
		testutil.WriteFile(t, filepath.Join(root, "vault", "b16b16.item"), big, 0o600)
		testutil.WriteFile(t, filepath.Join(root, "vault", "ffff.item"), strings.Repeat("y", maxMigrateSize), 0o600)
		testutil.WriteFile(t, filepath.Join(root, "keys", "big.pub"), big, 0o644)
		testutil.WriteFile(t, filepath.Join(root, "vault", "NOTHEX.item"), "x", 0o600)
		testutil.WriteFile(t, filepath.Join(root, "vault", ".6b6579.tmp-0011"), "x", 0o600)
		testutil.WriteFile(t, filepath.Join(root, "vault", "aa.item.bak"), "x", 0o600)
		testutil.WriteFile(t, filepath.Join(root, "keys", "id_ed25519"), "a private key that was never nazar's", 0o600)
		testutil.WriteFile(t, filepath.Join(root, "keys", ".hidden.pub"), "x", 0o644)
		if err := os.Mkdir(filepath.Join(root, "vault", "abcd.item"), 0o700); err != nil {
			t.Fatal(err)
		}
		// A FIFO named like an item: opening it must not block.
		if err := syscall.Mkfifo(filepath.Join(root, "vault", "f1f0.item"), 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); l.systemInstall() }()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatal("install hangs on a FIFO in the old vault")
		}
		for rel, why := range map[string]string{
			"vault/b16b16.item":      fmt.Sprintf("larger than %d bytes", maxMigrateSize),
			"keys/big.pub":           fmt.Sprintf("larger than %d bytes", maxMigrateSize),
			"vault/NOTHEX.item":      "not a file nazar migrates",
			"vault/.6b6579.tmp-0011": "not a file nazar migrates",
			"vault/aa.item.bak":      "not a file nazar migrates",
			"keys/id_ed25519":        "not a file nazar migrates",
			"keys/.hidden.pub":       "not a file nazar migrates",
			"vault/abcd.item":        "not a regular file",
			"vault/f1f0.item":        "not a regular file",
		} {
			if _, err := os.Lstat(filepath.Join(l.state(), rel)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s was copied (%v)", rel, err)
			}
			if want := "  skipped " + filepath.Join(root, rel) + ": " + why + "\n"; !strings.Contains(l.out.String(), want) {
				t.Errorf("output lacks %q", want)
			}
		}
		// A file of exactly the limit is taken.
		if fi, err := os.Lstat(filepath.Join(l.state(), "vault", "ffff.item")); err != nil || fi.Size() != maxMigrateSize {
			t.Errorf("an item of the largest size: %v %v", fi, err)
		}
	})
	t.Run("too many files", func(t *testing.T) {
		l := newLinuxInstall(t)
		root := l.oldInstall()
		for i := 0; i < maxMigrateFiles+20; i++ {
			testutil.WriteFile(t, filepath.Join(root, "vault", fmt.Sprintf("%08x.item", i)), "x", 0o600)
		}
		l.systemInstall()
		ents, _ := os.ReadDir(filepath.Join(l.state(), "vault"))
		// config.yaml and the two key files count too: the bound is on the
		// whole migration, not on one folder.
		if len(ents) == 0 || len(ents)+3 > maxMigrateFiles {
			t.Fatalf("%d items and 3 other files were copied, want at most %d in all", len(ents), maxMigrateFiles)
		}
		if !strings.Contains(l.out.String(), fmt.Sprintf("more than %d files", maxMigrateFiles)) {
			t.Fatalf("output does not say files were left:\n%.2000s", l.out)
		}
	})
}

// While the old agent still answers, nothing is installed: it would go on
// writing the vault that is being copied, and its user must stop it.
func TestMigrationRefusesWhileTheOldAgentAnswers(t *testing.T) {
	l := newLinuxInstall(t)
	root := l.oldInstall()
	l.oldAgent = true
	l.a.euid = func() int { return 0 }
	const want = "nazar: install --system: the old agent still runs for bob; stop the old agent first: systemctl --user disable --now nazar-agent.service\n"
	if code := l.run("install", "--system"); code != control.ExitError || l.errb.String() != want {
		t.Fatalf("exit %d\n%q\nwant\n%q", code, l.errb, want)
	}
	if want := []string{filepath.Join(root, "run", "control.sock")}; !slices.Equal(l.probed, want) {
		t.Fatalf("probed %q, want %q", l.probed, want)
	}
	l.systemWroteNothing()
	// Stopped: it goes through.
	l.oldAgent = false
	l.systemInstall()
	if !strings.Contains(l.out.String(), "migrated 5 files") {
		t.Fatalf("output:\n%s", l.out)
	}
}

// A home with the new layout, or with no ~/.nazar, has nothing to migrate.
func TestNoMigrationWithoutAnOldInstall(t *testing.T) {
	l := newLinuxInstall(t)
	l.systemInstall()
	l.asUser()
	l.mustRun(t, "install")
	// The agent has not made its vault yet, and ~/.nazar is the four links.
	l.systemInstall()
	if strings.Contains(l.out.String(), "migrated") || len(l.probed) != 0 {
		t.Fatalf("migrated a folder of links:\n%s", l.out)
	}
	for _, p := range []string{filepath.Join(l.state(), "vault"), l.a.systemOf(l.uid).Migrated()} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v", p, err)
		}
	}
}

// ---- sudo nazar uninstall --system ----
