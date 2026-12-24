package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/boundedio"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/layout"
)

// The move of an old ~/.nazar into the state folder, which install --system
// does (design 15.7).

// A migration takes at most maxMigrateFiles files of at most
// maxMigrateSize bytes each from the old ~/.nazar.
const (
	maxMigrateFiles = 4096
	maxMigrateSize  = 1 << 20
)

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
	data, err := boundedio.ReadAll(f, maxMigrateSize)
	if errors.Is(err, boundedio.ErrTooLarge) {
		return nil, tooLarge
	}
	return data, err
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
