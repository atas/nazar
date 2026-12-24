// Package peertrust is how the nazar CLI, nazar-agent and the session
// helper recognize each other on Linux, where no code signature names a
// program. `sudo nazar install --system` writes a record, install.json in
// /usr/lib/nazar: the SHA-256 of both programs and the uid of the nazar
// system user the agent runs as (design 15.3).
//
// The agent accepts a control connection only from a process of the user it
// serves whose running image hashes to the record's CLI (CLIVerifier,
// peer_linux.go), and a session helper only from one that hashes to the
// record's agent (HelperVerifier). It can read those images because it
// holds CAP_SYS_PTRACE.
//
// The CLI and the helper send nothing until the process listening on the
// socket runs as the record's nazar user (CheckAgent), and the CLI's own
// image hashes to the record's CLI (CheckSelf). They can't hash the agent's
// image: the kernel lets no user read /proc/<pid>/exe of another user's
// process. The uid is what they trust. Only root can start a process as
// the nazar user, and a process of that user can read the vault whatever
// file it runs.
//
// The record is read on every check, so a new install applies at once. It
// must be a regular file of root's, in a folder of root's, neither writable
// by anyone else. A program running as the user can then no longer write
// it, which it could while it was in ~/.nazar.
package peertrust

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/atas/nazar/core/layout"
)

// Binary is one recorded program: where it was at install and what it
// hashed to. Only the hash is checked; the path is for `nazar status` and
// people reading the file.
type Binary struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Record is what the system install writes: the CLI and the agent it
// installed, and the uid of the nazar user the agent runs as.
type Record struct {
	CLI      Binary `json:"cli"`
	Agent    Binary `json:"agent"`
	AgentUID int    `json:"agentUID"`
}

// Dir is the folder that holds the record and the uid that must own both.
// System is the real one. Tests name a folder and a uid of their own.
type Dir struct {
	Path  string
	Owner int
}

// System is /usr/lib/nazar, owned by root.
func System() Dir { return Dir{Path: layout.SystemLib} }

// ErrNotInstalled: there is no record, so neither side can trust the other.
var ErrNotInstalled = errors.New("nazar is not installed for this machine: its install record is missing")

// fileName is the record's name in its folder.
const fileName = "install.json"

// File is the record's path in dir.
func File(dir string) string { return filepath.Join(dir, fileName) }

// ownedBy reports why fi is not owner's alone to write, or "".
func ownedBy(fi fs.FileInfo, owner int) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "has no owner to check"
	}
	if int(st.Uid) != owner {
		return fmt.Sprintf("is owned by uid %d, not %d", st.Uid, owner)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Sprintf("is writable by others (mode %04o)", fi.Mode().Perm())
	}
	return ""
}

// Read returns the record, ErrNotInstalled when there is none, and an
// error naming the file when it cannot be trusted or read: the folder or
// the file is a link, is not d.Owner's, or is writable by group or others,
// or the file does not hold two SHA-256 hashes and a uid.
func Read(d Dir) (Record, error) {
	path := File(d.Path)
	di, err := os.Lstat(d.Path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return Record{}, ErrNotInstalled
		}
		return Record{}, fmt.Errorf("peertrust: %s: %w", d.Path, err)
	}
	if !di.IsDir() {
		return Record{}, fmt.Errorf("peertrust: %s is not a folder", d.Path)
	}
	if why := ownedBy(di, d.Owner); why != "" {
		return Record{}, fmt.Errorf("peertrust: %s %s", d.Path, why)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return Record{}, ErrNotInstalled
		}
		return Record{}, fmt.Errorf("peertrust: %s: %w", path, err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return Record{}, fmt.Errorf("peertrust: %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return Record{}, fmt.Errorf("peertrust: %s is not a regular file", path)
	}
	if why := ownedBy(fi, d.Owner); why != "" {
		return Record{}, fmt.Errorf("peertrust: %s %s", path, why)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxRecord+1))
	if err != nil {
		return Record{}, fmt.Errorf("peertrust: %s: %w", path, err)
	}
	if len(data) > maxRecord {
		return Record{}, fmt.Errorf("peertrust: %s is larger than %d bytes", path, maxRecord)
	}
	var r Record
	if err := json.Unmarshal(data, &r); err != nil {
		return Record{}, fmt.Errorf("peertrust: %s: %v", path, err)
	}
	for _, b := range []struct{ what, hash string }{{"cli", r.CLI.SHA256}, {"agent", r.Agent.SHA256}} {
		if !validHash(b.hash) {
			return Record{}, fmt.Errorf("peertrust: %s: %s.sha256 is not a SHA-256 hash", path, b.what)
		}
	}
	if r.AgentUID < 0 {
		return Record{}, fmt.Errorf("peertrust: %s: agentUID %d is not a uid", path, r.AgentUID)
	}
	return r, nil
}

// maxRecord bounds the file: two paths, two hashes and a uid fit in far less.
const maxRecord = 64 << 10

// validHash: 64 lower-case hex digits, what HashFile gives.
func validHash(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Write replaces the record in dir atomically: the file is written 0644
// next to the record and renamed over it, so a reader sees the old record
// or the new one and never a part. dir must exist. Both hashes must be
// ones HashFile could have given, and the uid must not be negative.
func Write(dir string, r Record) error {
	for _, b := range []struct{ what, hash string }{{"cli", r.CLI.SHA256}, {"agent", r.Agent.SHA256}} {
		if !validHash(b.hash) {
			return fmt.Errorf("peertrust: %s.sha256 %q is not a SHA-256 hash", b.what, b.hash)
		}
	}
	if r.AgentUID < 0 {
		return fmt.Errorf("peertrust: agentUID %d is not a uid", r.AgentUID)
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("peertrust: %w", err)
	}
	data = append(data, '\n')
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("peertrust: %w", err)
	}
	tmp := filepath.Join(dir, "."+fileName+".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return fmt.Errorf("peertrust: %w", err)
	}
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("peertrust: %w", err)
	}
	// The mode is set, not left to the umask: every user reads the record.
	if err := f.Chmod(0o644); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("peertrust: %w", err)
	}
	if err := os.Rename(tmp, File(dir)); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("peertrust: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// HashFile is the SHA-256 of the regular file at path, as lower-case hex:
// what the record holds and what a running image is compared with.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("peertrust: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("peertrust: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("peertrust: %s is not a regular file", path)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("peertrust: %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
