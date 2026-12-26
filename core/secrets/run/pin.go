package run

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// mountedBy is who mounted the volume f is on: its statfs, read as the
// platform's mountOwner reads it (0 is the system). A variable: the tests'
// seam.
var mountedBy = func(f *os.File) (uint32, error) {
	c, err := f.SyscallConn()
	if err != nil {
		return 0, err
	}
	var st unix.Statfs_t
	var serr error
	if err := c.Control(func(fd uintptr) { serr = unix.Fstatfs(int(fd), &st) }); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	return mountOwner(&st), nil
}

// errNotRegular is openRegular's error for a symlink, a folder, a FIFO or
// a device.
var errNotRegular = errors.New("not a regular file")

// openRegular opens path without following a final symlink and without
// blocking (never a FIFO that would block the agent), and requires a
// regular file (6.3.7, "Reading attacker-writable files safely").
func openRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, nil, errNotRegular
	}
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = errNotRegular
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// pin opens path, a realpath, as openRegular does; lstat first, so no
// device node is ever opened. With hash it reads at most MaxPinnedFileSize and records the
// SHA-256 (scripts and file elements); without, only the identity (the
// image, pinned by its code identity). It returns the file's first bytes,
// for the shebang.
func pin(path string, hash bool) (File, []byte, error) {
	if fi, err := os.Lstat(path); err != nil {
		return File{}, nil, refuseFile(path, err)
	} else if !fi.Mode().IsRegular() {
		return File{}, nil, refuse("%s is not a regular file", show(path))
	}
	f, fi, err := openRegular(path)
	if errors.Is(err, errNotRegular) {
		return File{}, nil, refuse("%s is not a regular file", show(path))
	}
	if err != nil {
		return File{}, nil, refuseFile(path, err)
	}
	defer f.Close()
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return File{}, nil, refuse("%s is not a regular file", show(path))
	}
	if err := onSystemVolume(f, path); err != nil {
		return File{}, nil, err
	}
	if hash && fi.Size() > MaxPinnedFileSize {
		return File{}, nil, refuse("%s is larger than %d MiB, more than nazar reads to pin a file", show(path), MaxPinnedFileSize>>20)
	}
	head := make([]byte, maxShebang+1)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	out := fileOf(path, fi, st)
	if hash {
		h := sha256.New()
		h.Write(head)
		rest, err := io.Copy(h, io.LimitReader(f, MaxPinnedFileSize))
		if err != nil {
			return File{}, nil, refuseFile(path, err)
		}
		if int64(n)+rest != fi.Size() {
			return File{}, nil, refuse("%s changed while nazar read it", show(path))
		}
		out.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	return out, head, nil
}

// fileOf is the pin of the open file or folder path: its identity, size
// and times.
func fileOf(path string, fi os.FileInfo, st *syscall.Stat_t) File {
	return File{Path: path, Dir: fi.IsDir(), Dev: uint64(st.Dev), Ino: st.Ino, Size: fi.Size(), MtimeNs: fi.ModTime().UnixNano(), CtimeNs: ctimeNs(st)}
}

// Pin pins the regular file path, a realpath, with its SHA-256.
func Pin(path string) (File, error) {
	f, _, err := pin(path, true)
	return f, err
}

// PinDir pins the folder path, a realpath, by its identity, and requires it
// to hold exactly names (CPython imports a package, an extension
// or cached bytecode found beside its loader before the loader, and any
// module there shadows one the loader imports). An entry added, removed or
// renamed in it, even one put back, and the folder moved aside and back,
// change its mtime or ctime, which Repin then sees.
func PinDir(path string, names ...string) (File, error) { return pinDir(path, names, true) }

func pinDir(path string, names []string, list bool) (File, error) {
	d, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return File{}, refuseFile(path, err)
	}
	defer d.Close()
	if err := onSystemVolume(d, path); err != nil {
		return File{}, err
	}
	id := func() (File, error) {
		fi, err := d.Stat()
		if err != nil {
			return File{}, refuseFile(path, err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || !fi.IsDir() {
			return File{}, refuse("%s is not a folder", show(path))
		}
		return fileOf(path, fi, st), nil
	}
	before, err := id()
	if err != nil || !list {
		return before, err
	}
	got, err := d.Readdirnames(-1)
	if err != nil {
		return File{}, refuseFile(path, err)
	}
	if after, err := id(); err != nil || after != before {
		return File{}, refuse("%s changed while nazar read it", show(path))
	}
	slices.Sort(got)
	if want := slices.Sorted(slices.Values(names)); !slices.Equal(got, want) {
		return File{}, refuse("%s must hold only %s", show(path), strings.Join(want, ", "))
	}
	return before, nil
}

// onSystemVolume refuses a file or folder on a volume a process of this
// user mounted (secrets design 6.3, D12): mounted over a folder, it hides
// what the folder holds without changing it, and a share's server can give
// nazar and the interpreter different bytes. Pin, PinDir, PinAbove and
// Repin all apply
// it, so it holds at the request, at the exec and right before the write.
func onSystemVolume(f *os.File, path string) error {
	uid, err := mountedBy(f)
	switch {
	case err != nil:
		return refuse("%s: its volume can't be read", show(path))
	case uid != 0:
		return refuse("%s is on a volume you mounted", show(path))
	}
	return nil
}

// PinAbove pins, by identity, every folder above path, a realpath, that a
// process of this user can move aside and back: one whose parent it can
// write, or owns and so can make writable. Moving a folder changes its own
// ctime, not that of anything in it, so the pins of a folder and its file
// alone still match a tree put back after a swap above them.
// The user is r.UID's.
func (r *Resolver) PinAbove(path string) ([]File, error) {
	var out []File
	for d := filepath.Dir(path); d != filepath.Dir(d); d = filepath.Dir(d) {
		if !r.movable(d) {
			continue
		}
		f, err := pinDir(d, nil, false)
		if err != nil {
			return nil, r.worded(err)
		}
		out = append(out, f)
	}
	return out, nil
}

// movable reports whether a process of the user can rename dir: its
// parent is writable, or the user's own. Unknown is movable.
//
// For this process's own user access(2) answers, ACLs and groups included.
// For another user (Resolver.UID) only the parent's owner and mode can be
// read, so the answer leans to movable: it is not only when the parent is
// someone else's and neither its group nor others can write it.
// A POSIX ACL needs no reading of its own on Linux: a named user or group
// writes only through the ACL's mask, and the kernel keeps the mask in the
// mode's group bits (acl(5)), so the group bit answers for every named
// entry (TestNamedACLWriteShowsInTheMode).
func (r *Resolver) movable(dir string) bool {
	parent := filepath.Dir(dir)
	var st unix.Stat_t
	if r.foreign() {
		return unix.Stat(parent, &st) != nil || movableBy(r.UID, st.Uid, uint32(st.Mode))
	}
	if unix.Access(parent, unix.W_OK) == nil {
		return true
	}
	return unix.Stat(parent, &st) != nil || int(st.Uid) == os.Geteuid()
}

// movableBy is movable's rule for a user this process is not, from the
// parent folder's owner and mode.
func movableBy(uid int, owner, mode uint32) bool {
	return int(owner) == uid || mode&0o022 != 0
}

// Repin pins f.Path again, re-resolving it (a symlink put in its place, or
// above it, is a change), and reports whether it is still the same file
// with the same bytes, or the same folder by its identity: nil, or a
// refusal naming it.
func Repin(f File) error {
	if p, err := filepath.EvalSymlinks(f.Path); err != nil || p != f.Path {
		return refuse("%s changed", show(filepath.Base(f.Path)))
	}
	var now File
	var err error
	if f.Dir {
		now, err = pinDir(f.Path, nil, false)
	} else {
		now, _, err = pin(f.Path, f.SHA256 != "")
	}
	if err != nil || now != f {
		return refuse("%s changed", show(filepath.Base(f.Path)))
	}
	return nil
}
