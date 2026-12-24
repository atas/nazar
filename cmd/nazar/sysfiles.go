package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The file primitives of install --system: folders and files made through
// open folders, never through a link, with root's or the agent's owner.

// chownFile gives an open file or folder to uid and gid.
func chownFile(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }

// rooted is a system path under a.sysRoot ("" in production).
func (a *app) rooted(p string) string { return filepath.Join(a.sysRoot, p) }

// sysMkdirAll makes a root-owned folder and the missing ones above it,
// 0755 whatever root's umask is.
func (a *app) sysMkdirAll(dir string) error {
	fi, err := os.Lstat(dir)
	if err == nil {
		// A link is followed here: /usr/local/bin may be one on some
		// systems, and every folder on the way is root's.
		if fi.Mode()&fs.ModeSymlink != 0 {
			fi, err = os.Stat(dir)
		}
		if err == nil && !fi.IsDir() {
			return fmt.Errorf("%s is not a folder", dir)
		}
		return err
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if parent := filepath.Dir(dir); parent != dir {
		if err := a.sysMkdirAll(parent); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		return err
	}
	return os.Chmod(dir, 0o755)
}

// openDir opens a folder by path, never through a link at its last name.
func openDir(path string) (*os.File, error) { return openDirFD(unix.AT_FDCWD, path, path) }

// openDirAt opens the folder name in dir, never through a link.
func openDirAt(dir *os.File, name string) (*os.File, error) {
	return openDirFD(int(dir.Fd()), name, filepath.Join(dir.Name(), name))
}

// openDirFD opens the folder name, relative to the open folder dirFD, never
// through a link at its last name; path is its name in errors.
func openDirFD(dirFD int, name, path string) (*os.File, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// owner is the user and group install gives a file or folder; the zero
// value is root's.
type owner struct{ uid, gid int }

// subDir makes the folder name in dir when it is missing, opens it without
// following a link, and gives it the owner and the mode through the open
// folder. So a name someone swapped for a link is refused, never chowned
// through.
func (a *app) subDir(dir *os.File, name string, mode fs.FileMode, o owner) (*os.File, error) {
	if err := unix.Mkdirat(int(dir.Fd()), name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, &fs.PathError{Op: "mkdir", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	f, err := openDirAt(dir, name)
	if err != nil {
		return nil, err
	}
	// The owner first: a chown may clear the setgid bit.
	if err := a.chown(f, o.uid, o.gid); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// putFile writes the file name in dir: a new file under a temporary name,
// made with O_EXCL and O_NOFOLLOW, given its mode and owner through the
// open file, then renamed over name. A reader sees the old file or the
// new one, and a link at name is replaced, not written through.
func (a *app) putFile(dir *os.File, name string, data []byte, mode fs.FileMode, o owner) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := ".nazar-new-" + hex.EncodeToString(rnd[:])
	dfd := int(dir.Fd())
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return &fs.PathError{Op: "create", Path: filepath.Join(dir.Name(), tmp), Err: err}
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), tmp))
	fail := func(err error) error {
		f.Close()
		unix.Unlinkat(dfd, tmp, 0)
		return err
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := a.chown(f, o.uid, o.gid); err != nil {
		return fail(err)
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		unix.Unlinkat(dfd, tmp, 0)
		return err
	}
	if err := unix.Renameat(dfd, tmp, dfd, name); err != nil {
		unix.Unlinkat(dfd, tmp, 0)
		return &fs.PathError{Op: "rename", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	return nil
}

// putSysFile writes a root-owned file at a system path, making the folders
// above it.
func (a *app) putSysFile(path string, data []byte, mode fs.FileMode) error {
	if err := a.sysMkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return a.putFile(dir, filepath.Base(path), data, mode, owner{})
}

// openRootDir makes the root-owned folder at path (and the missing ones
// above it), opens it without following a link at its last name and gives
// it root and 0755 through the open folder.
func (a *app) openRootDir(path string) (*os.File, error) {
	if err := a.sysMkdirAll(path); err != nil {
		return nil, err
	}
	dir, err := openDir(path)
	if err != nil {
		return nil, err
	}
	if err = a.chown(dir, 0, 0); err == nil {
		err = dir.Chmod(0o755)
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}
