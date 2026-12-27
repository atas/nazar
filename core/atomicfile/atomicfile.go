// Package atomicfile replaces a file whole: a reader sees the old file or
// the new one, never a partial one.
package atomicfile

import (
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Create makes a new file in dir named prefix and 16 random hex digits,
// with O_EXCL and O_NOFOLLOW, so it is never an existing file or a link,
// and gives it mode, whatever the umask. The caller writes it and renames
// or links it into place.
func Create(dir, prefix string, mode fs.FileMode) (*os.File, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	name := filepath.Join(dir, prefix+hex.EncodeToString(rnd[:]))
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		os.Remove(name)
		return nil, err
	}
	return f, nil
}

// Write replaces path with data and gives it mode, whatever the umask. The
// bytes go to a temporary file in the same folder, which is synced and
// renamed over path, so a symlink at path is replaced, never written
// through. The temporary file is .tmp-<16 random hex digits> (Create): its
// name starts with a dot and does not grow with path's, so a long file name
// never passes NAME_MAX. The folder must exist. No temporary file is left
// behind on an error.
func Write(path string, data []byte, mode fs.FileMode) error {
	tmp, err := Create(filepath.Dir(path), ".tmp-", mode)
	if err != nil {
		return err
	}
	if err := Fill(tmp, data); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return nil
}

// Fill writes data to the new file f, syncs and closes it; on an error the
// file is removed.
func Fill(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// SyncDir asks the system to write the folder dir itself to disk, so a
// file just renamed into it or removed from it stays so after a crash. It
// is best effort: a folder that cannot be opened or synced is left as it
// is.
func SyncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}
