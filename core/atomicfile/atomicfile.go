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

// Write replaces path with data and gives it mode, whatever the umask. The
// bytes go to a temporary file in the same folder, which is synced and
// renamed over path, so a symlink at path is replaced, never written
// through. The temporary file is .tmp-<16 random hex digits>, made with
// O_EXCL and O_NOFOLLOW: its name starts with a dot and does not grow with
// path's, so a long file name never passes NAME_MAX. The folder must exist.
// No temporary file is left behind on an error.
func Write(path string, data []byte, mode fs.FileMode) (err error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	name := filepath.Join(filepath.Dir(path), ".tmp-"+hex.EncodeToString(rnd[:]))
	tmp, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(name)
		}
	}()
	err = tmp.Chmod(mode)
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}
