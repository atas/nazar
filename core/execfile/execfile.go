// Package execfile says whether a path names a program that can be run.
package execfile

import "os"

// IsExecutable reports whether path is a regular file, through any link,
// with an execute bit.
func IsExecutable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0
}
