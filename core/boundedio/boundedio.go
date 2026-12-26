// Package boundedio reads at most a given number of bytes, and says so
// when there were more: nazar never reads a file or a reply of unbounded
// size into memory.
package boundedio

import (
	"errors"
	"io"
	"os"
)

// ErrTooLarge: there were more than max bytes to read.
var ErrTooLarge = errors.New("larger than the limit")

// ErrNotRegular: the path names a folder, a FIFO, a device or a socket.
var ErrNotRegular = errors.New("not a regular file")

// ReadAll reads r to its end, at most max bytes of it. With more to read
// it returns ErrTooLarge and no data.
func ReadAll(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, ErrTooLarge
	}
	return data, nil
}

// ReadRegular reads the regular file at path (links are followed), at most
// max bytes of it. Anything else is refused with ErrNotRegular before it
// is opened: a FIFO or a device could hang the reader or take what is
// typed at a terminal.
func ReadRegular(path string, max int64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadAll(f, max)
}
