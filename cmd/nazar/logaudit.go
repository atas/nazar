package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/atas/nazar/core/audit"
)

// The audit-file half of `nazar log`: what Linux reads where macOS runs
// /usr/bin/log.

// auditPoll is how often `nazar log --follow` looks at the audit file on Linux.
const auditPoll = 250 * time.Millisecond

// readAuditFrom reads path from offset on and returns it with the file it
// read. O_NONBLOCK keeps a FIFO left at the path from hanging the command: it
// opens at once and is refused as not a regular file.
func readAuditFrom(path string, offset int64) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	if offset >= fi.Size() {
		return nil, fi, nil
	}
	data, err := io.ReadAll(io.NewSectionReader(f, offset, fi.Size()-offset))
	return data, fi, err
}

// readAudit is one read of an audit file; a missing file is no data and a nil
// FileInfo.
func (a *app) readAudit(path string, offset int64) ([]byte, os.FileInfo, error) {
	read := a.readAuditFile
	if read == nil {
		read = readAuditFrom
	}
	data, fi, err := read(path, offset)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	return data, fi, err
}

// wholeLines is how many bytes of data end in its last newline: a last line
// with no newline is still being written.
func wholeLines(data []byte) int {
	return bytes.LastIndexByte(data, '\n') + 1
}

// auditEntries gives entry each whole line of data that is an audit line, as
// long as keep agrees with its time. Nothing says who wrote a line (the audit
// file has no image or sender to check, as the macOS log has).
func auditEntries(data []byte, keep func(time.Time) bool, entry logEntryFunc) {
	for line := range strings.SplitSeq(string(data[:wholeLines(data)]), "\n") {
		t, message, err := audit.ParseFileLine(line)
		if err != nil || !keep(t) {
			continue
		}
		entry(message, t, t.Local().Format(logStamp))
	}
}

// readAuditLog gives entry the lines newer than since, older file first. The
// newer file is read first: a rotation between the reads then shows as the
// same file twice, and the newer file is read again.
func (a *app) readAuditLog(path string, since time.Time, entry logEntryFunc) error {
	newer, newerFile, err := a.readAudit(path, 0)
	if err != nil {
		return err
	}
	older, olderFile, err := a.readAudit(path+".1", 0)
	if err != nil {
		return err
	}
	if newerFile != nil && olderFile != nil && os.SameFile(newerFile, olderFile) {
		if newer, _, err = a.readAudit(path, 0); err != nil {
			return err
		}
	}
	keep := func(t time.Time) bool { return t.After(since) }
	auditEntries(older, keep, entry)
	auditEntries(newer, keep, entry)
	return nil
}

// followAuditFile gives entry each line added to the file from now on, until
// ctx ends, as `log stream` does on macOS.
func (a *app) followAuditFile(ctx context.Context, path string, entry logEntryFunc) error {
	_, cur, err := a.readAudit(path, math.MaxInt64)
	if err != nil {
		return err
	}
	t := auditTail{a: a, path: path, cur: cur}
	if cur != nil {
		t.off = cur.Size()
	}
	tick := time.NewTicker(auditPoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		if err := t.poll(entry); err != nil {
			return err
		}
	}
}

// auditTail follows the audit file at path: cur is the file last read
// there (nil: none) and off how far into it the lines were given.
type auditTail struct {
	a    *app
	path string
	cur  os.FileInfo
	off  int64
}

// poll gives entry the whole lines added since the last poll. A rotation
// since then shows as another file at path; what the old file got before it
// is then read from .1. Two rotations within one poll lose the file between
// them.
func (t *auditTail) poll(entry logEntryFunc) error {
	always := func(time.Time) bool { return true }
	data, fi, err := t.a.readAudit(t.path, t.off)
	if err != nil {
		return err
	}
	rotated := t.cur != nil && (fi == nil || !os.SameFile(t.cur, fi))
	if rotated {
		rest, old, err := t.a.readAudit(t.path+".1", t.off)
		if err != nil {
			return err
		}
		if old != nil && os.SameFile(t.cur, old) {
			auditEntries(rest, always, entry)
		}
	}
	if rotated || fi != nil && fi.Size() < t.off { // another file, or this one cut short in place
		t.off = 0
		if data, fi, err = t.a.readAudit(t.path, 0); err != nil {
			return err
		}
	}
	t.cur = fi
	auditEntries(data, always, entry)
	t.off += int64(wholeLines(data))
	return nil
}
