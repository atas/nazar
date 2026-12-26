package launchagent

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"time"
)

// Grace is how long the launch path and the agent's own file must both be
// gone before the agent removes its LaunchAgent (an uninstall that did not
// run `nazar uninstall`). An upgrade has both gone for a moment only.
const Grace = 5 * time.Minute

// State is what a Watch found.
type State int

const (
	// Running: the launch path is this agent, or it can't be told yet (a
	// link that dangles in the middle of an upgrade): keep running.
	Running State = iota
	// Replaced: the launch path is another program now. The agent exits
	// with a status other than 0 and launchd starts that one.
	Replaced
	// Gone: the launch path and the agent's own file have been gone for
	// the grace period.
	Gone
)

// Watch compares the path launchd starts the agent by with the file the
// agent is running.
type Watch struct {
	// Grace is the grace period (Grace; tests shorten it).
	Grace time.Duration

	path  string      // what launchd starts: the agent's file, or a link to it
	exe   string      // the agent's own file, links resolved
	self  os.FileInfo // exe when the agent started
	now   func() time.Time
	since time.Time // when both were first seen gone; zero when they are not
}

// NewWatch watches path for the agent running exe (its own executable, with
// every link resolved).
func NewWatch(path, exe string) (*Watch, error) {
	self, err := os.Stat(exe)
	if err != nil {
		return nil, err
	}
	return &Watch{path: path, exe: exe, self: self, Grace: Grace, now: time.Now}, nil
}

// Check looks once.
func (w *Watch) Check() State {
	fi, err := os.Stat(w.path)
	if err == nil {
		w.since = time.Time{}
		if fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 && !w.same(fi) {
			return Replaced
		}
		return Running
	}
	if !errors.Is(err, fs.ErrNotExist) || !w.exeGone() {
		w.since = time.Time{}
		return Running
	}
	if w.since.IsZero() {
		w.since = w.now()
	}
	if w.now().Sub(w.since) >= w.Grace {
		return Gone
	}
	return Running
}

// exeGone reports whether the file the agent runs is no longer at its path.
func (w *Watch) exeGone() bool {
	fi, err := os.Stat(w.exe)
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	return !w.same(fi)
}

// same reports whether fi is the file the agent started from: the same
// file, not written since. A filesystem may give a new file the number of
// one just removed, and a build may write over a file in place.
func (w *Watch) same(fi os.FileInfo) bool {
	return os.SameFile(fi, w.self) && fi.Size() == w.self.Size() && fi.ModTime().Equal(w.self.ModTime())
}

// Run checks every interval until the state is not Running, and returns
// it; Running when ctx ends first.
func (w *Watch) Run(ctx context.Context, every time.Duration) State {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return Running
		case <-t.C:
			if s := w.Check(); s != Running {
				return s
			}
		}
	}
}
