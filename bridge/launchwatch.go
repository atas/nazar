package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/atas/nazar/core/launchagent"
)

// restartStatus is the exit status of an agent that leaves so that launchd
// starts the program its launch path names now. Any status but 0 does it
// (the LaunchAgent's KeepAlive, SuccessfulExit false).
const restartStatus = 75

// launchWatch is what the watch on the launch path needs of the process. arg0 is argv[0]: the
// path launchd started the agent by, which main.swift keeps when it runs
// the agent again by its real path. label is the LaunchAgent label, which
// launchd gives every job as XPC_SERVICE_NAME.
type launchWatch struct {
	every, grace time.Duration
	arg0, label  func() string
	exe          func() (string, error)
	exit         func(code int)
	launchctl    func(args ...string) error
}

// launchSeams is the running agent's launchWatch; tests replace it.
var launchSeams = launchWatch{
	every: 3 * time.Second,
	grace: launchagent.Grace,
	arg0:  func() string { return os.Args[0] },
	label: func() string { return os.Getenv("XPC_SERVICE_NAME") },
	exe:   os.Executable,
	exit:  os.Exit,
	launchctl: func(args ...string) error {
		return exec.Command("/bin/launchctl", args...).Run()
	},
}

// open is the watch on the path launchd started this agent by (a link a
// package manager moves on an upgrade, or the agent's own file), and that
// path; nil when the agent can't tell its own file. It looks at the
// agent's file now, so start calls it before anything else can change it.
func (l launchWatch) open() (*launchagent.Watch, string) {
	exe, err := l.exe()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		logger.Printf("not watching for an upgrade: %v", err)
		return nil, ""
	}
	path := l.arg0()
	if !filepath.IsAbs(path) {
		path = exe
	}
	w, err := launchagent.NewWatch(path, exe)
	if err != nil {
		logger.Printf("not watching for an upgrade: %v", err)
		return nil, ""
	}
	w.Grace = l.grace
	return w, path
}

// follow keeps the agent in step with path until ctx ends. When path
// names another program, the agent stops the core and exits with
// restartStatus, and launchd starts the new one. When path and the
// agent's own file have been gone for the grace period (an uninstall that
// did not run `nazar uninstall`), the agent removes its own LaunchAgent
// and leaves for good.
func (l launchWatch) follow(ctx context.Context, home string, w *launchagent.Watch, path string) {
	switch w.Run(ctx, l.every) {
	case launchagent.Replaced:
		logger.Printf("%s is another program now (an upgrade); leaving so that launchd starts it", path)
		stop()
		l.exit(restartStatus)
	case launchagent.Gone:
		err := launchagent.Remove(home, l.label(), path, os.Getuid(), l.launchctl)
		if errors.Is(err, launchagent.ErrNotOurs) {
			logger.Printf("%s is gone, and no LaunchAgent of this agent starts it; still running", path)
			return
		}
		// The bootout ends this process (SIGTERM); if it did not, leave
		// anyway: with status 0 launchd does not start the agent again.
		logger.Printf("%s is gone (uninstalled); removed the LaunchAgent and leaving (launchctl: %v)", path, err)
		stop()
		l.exit(0)
	}
}
