package testutil

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"time"
)

// Proc is a program started for a test and reaped on a goroutine.
type Proc struct {
	Cmd *exec.Cmd
	// Exited closes when the program has exited and been reaped.
	Exited chan struct{}
	// Stdin is the write end of the program's stdin, when the starter took
	// it (cmd.StdinPipe) and put it here.
	Stdin io.Closer
	err   error
}

// Start starts cmd.
func Start(cmd *exec.Cmd) (*Proc, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &Proc{Cmd: cmd, Exited: make(chan struct{})}
	go func() { p.err = cmd.Wait(); close(p.Exited) }()
	return p, nil
}

// Err is what Wait returned. Call it only once Exited has closed.
func (p *Proc) Err() error { return p.err }

// Gone reports whether the program has exited.
func (p *Proc) Gone() bool {
	select {
	case <-p.Exited:
		return true
	default:
		return false
	}
}

// ExitedWithin waits up to d for the program to exit, and says whether it
// has.
func (p *Proc) ExitedWithin(d time.Duration) bool {
	select {
	case <-p.Exited:
		return true
	case <-time.After(d):
		return false
	}
}

// Stop ends the program: sig asks it to, and it is killed when it is still
// there after grace. It returns once the program is gone. A program that
// has exited already is sent nothing.
func (p *Proc) Stop(sig os.Signal, grace time.Duration) {
	if p.Gone() {
		return
	}
	p.Cmd.Process.Signal(sig)
	if !p.ExitedWithin(grace) {
		p.Cmd.Process.Kill()
		<-p.Exited
	}
}

// ExitCode is the exit code of a program whose Wait (or Run) returned err:
// 0 for nil and the code of an *exec.ExitError. Any other error is returned.
func ExitCode(err error) (int, error) {
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return ee.ExitCode(), nil
	case err != nil:
		return 0, err
	}
	return 0, nil
}
