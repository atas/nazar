package testutil

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"os/user"
	"path/filepath"
	"testing"
	"time"
)

// RunCmd runs cmd and returns what it wrote to stdout and to stderr and its
// exit code. A command still running after timeout is killed and fails the
// test, as does one that could not be run.
func RunCmd(t testing.TB, cmd *exec.Cmd, timeout time.Duration) (stdout, stderr string, code int) {
	t.Helper()
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	code = run(t, cmd, timeout, func() string { return out.String() + errb.String() })
	return out.String(), errb.String(), code
}

// RunCombined is RunCmd with stdout and stderr as one stream, in the order
// written.
func RunCombined(t testing.TB, cmd *exec.Cmd, timeout time.Duration) (out string, code int) {
	t.Helper()
	var b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &b, &b
	code = run(t, cmd, timeout, b.String)
	return b.String(), code
}

func run(t testing.TB, cmd *exec.Cmd, timeout time.Duration, output func() string) int {
	t.Helper()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	select {
	case err = <-done:
	case <-time.After(timeout):
		cmd.Process.Kill()
		<-done
		t.Fatalf("%s %v hung: %s", cmd.Path, cmd.Args[1:], output())
	}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return ee.ExitCode()
	case err != nil:
		t.Fatal(err)
	}
	return 0
}

// CurrentUser is the name of the user the test runs as.
func CurrentUser(t testing.TB) string {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return u.Username
}

// Binary is one program BuildBinaries builds: its file name, its package
// (./cmd/nazar) and its build tags, if any.
type Binary struct {
	Name, Pkg, Tags string
}

// BuildBinaries builds bins from the repository at repo into dir.
func BuildBinaries(repo, dir string, bins ...Binary) error {
	for _, b := range bins {
		args := []string{"build", "-o", filepath.Join(dir, b.Name)}
		if b.Tags != "" {
			args = append(args, "-tags", b.Tags)
		}
		cmd := exec.Command("go", append(args, b.Pkg)...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s: %v\n%s", b.Name, err, out)
		}
	}
	return nil
}
