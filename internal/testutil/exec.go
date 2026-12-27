package testutil

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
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
	p, err := Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if !p.ExitedWithin(timeout) {
		cmd.Process.Kill()
		<-p.Exited
		t.Fatalf("%s %v hung: %s", cmd.Path, cmd.Args[1:], output())
	}
	code, err := ExitCode(p.Err())
	if err != nil {
		t.Fatal(err)
	}
	return code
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

// RepoRoot is the repository this package was compiled from.
func RepoRoot() string {
	_, here, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(here), "..", "..")
}

// BuildBinaries builds bins from the repository at repo into dir.
func BuildBinaries(repo, dir string, bins ...Binary) error {
	for _, b := range bins {
		args := []string{"build", "-o", filepath.Join(dir, b.Name)}
		if b.Tags != "" {
			args = append(args, "-tags", b.Tags)
		}
		cmd := exec.Command(GoTool(), append(args, b.Pkg)...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s: %v\n%s", b.Name, err, out)
		}
	}
	return nil
}

// GoTool is the go command: the one on PATH, or the one of the toolchain
// that built the test.
func GoTool() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return filepath.Join(runtime.GOROOT(), "bin", "go")
}

// SleepPath is the sleep program.
func SleepPath() string {
	p, err := exec.LookPath("sleep")
	if err != nil {
		return "/bin/sleep"
	}
	return p
}

// CopyFile copies from to to as an executable, with extra appended, and
// makes the folders above it as WriteFile does.
func CopyFile(t testing.TB, from, to string, extra ...byte) {
	t.Helper()
	data, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	WriteFile(t, to, string(append(data, extra...)), 0o755)
}

// WriteFile writes body to path with exactly mode, and makes the folders
// above it that are missing (0755).
func WriteFile(t testing.TB, path, body string, mode fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// WantFile fails the test, naming what, unless the file at path holds
// exactly want.
func WantFile(t testing.TB, path, want, what string) {
	t.Helper()
	if b, err := os.ReadFile(path); err != nil || string(b) != want {
		t.Fatalf("%s: %s holds %q (%v), want %q", what, path, b, err, want)
	}
}

// Script writes an executable shell script that does nothing to path.
func Script(t testing.TB, path string) {
	t.Helper()
	WriteFile(t, path, "#!/bin/sh\n", 0o755)
}

// Symlink makes path a link to target.
func Symlink(t testing.TB, target, path string) {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// FileSum is the SHA-256 of the file's bytes as they are now.
func FileSum(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(data)
	return h[:]
}
