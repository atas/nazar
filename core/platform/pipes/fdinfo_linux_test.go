//go:build linux

package pipes

// The check reads fdinfo, not the fd links (design 15.3): an agent that
// runs as another user with CAP_SYS_PTRACE can't list /proc/<pid>/fd.

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/conformance"
	"github.com/atas/nazar/core/platform/linux/procfs"
	"github.com/atas/nazar/internal/linuxtest/stdoutcase"
	"github.com/atas/nazar/internal/testutil"
	"golang.org/x/sys/unix"
)

// fdPath is the fd link of fd in pid. Only the tests read it, of their own
// children.
func fdPath(pid, fd int) string {
	return procfs.Path(pid, "fd/"+strconv.Itoa(fd))
}

func TestParseFDInfo(t *testing.T) {
	got, err := parseFDInfo([]byte("pos:\t0\nflags:\t02000001\nmnt_id:\t15\nino:\t4711\n"))
	if err != nil || got != (fdInfo{flags: 0o2000001, mnt: 15, ino: 4711}) {
		t.Fatalf("parseFDInfo = %+v, %v", got, err)
	}
	// Lines a file's own kind adds after the first three do not replace them.
	got, err = parseFDInfo([]byte("pos:\t0\nflags:\t0100000\nmnt_id:\t15\nino:\t4711\nino:\t9\nflags:\t1\n"))
	if err != nil || got != (fdInfo{flags: 0o100000, mnt: 15, ino: 4711}) {
		t.Fatalf("parseFDInfo with repeated lines = %+v, %v", got, err)
	}
	for name, data := range map[string]string{
		"no ino (before Linux 5.14)": "pos:\t0\nflags:\t02000001\nmnt_id:\t15\n",
		"no mnt_id":                  "pos:\t0\nflags:\t02000001\nino:\t4711\n",
		"no flags":                   "pos:\t0\nmnt_id:\t15\nino:\t4711\n",
		"empty":                      "",
		"ino not a number":           "flags:\t1\nmnt_id:\t15\nino:\tx\n",
		"flags not octal":            "flags:\t9\nmnt_id:\t15\nino:\t1\n",
	} {
		if got, err := parseFDInfo([]byte(data)); err == nil {
			t.Errorf("parseFDInfo(%s) = %+v, want an error", name, got)
		}
	}
	if _, err := parseFDInfo([]byte("flags:\t1\nmnt_id:\t15\n")); !errors.Is(err, errOldFDInfo) {
		t.Errorf("parseFDInfo without ino = %v, want errOldFDInfo", err)
	}
}

// A pipe is its inode on the pipe mount: the same inode number on another
// mount is no pipe.
func TestPipeTarget(t *testing.T) {
	if got := pipeTarget(fdInfo{mnt: 15, ino: 4711}, 15); got != "pipe:[4711]" {
		t.Errorf("pipeTarget on the pipe mount = %q", got)
	}
	if got := pipeTarget(fdInfo{mnt: 16, ino: 4711}, 15); got != "" {
		t.Errorf("pipeTarget on another mount = %q, want none", got)
	}
}

// What the check calls a pipe is what the kernel's fd link calls one.
func TestPipeMountNamesPipes(t *testing.T) {
	mnt, err := pipeMount()
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	for _, f := range []*os.File{r, w} {
		link, err := os.Readlink(fdPath(os.Getpid(), int(f.Fd())))
		if err != nil {
			t.Fatal(err)
		}
		if got, _, err := pipeAt(os.Getpid(), int(f.Fd()), mnt); err != nil || got != link {
			t.Errorf("pipeAt = %q, %v; the fd link says %q", got, err, link)
		}
	}
	file, err := os.Open("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if got, _, err := pipeAt(os.Getpid(), int(file.Fd()), mnt); err != nil || got != "" {
		t.Errorf("pipeAt of a file = %q, %v; want no pipe", got, err)
	}
}

// oldKernel makes every fdinfo file read as one from before Linux 5.14:
// without its ino line.
func oldKernel(t *testing.T) {
	t.Helper()
	real := readInfoFile
	readInfoFile = func(path string) ([]byte, error) {
		data, err := real(path)
		if err != nil {
			return nil, err
		}
		var out [][]byte
		for _, line := range bytes.Split(data, []byte("\n")) {
			if !bytes.HasPrefix(line, []byte("ino:")) {
				out = append(out, line)
			}
		}
		return bytes.Join(out, []byte("\n")), nil
	}
	forgetPipeMount()
	t.Cleanup(func() { readInfoFile = real; forgetPipeMount() })
}

func forgetPipeMount() {
	pipeMountMu.Lock()
	pipeMountOK = false
	pipeMountMu.Unlock()
}

// On a kernel whose fdinfo names no inode the check can't tell one pipe
// from another. It is an error, never yes and never a plain no.
func TestOldKernelFailsClosed(t *testing.T) {
	w, r := stdoutcase.Start(t, conformance.StdoutPiped)
	if ok, err := New().StdoutReadBy(w, r); !ok || err != nil {
		t.Fatalf("StdoutReadBy = %v, %v; want true before the seam", ok, err)
	}
	oldKernel(t)
	ok, err := New().StdoutReadBy(w, r)
	if ok || !errors.Is(err, errOldFDInfo) || errors.Is(err, platform.ErrNoProcess) {
		t.Fatalf("StdoutReadBy on an old kernel = %v, %v; want false and errOldFDInfo", ok, err)
	}
}

// The same when the pipe mount is known already and only the scan meets
// such a file.
func TestOldKernelFailsClosedInTheScan(t *testing.T) {
	w, r := stdoutcase.Start(t, conformance.StdoutPiped)
	if _, err := pipeMount(); err != nil {
		t.Fatal(err)
	}
	real := readInfoFile
	readInfoFile = func(path string) ([]byte, error) {
		data, err := real(path)
		if err == nil && strings.Contains(path, "/task/") {
			data = bytes.Replace(data, []byte("\nino:"), []byte("\nwas:"), 1)
		}
		return data, err
	}
	t.Cleanup(func() { readInfoFile = real })
	ok, err := New().StdoutReadBy(w, r)
	if ok || !errors.Is(err, errOldFDInfo) {
		t.Fatalf("StdoutReadBy with no ino line in the scan = %v, %v; want false and errOldFDInfo", ok, err)
	}
}

// A FIFO is no pipe to the reader alone: anyone who can open its name can
// read it. Its fd is not on the pipe mount, so the answer is a plain no.
func TestFIFOIsNoPipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	// Open both ends without blocking: the read end first.
	rfd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	r := os.NewFile(uintptr(rfd), path)
	t.Cleanup(func() { r.Close() })
	w, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sleep", "600")
	cmd.Stdout = w
	testutil.StartKilled(t, cmd)
	w.Close()
	if ok, err := New().StdoutReadBy(stdoutcase.Ref(t, cmd.Process.Pid), stdoutcase.Ref(t, os.Getpid())); ok || err != nil {
		t.Fatalf("StdoutReadBy with fd 1 a FIFO = %v, %v; want false and no error", ok, err)
	}
}

// The check never reads /proc/<pid>/fd, which CAP_SYS_PTRACE does not
// open. The kernel's own refusal needs two uids, which no test here has, so
// this holds the source to it.
func TestNoFDLinkIsRead(t *testing.T) {
	src, err := os.ReadFile("pipes_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`"fd/"`, `"fd")`, "Readlink"} {
		if bytes.Contains(src, []byte(bad)) {
			t.Errorf("pipes_linux.go reads the fd links (%s)", bad)
		}
	}
}
