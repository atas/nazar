//go:build linux

// Package swtpm starts a software TPM 2.0 for one test, so no test ever
// opens /dev/tpm0 or /dev/tpmrm0. The swtpm program is in the Linux test
// image (test/linux). Test-only code; nothing in it ships.
package swtpm

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// startTimeout bounds how long swtpm may take to listen.
const startTimeout = 10 * time.Second

// Start runs its own swtpm with its state in t.TempDir() and returns the
// path of its TPM command socket (raw TPM 2.0 commands; TPM2_Startup is
// done). It is stopped at cleanup. Each call is a fresh TPM.
func Start(t testing.TB) (socket string) {
	t.Helper()
	return start(t, t.TempDir(), "")
}

// StartShared is Start for a TPM that a process of another user opens: the
// end-to-end test's agent runs as the nazar user (design 15.9). The socket
// is in a folder of its own under /tmp that others can enter, and anyone
// may connect to it. The state stays in a folder only the test reads. In
// the test image only: there the TPM holds test keys and nothing else.
func StartShared(t testing.TB) (socket string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "nztpm")
	if err != nil {
		t.Fatalf("swtpm: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o711); err != nil {
		t.Fatalf("swtpm: %v", err)
	}
	return start(t, dir, ",mode=0666")
}

func start(t testing.TB, sockDir, sockOpts string) (socket string) {
	t.Helper()
	dir := t.TempDir()
	socket = filepath.Join(sockDir, "tpm.sock")
	ctrl := filepath.Join(dir, "ctrl.sock")
	cmd := exec.Command("swtpm", "socket", "--tpm2",
		"--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+socket+sockOpts,
		"--ctrl", "type=unixio,path="+ctrl,
		"--flags", "not-need-init,startup-clear")
	// Read only once Wait has returned: exec copies into it until then.
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	// Its own process group, so a terminal's signals reach the test, not it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("swtpm: %v", err)
	}
	exited := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(exited) }()
	stop := func() {
		select {
		case <-exited:
			return
		default:
		}
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			cmd.Process.Kill()
			<-exited
		}
	}
	t.Cleanup(stop)

	deadline := time.Now().Add(startTimeout)
	for {
		select {
		case <-exited:
			t.Fatalf("swtpm exited before it listened (%v): %s", waitErr, out.String())
		default:
		}
		if c, err := net.Dial("unix", socket); err == nil {
			c.Close()
			return socket
		}
		if time.Now().After(deadline) {
			stop()
			t.Fatalf("swtpm did not listen on %s within %v: %s", socket, startTimeout, out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}
