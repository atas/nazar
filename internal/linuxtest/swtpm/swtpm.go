//go:build linux

// Package swtpm starts a software TPM 2.0 for one test, so no test ever
// opens /dev/tpm0 or /dev/tpmrm0. The swtpm program is in the Linux test
// image (test/linux). Test-only code; nothing in it ships.
package swtpm

import (
	"bytes"
	"net"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/atas/nazar/internal/linuxtest/daemon"
	"github.com/atas/nazar/internal/testutil"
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
	return start(t, daemon.SharedDir(t), ",mode=0666")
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
	p := daemon.Start(t, cmd)

	if !testutil.Poll(startTimeout, 20*time.Millisecond, func() bool {
		select {
		case <-p.Exited:
			t.Fatalf("swtpm exited before it listened (%v): %s", p.Err(), out.String())
		default:
		}
		c, err := net.Dial("unix", socket)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}) {
		daemon.Stop(p)
		t.Fatalf("swtpm did not listen on %s within %v: %s", socket, startTimeout, out.String())
	}
	return socket
}
