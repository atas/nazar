package testutil

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// SSHD is a user-level /usr/sbin/sshd on 127.0.0.1 that trusts one key.
type SSHD struct {
	Port    int
	HostPub string // the host public key file
	Cmd     *exec.Cmd
}

// StartSSHD starts an sshd that keeps its files in dir (made here) and
// trusts the key in pubFile, waits until it listens, and writes its host
// key to knownHosts as the only entry. It is killed at cleanup.
// agentForwarding is sshd's AllowAgentForwarding.
func StartSSHD(t testing.TB, dir, pubFile, knownHosts string, agentForwarding bool) *SSHD {
	t.Helper()
	write := func(name string, body []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hostKey := filepath.Join(dir, "host_ed25519")
	if out, err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	pub, err := os.ReadFile(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	authorized := write("authorized_keys", pub)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
		port, hostKey, authorized, filepath.Join(dir, "sshd.pid"))
	if agentForwarding {
		cfg += "AllowAgentForwarding yes\n"
	}
	cfg += "PerSourcePenalties no\nMaxStartups 100\n"
	conf := write("sshd_config", []byte(cfg))
	// PerSourcePenalties (OpenSSH 9.8 and later) keeps sshd from refusing
	// the tests' many quick logins. An older sshd (Debian bookworm's 9.2,
	// in the Linux test image) has no penalties and rejects the option as
	// unknown, so there it goes.
	if out, err := exec.Command("/usr/sbin/sshd", "-t", "-f", conf).CombinedOutput(); err != nil &&
		bytes.Contains(out, []byte("Bad configuration option: PerSourcePenalties")) {
		write("sshd_config", []byte(strings.Replace(cfg, "PerSourcePenalties no\n", "", 1)))
	}
	s := &SSHD{Port: port, HostPub: hostKey + ".pub", Cmd: exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", conf)}
	logPath := filepath.Join(dir, "sshd.log")
	logf, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	s.Cmd.Stdout, s.Cmd.Stderr = logf, logf
	if err := s.Cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Cmd.Process.Kill()
		s.Cmd.Wait()
		logf.Close()
		if t.Failed() {
			b, _ := os.ReadFile(logPath)
			t.Logf("sshd log:\n%s", b)
		}
	})
	WaitFor(t, 30*time.Second, "sshd", func() bool {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	hostPub, err := os.ReadFile(s.HostPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(knownHosts, []byte(fmt.Sprintf("[127.0.0.1]:%d %s", port, hostPub)), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

// SSHArgs are the /usr/bin/ssh arguments, up to the port, for logging in
// to the sshd on port with only the key in pubFile, through the agent at
// agentSocket: -F /dev/null, the known_hosts file given and no other,
// never interactive. The caller adds the destination and the command.
func SSHArgs(port int, pubFile, agentSocket, knownHosts string) []string {
	return []string{"-F", "/dev/null", "-T",
		"-o", "IdentityAgent=" + agentSocket, "-o", "IdentitiesOnly=yes", "-i", pubFile,
		"-o", "UserKnownHostsFile=" + knownHosts, "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes",
		"-o", "BatchMode=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ConnectTimeout=10",
		"-p", fmt.Sprint(port)}
}

// GitSignArgs are the git arguments, before the subcommand, for working in
// repo and signing with the key in pub through signProgram
// (nazar-sign-git).
func GitSignArgs(repo, pub, signProgram string) []string {
	return []string{"-C", repo,
		"-c", "user.name=nazar test", "-c", "user.email=test@example.invalid",
		"-c", "gpg.format=ssh", "-c", "user.signingkey=" + pub,
		"-c", "gpg.ssh.program=" + signProgram}
}

// AllowedSigners writes, in dir, an allowed-signers file that lists the
// key in pub for the identity GitSignArgs commits as, and returns its path.
func AllowedSigners(t testing.TB, dir, pub string) string {
	t.Helper()
	key, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	allowed := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(allowed, []byte("test@example.invalid "+string(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	return allowed
}
