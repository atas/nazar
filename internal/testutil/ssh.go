package testutil

import (
	"bytes"
	"encoding/binary"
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
	Keygen(t, hostKey)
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

// Keygen makes an ed25519 key with no passphrase at path, and its public
// half at path.pub.
func Keygen(t testing.TB, path string) {
	t.Helper()
	if out, err := exec.Command("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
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

// GitSigner is the identity GitSignArgs commits as: the principal of its
// commits' signatures.
const GitSigner = "test@example.invalid"

// GitSignArgs are the git arguments, before the subcommand, for working in
// repo and signing with the key in pub through signProgram
// (nazar-sign-git).
func GitSignArgs(repo, pub, signProgram string) []string {
	return []string{"-C", repo,
		"-c", "user.name=nazar test", "-c", "user.email=" + GitSigner,
		"-c", "gpg.format=ssh", "-c", "user.signingkey=" + pub,
		"-c", "gpg.ssh.program=" + signProgram}
}

// AllowedSigners writes file, an allowed-signers file that lists the key
// in pub for principal.
func AllowedSigners(t testing.TB, file, pub, principal string) {
	t.Helper()
	key, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(principal+" "+string(key)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// WantGoodGitSignature fails the test unless git, a runner with
// GitSignArgs that returns the output and the exit code, verifies object
// ("verify-commit", "HEAD" or "verify-tag", "v1") against the
// allowed-signers file and reports a good signature.
func WantGoodGitSignature(t testing.TB, git func(args ...string) (string, int), allowed string, object ...string) {
	t.Helper()
	out, code := git(append([]string{"-c", "gpg.ssh.allowedSignersFile=" + allowed}, object...)...)
	if code != 0 || !strings.Contains(out, `Good "git" signature`) {
		t.Fatalf("%s: %d\n%s", strings.Join(object, " "), code, out)
	}
}

// SSHSIG is the blob ssh-keygen -Y sign has the agent sign for namespace
// ns: an empty reserved field, sha512 and a made-up hash.
func SSHSIG(ns string) []byte { return SSHSIGHash(ns, "sha512") }

// SSHSIGHash is SSHSIG with the hash algorithm named.
func SSHSIGHash(ns, hash string) []byte {
	b := []byte("SSHSIG")
	for _, s := range [][]byte{[]byte(ns), nil, []byte(hash), bytes.Repeat([]byte{1}, 64)} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	return b
}
