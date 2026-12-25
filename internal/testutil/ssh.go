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
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	hostKey := filepath.Join(dir, "host_ed25519")
	Keygen(t, hostKey)
	pub, err := os.ReadFile(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	authorized := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(authorized, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	conf := writeSSHDConfig(t, dir, sshdConfig(port, dir, hostKey, authorized, agentForwarding))
	s := &SSHD{Port: port, HostPub: hostKey + ".pub", Cmd: exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", conf)}
	logPath := filepath.Join(dir, "sshd.log")
	logf, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	s.Cmd.Stdout, s.Cmd.Stderr = logf, logf
	p, err := Start(s.Cmd)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p.Stop(os.Kill, 0)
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
	trustHost(t, knownHosts, port, s.HostPub)
	return s
}

// freePort is a TCP port of 127.0.0.1 that nothing listened on just now.
func freePort(t testing.TB) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// noPenalties is the sshd_config line that keeps sshd from refusing the
// tests' many quick logins (OpenSSH 9.8 and later).
const noPenalties = "PerSourcePenalties no\n"

// sshdConfig is the sshd_config text: one port on 127.0.0.1, one host key,
// one authorized_keys file and public key logins alone, with its pid file
// in dir.
func sshdConfig(port int, dir, hostKey, authorized string, agentForwarding bool) string {
	cfg := fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\nHostKey %s\nAuthorizedKeysFile %s\nPidFile %s\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",
		port, hostKey, authorized, filepath.Join(dir, "sshd.pid"))
	if agentForwarding {
		cfg += "AllowAgentForwarding yes\n"
	}
	return cfg + noPenalties + "MaxStartups 100\n"
}

// writeSSHDConfig writes cfg as dir/sshd_config and returns the file. An
// older sshd (Debian bookworm's 9.2, in the Linux test image) has no
// penalties and rejects PerSourcePenalties as unknown (sshd -t says so), so
// there the line goes.
func writeSSHDConfig(t testing.TB, dir, cfg string) string {
	t.Helper()
	conf := filepath.Join(dir, "sshd_config")
	write := func(body string) {
		if err := os.WriteFile(conf, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(cfg)
	if out, err := exec.Command("/usr/sbin/sshd", "-t", "-f", conf).CombinedOutput(); err != nil &&
		bytes.Contains(out, []byte("Bad configuration option: PerSourcePenalties")) {
		write(strings.Replace(cfg, noPenalties, "", 1))
	}
	return conf
}

// trustHost makes the host key in hostPub, of the sshd on port, the only
// entry of knownHosts.
func trustHost(t testing.TB, knownHosts string, port int, hostPub string) {
	t.Helper()
	key, err := os.ReadFile(hostPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(knownHosts, []byte(fmt.Sprintf("[127.0.0.1]:%d %s", port, key)), 0o600); err != nil {
		t.Fatal(err)
	}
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

// WantLogin fails the test unless an ssh login works. ssh runs a command
// on the server and returns the output and the exit code; log is what the
// agent logged, for the failure.
func WantLogin(t testing.TB, ssh func(command string) (string, int), log func() string) {
	t.Helper()
	if out, code := ssh("echo nazar-ok"); code != 0 || !strings.Contains(out, "nazar-ok") {
		t.Fatalf("ssh: exit %d, want a login\n%s\nlog:\n%s", code, out, log())
	}
}

// WantRefused fails the test if an ssh login works.
func WantRefused(t testing.TB, ssh func(command string) (string, int), log func() string) {
	t.Helper()
	if out, code := ssh("echo must-not-run"); code == 0 || strings.Contains(out, "must-not-run") {
		t.Fatalf("ssh logged in, want it refused: exit %d\n%s\nlog:\n%s", code, out, log())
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
