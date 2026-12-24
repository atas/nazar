//go:build linux

package peertrust

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/linux/procfs"
	"github.com/atas/nazar/core/unixsock"
)

// ErrCLIMismatch: the process on the agent's control socket is not the CLI
// the record names.
var ErrCLIMismatch = errors.New("the process on the control socket is not the nazar that nazar install recorded (it was upgraded or replaced)")

// ErrAgentMismatch: the process listening on the socket does not run as
// the nazar user the record names.
var ErrAgentMismatch = errors.New("the process listening on the socket is not the nazar-agent of the nazar user that nazar install recorded")

// ErrSelfMismatch: this CLI is not the nazar the record names, so the agent
// would refuse it.
var ErrSelfMismatch = errors.New("this nazar is not the nazar that nazar install recorded (it was upgraded or replaced)")

// ErrHelperMismatch: the process on the agent's session socket is not the
// nazar-agent the record names.
var ErrHelperMismatch = errors.New("the process on the session socket is not the nazar-agent that nazar install recorded (it was upgraded or replaced)")

// installError is a refusal the system install repairs. Its text ends with
// the command: sudo, then the nazar to install from.
type installError struct {
	err error
	cli string
}

func (e *installError) Error() string {
	return e.err.Error() + "; run sudo " + e.cli + " install --system"
}

func (e *installError) Unwrap() error { return e.err }

// selfCLI is this program's own file, for the fix a CLI prints: the nazar
// that is running is the one to install from.
func selfCLI() string {
	if exe, err := os.Executable(); err == nil {
		return exe
	}
	return "nazar"
}

// CLIVerifier is the agent's side: the function the control server
// resolves a connection's peer with. The peer must run as uid, the served
// user (SO_PEERCRED, recorded by the kernel at connect), be a live process
// with a full ref (procs.PeerOf), and run an image whose SHA-256
// (procs.ExeHash, which checks the ref before and after the read) is the
// record's CLI hash, read from d on every call. It returns the peer's full
// ref, for the caller chain; on refusal it returns the zero ref and the
// reason, and says the reason through logf when there is one.
func CLIVerifier(d Dir, procs *procfs.Procs, uid int, logf func(string, ...any)) func(fd int) (platform.ProcessRef, error) {
	return func(fd int) (platform.ProcessRef, error) {
		ref, err := verify(fd, d, procs, uid, func(r Record) string { return r.CLI.SHA256 }, ErrCLIMismatch)
		if err != nil && logf != nil {
			logf("control: refused a connection: %v", err)
		}
		return ref, err
	}
}

// HelperVerifier is the agent's check of a session helper (design 15.4):
// the function sessionlink.Server verifies every connection with, before
// it reads a byte. The peer must run as uid, the served user, and run an
// image whose SHA-256 is the record's agent hash: the helper is
// `nazar-agent session`, the same file as the agent. The reason for a
// refusal goes to logf.
func HelperVerifier(d Dir, procs *procfs.Procs, uid int, logf func(string, ...any)) func(*net.UnixConn) error {
	return func(c *net.UnixConn) error {
		var verr error
		if err := unixsock.WithFD(c, func(fd int) error {
			_, verr = verify(fd, d, procs, uid, func(r Record) string { return r.Agent.SHA256 }, ErrHelperMismatch)
			return nil
		}); err != nil {
			verr = err
		}
		if verr != nil && logf != nil {
			logf("session: refused a helper: %v", verr)
		}
		return verr
	}
}

// CheckAgent is the check the CLI and the session helper make of the
// process at the other end of fd, a connection to one of the agent's
// sockets, before they send anything. The kernel recorded the uid of the
// process that listens. It must be the record's nazar user, never root and
// never self, the caller's own uid (os.Getuid()). A mismatch is
// ErrAgentMismatch; no record is ErrNotInstalled.
//
// The agent's image is not hashed here. The kernel lets no user read
// /proc/<pid>/exe of a process of another user, so there is nothing to
// hash. The uid carries the check: only root can start a process as the
// nazar user, and only that user can bind in /run/nazar/<uid>.
func CheckAgent(fd int, d Dir, self int) error {
	if fd < 0 {
		return errors.New("peertrust: bad socket")
	}
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return fmt.Errorf("peertrust: peer credentials: %w", err)
	}
	rec, err := Read(d)
	if err != nil {
		return &installError{err, selfCLI()}
	}
	uid := int(cred.Uid)
	if rec.AgentUID <= 0 || uid != rec.AgentUID || uid == 0 || uid == self {
		return &installError{ErrAgentMismatch, selfCLI()}
	}
	return nil
}

// CheckSelf is the CLI's check of itself, made before it sends anything:
// the image it runs must hash to the record's CLI. An upgrade that has not
// been installed leaves the old agent running with the old record; that
// agent would refuse the new CLI with CLIVerifier, whose reason only the
// agent's log sees. The running image, /proc/self/exe, is what CLIVerifier
// hashes, whatever now sits at the path. A mismatch is ErrSelfMismatch; no
// record is ErrNotInstalled.
func CheckSelf(d Dir) error {
	rec, err := Read(d)
	if err != nil {
		return &installError{err, selfCLI()}
	}
	hash, err := HashFile("/proc/self/exe")
	if err != nil {
		return err
	}
	if hash != rec.CLI.SHA256 {
		return &installError{ErrSelfMismatch, selfCLI()}
	}
	return nil
}

// verify is the agent's check of a peer: the uid first, so a stranger's
// process costs nothing more than a getsockopt, then the identity and the
// hash. The ref comes back only when every check passed. The fix names the
// nazar next to the peer's own file: after an upgrade that is the new one.
func verify(fd int, d Dir, procs *procfs.Procs, uid int, want func(Record) string, mismatch error) (platform.ProcessRef, error) {
	if fd < 0 {
		return platform.ProcessRef{}, errors.New("peertrust: bad socket")
	}
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return platform.ProcessRef{}, fmt.Errorf("peertrust: peer credentials: %w", err)
	}
	if int(cred.Uid) != uid {
		return platform.ProcessRef{}, fmt.Errorf("peertrust: peer uid %d is not %d", cred.Uid, uid)
	}
	ref, err := procs.PeerOf(fd)
	if err != nil {
		return platform.ProcessRef{}, fmt.Errorf("peertrust: %w", err)
	}
	hash, err := procs.ExeHash(ref)
	if err != nil {
		return platform.ProcessRef{}, fmt.Errorf("peertrust: %w", err)
	}
	cli := "nazar"
	if info, err := procs.Process(ref); err == nil && filepath.IsAbs(info.Path) {
		cli = filepath.Join(filepath.Dir(info.Path), "nazar")
	}
	rec, err := Read(d)
	if err != nil {
		return platform.ProcessRef{}, &installError{err, cli}
	}
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(hash)), []byte(want(rec))) != 1 {
		return platform.ProcessRef{}, &installError{mismatch, cli}
	}
	return ref, nil
}
