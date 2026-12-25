package agentproto

import (
	"bytes"
	"fmt"

	"golang.org/x/crypto/ssh"

	"github.com/atas/nazar/core/display"
)

// PayloadKind classifies the data of a SIGN_REQUEST.
type PayloadKind int

const (
	PayloadUnknown  PayloadKind = iota
	PayloadUserAuth             // SSH_MSG_USERAUTH_REQUEST (a login)
	PayloadSSHSig               // SSHSIG (ssh-keygen -Y sign, git signing)
)

// Method names a userauth payload may carry.
const (
	MethodPublicKey          = "publickey"
	MethodPublicKeyHostbound = "publickey-hostbound-v00@openssh.com"
)

// UserAuth is a parsed SSH_MSG_USERAUTH_REQUEST signature payload
// (RFC 4252 section 7, OpenSSH PROTOCOL section 3.10 for hostbound).
type UserAuth struct {
	SessionID []byte
	User      string
	Service   string
	Method    string
	Algo      string
	PubKey    []byte
	HostKey   ssh.PublicKey // only for publickey-hostbound-v00@openssh.com
}

// SSHSig is a parsed SSHSIG signed-data blob (OpenSSH PROTOCOL.sshsig).
type SSHSig struct {
	Namespace string
	HashAlg   string
}

// Payload is what a SIGN_REQUEST asks to sign.
type Payload struct {
	Kind     PayloadKind
	UserAuth *UserAuth // set iff Kind == PayloadUserAuth
	SSHSig   *SSHSig   // set iff Kind == PayloadSSHSig
	Len      int       // length of the data in bytes, whatever its kind
}

var sshsigMagic = []byte("SSHSIG")

const msgUserAuthRequest = 50

// maxShown bounds client-supplied strings in the dialog line.
const maxShown = 64

// ParsePayload classifies data. Anything that is not a well-formed userauth
// request or SSHSIG blob (including one with trailing bytes) is
// PayloadUnknown; a half-parsed payload is never reported.
func ParsePayload(data []byte) Payload {
	p := Payload{Len: len(data)}
	if bytes.HasPrefix(data, sshsigMagic) {
		if s, ok := parseSSHSig(data[len(sshsigMagic):]); ok {
			p.Kind, p.SSHSig = PayloadSSHSig, s
		}
		return p
	}
	if u, ok := parseUserAuth(data); ok {
		p.Kind, p.UserAuth = PayloadUserAuth, u
	}
	return p
}

// parseSSHSig parses the signed data after the magic:
// string namespace, string reserved, string hash_algorithm, string H(message).
func parseSSHSig(b []byte) (*SSHSig, bool) {
	r := &reader{b: b}
	ns := r.string()
	r.bytes() // reserved
	alg := r.string()
	r.bytes() // H(message)
	// PROTOCOL.sshsig: namespace MUST NOT be empty.
	if r.done() != nil || ns == "" {
		return nil, false
	}
	return &SSHSig{Namespace: ns, HashAlg: alg}, true
}

// parseUserAuth parses the publickey signature payload: string session id,
// byte SSH_MSG_USERAUTH_REQUEST, string user, string service, string
// method, bool has_signature (true), string algorithm, string public key
// and, for the hostbound method only, string server host key.
func parseUserAuth(b []byte) (*UserAuth, bool) {
	r := &reader{b: b}
	u := &UserAuth{SessionID: r.bytes()}
	msg := r.byte()
	u.User, u.Service, u.Method = r.string(), r.string(), r.string()
	has := r.bool()
	u.Algo, u.PubKey = r.string(), r.bytes()
	if r.err != nil || len(u.SessionID) == 0 || len(u.SessionID) > MaxSessionIDLen || msg != msgUserAuthRequest || !has {
		return nil, false
	}
	switch u.Method {
	case MethodPublicKey:
	case MethodPublicKeyHostbound:
		hk := r.bytes()
		if r.err != nil {
			return nil, false
		}
		var err error
		if u.HostKey, err = ssh.ParsePublicKey(bytes.Clone(hk)); err != nil {
			return nil, false
		}
	default:
		return nil, false
	}
	if r.done() != nil {
		return nil, false
	}
	u.SessionID = bytes.Clone(u.SessionID)
	u.PubKey = bytes.Clone(u.PubKey)
	return u, true
}

// Describe is the "what for" line of the approval dialog (spec 5).
// destination is the known_hosts name or host key fingerprint, "" if none.
// Client-supplied strings are sanitised and bounded before they are shown.
func Describe(p Payload, destination string) string {
	switch p.Kind {
	case PayloadUserAuth:
		if destination == "" {
			destination = "an unidentified server"
		}
		return fmt.Sprintf("login to %s as %s", display.Printable(destination, 128), display.Printable(p.UserAuth.User, maxShown))
	case PayloadSSHSig:
		if p.SSHSig.Namespace == "git" {
			return "sign a git commit/tag"
		}
		return fmt.Sprintf("sign data (namespace %q)", display.Printable(p.SSHSig.Namespace, maxShown))
	}
	return fmt.Sprintf("sign unrecognized data (%d bytes)", p.Len)
}
