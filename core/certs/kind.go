// Package certs is the certificate engine (aws design 2): a CA whose key is
// in the Secure Enclave, kept in the Vault, issuing short-lived client
// certificates. It knows nothing of Kubernetes or AWS; each adapter names
// its own kind of CA record.
//
// The CA key signs only certificates built here: the CA's own in Create,
// a leaf from a LeafSpec in Issue (aws design 2.3).
package certs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
)

// Kind is one adapter's CA records: the Vault prefix, the words its
// messages use, and which names it accepts.
type Kind struct {
	tag     string // starts every message: "k8s"
	prefix  string // the Vault item prefix: "k8s-ca/"
	noun    string // names an entry: "context"
	subject string // the CA's CN before the name: "nazar k8s CA "
	valid   func(string) bool

	errs Errors
}

// Errors are a kind's errors, each with the kind's tag: no other kind's
// store returns them.
type Errors struct {
	// Exists: a CA of that name, ignoring letter case, exists or can't be
	// read.
	Exists error
	// NotFound: no CA of that name.
	NotFound error
	// InvalidName: a name the kind never makes.
	InvalidName error
	// Unreadable: the Vault refused to return the record (an item of
	// another signature of the agent, a locked keychain; main spec 9). Such
	// a record is never deleted by the store.
	Unreadable error
	// Broken: the record reads but can't be used (it names another entry,
	// its certificate does not parse, is not a CA, or is not its key's).
	Broken error
}

// NewKind makes a kind and its errors. tag starts every message ("k8s: …"),
// noun names an entry ("names another context", "invalid context name"),
// subject is the CA's CN before the name ("nazar k8s CA "). valid says
// which names the kind makes and reads; prefix ends in "/".
func NewKind(tag, prefix, noun, subject string, valid func(string) bool) *Kind {
	if tag == "" || noun == "" || subject == "" || valid == nil || len(prefix) < 2 || !strings.HasSuffix(prefix, "/") {
		panic("certs: an incomplete kind")
	}
	return &Kind{
		tag: tag, prefix: prefix, noun: noun, subject: subject, valid: valid,
		errs: Errors{
			Exists:      errors.New(tag + ": a CA of that name exists"),
			NotFound:    errors.New(tag + ": no CA of that name"),
			InvalidName: errors.New(tag + ": invalid " + noun + " name"),
			Unreadable:  errors.New(tag + ": the vault refused to return the CA record"),
			Broken:      errors.New(tag + ": the CA record is unusable"),
		},
	}
}

// Errors returns the kind's errors.
func (k *Kind) Errors() Errors { return k.errs }

// article is "a" or "an" before the kind's noun.
func (k *Kind) article() string {
	if strings.ContainsRune("aeiou", rune(k.noun[0])) {
		return "an"
	}
	return "a"
}

// Serial is a positive 127-bit serial; only NewSerial makes one.
type Serial struct{ n *big.Int }

// NewSerial is a random serial: positive, and a full 127 bits.
func NewSerial() (Serial, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return Serial{}, err
	}
	b[0] = b[0]&0x7f | 0x40 // positive, and a full 127 bits
	return Serial{new(big.Int).SetBytes(b)}, nil
}

// Hex is the serial as 32 hex digits: the AWS role session name. The zero
// Serial's is empty.
func (s Serial) Hex() string {
	if s.n == nil {
		return ""
	}
	b := make([]byte, 16)
	return hex.EncodeToString(s.n.FillBytes(b))
}
