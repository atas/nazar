// Package hexsum is a SHA-256 written as 64 lower-case hex digits: the
// form of a config file's content hash, of the install record's program
// hashes and of the loaders' pins.
package hexsum

import (
	"crypto/sha256"
	"encoding/hex"
)

// Of is the SHA-256 of b in lower-case hex.
func Of(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Valid reports whether s is 64 lower-case hex digits, what Of gives.
func Valid(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
