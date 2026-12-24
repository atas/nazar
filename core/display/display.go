// Package display renders text nazar did not write (a kubeconfig, a
// request, a reply from AWS) for a message.
package display

import (
	"strconv"
	"strings"
)

// max bounds a value in a message, in bytes.
const max = 256

// Quote renders s for a message: cut to 256 bytes, then Go-quoted in ASCII,
// so no control, ESC or bidi rune reaches a terminal, a dialog or the audit
// log raw.
func Quote(s string) string {
	if len(s) > max {
		s = s[:max]
	}
	return strconv.QuoteToASCII(s)
}

// Plain reports whether s is only ASCII letters, digits and the characters
// of extra: text that reads as itself in a message or a shell. The empty
// string is plain.
func Plain(s, extra string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(extra, r)) {
			return false
		}
	}
	return true
}
