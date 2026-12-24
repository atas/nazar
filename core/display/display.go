// Package display renders text nazar did not write (a kubeconfig, a
// request, a reply from AWS) for a message.
package display

import "strconv"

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
