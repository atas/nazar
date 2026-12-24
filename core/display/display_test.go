package display

import (
	"strings"
	"testing"
)

func TestQuoteCutsAndEscapes(t *testing.T) {
	if d := Quote(strings.Repeat("x", 1000)); len(d) != 258 {
		t.Fatalf("Quote must cut to 256 bytes: %d", len(d))
	}
	if got := Quote("a\x1b[31m\u202eb"); got != `"a\x1b[31m\u202eb"` {
		t.Fatalf("Quote = %s", got)
	}
}
