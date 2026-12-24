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

func TestPlain(t *testing.T) {
	for s, want := range map[string]bool{"": true, "aZ09": true, "a.b_c-d": true, "a b": false, "a/b": false, "a\x00": false, "\u00e9": false, "a\u202eb": false} {
		if got := Plain(s, "._-"); got != want {
			t.Errorf("Plain(%q) = %v", s, got)
		}
	}
	if Plain("a.b", "") || !Plain("a/b", "/") {
		t.Error("only the extra characters given count")
	}
}
