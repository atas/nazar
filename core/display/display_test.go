package display

import (
	"strings"
	"testing"
	"unicode/utf8"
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

func TestPrintable(t *testing.T) {
	if got := Printable("ab\ncd", 3); got != "abc…" {
		t.Fatalf("%q", got)
	}
	if !strings.Contains(Printable("ok", 10), "ok") {
		t.Fatal()
	}
}

func TestPrintableCases(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"abc", 3, "abc"},                // exactly max: no ellipsis
		{"abcd", 3, "abc…"},              // one over: truncated
		{"a b", 10, "a b"},               // plain spaces are kept
		{"ééééé", 2, "éé…"},              // counts runes, not bytes
		{"\x1b[31mred", 10, "[31mred"},   // ESC removed
		{"tab\there", 10, "tabhere"},     // tab removed
		{"nul\x00del\x7f", 10, "nuldel"}, // NUL and DEL removed
		{"a‮b⁦c​d", 10, "abcd"},          // bidi overrides, zero-width removed
		{"", 5, ""},
	}
	for _, c := range cases {
		if got := Printable(c.in, c.max); got != c.want {
			t.Errorf("Printable(%q, %d) = %q, want %q", c.in, c.max, got, c.want)
		}
	}
	if got := Printable(string([]byte{'a', 0xff, 'b'}), 10); !utf8.ValidString(got) {
		t.Errorf("invalid UTF-8 in, invalid UTF-8 out: %q", got)
	}
}
