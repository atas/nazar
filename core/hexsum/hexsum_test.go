package hexsum

import (
	"strings"
	"testing"
)

func TestOf(t *testing.T) {
	// The SHA-256 of the empty input and of "abc" (FIPS 180-2).
	for in, want := range map[string]string{
		"":    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	} {
		if got := Of([]byte(in)); got != want || !Valid(got) {
			t.Errorf("Of(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValid(t *testing.T) {
	good := strings.Repeat("0123456789abcdef", 4)
	if !Valid(good) {
		t.Errorf("%q refused", good)
	}
	for _, bad := range []string{
		"", "missing", good[:63], good + "0",
		strings.ToUpper(good), "g" + good[1:], good[:63] + "\n", good[:62] + "é",
	} {
		if Valid(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
