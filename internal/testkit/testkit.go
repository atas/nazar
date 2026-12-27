// Package testkit holds the helpers the daemon, broker, agent and policy
// tests share: parsed configs, parsed audit lines and an evaluator with iTerm2 pinned. Tests only. It imports neither core/daemon
// nor core/broker, so their in-package tests can use it.
package testkit

import (
	"strings"
	"testing"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/match"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/fake"
	"github.com/atas/nazar/core/trust"
)

// ParseConfig parses src as a config for the home /Users/u and fails the
// test when it has errors.
func ParseConfig(t testing.TB, src string) *config.Config {
	t.Helper()
	cfg, probs := config.Parse([]byte(src), config.Env{Home: "/Users/u"})
	if probs.HasErrors() {
		t.Fatal(probs.Error())
	}
	return cfg
}

// AuditLines parses every audit line sink holds.
func AuditLines(t testing.TB, sink *audit.MemorySink) []map[string]string {
	t.Helper()
	var out []map[string]string
	for _, l := range sink.Lines() {
		f, err := audit.ParseLine(l)
		if err != nil {
			t.Fatalf("unparseable audit line %q: %v", l, err)
		}
		out = append(out, f)
	}
	return out
}

// RefusedApplies returns the audit lines of config applies refused for
// reason (one that ends in ": " is how the reason starts), each of which must
// name its caller: the log is how the user finds the process driving the prompts.
func RefusedApplies(t testing.TB, sink *audit.MemorySink, reason string) []map[string]string {
	t.Helper()
	var out []map[string]string
	for _, l := range AuditLines(t, sink) {
		if l["target"] != "config" || l["decision"] != string(audit.Blocked) ||
			l["reason"] != reason && !(strings.HasSuffix(reason, ": ") && strings.HasPrefix(l["reason"], reason)) {
			continue
		}
		if l["chain"] == "" && l["session"] == "" {
			t.Fatalf("a refused config apply must be audited with its caller: %v", l)
		}
		out = append(out, l)
	}
	return out
}

// LastAudit parses the last audit line sink holds; none fails the test.
func LastAudit(t testing.TB, sink *audit.MemorySink) map[string]string {
	t.Helper()
	lines := sink.Lines()
	if len(lines) == 0 {
		t.Fatal("no audit line")
	}
	f, err := audit.ParseLine(lines[len(lines)-1])
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// PinnedEvaluator is an evaluator over a fresh trust store, which it also
// returns, with iTerm2's team pinned: as config approval does (spec 4.2),
// the team is pinned from the installed app when the config is approved,
// never while matching.
func PinnedEvaluator(t testing.TB) (*match.Evaluator, *trust.Store) {
	t.Helper()
	st, err := trust.Open(fake.NewVault())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pin("com.googlecode.iterm2", fake.ITermCode.Team()); err != nil {
		t.Fatal(err)
	}
	return &match.Evaluator{Trust: st}, st
}

// PromptText is a prompt's title and lines as one text, for a test that
// looks for words anywhere on it.
func PromptText(p platform.Prompt) string {
	return p.Title + "\n" + strings.Join(p.Lines, "\n")
}
