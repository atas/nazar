// Package testkit holds the helpers the daemon, broker, agent and policy
// tests share: parsed configs, parsed audit lines, a throwaway CA and an
// evaluator with iTerm2 pinned. Tests only. It imports neither core/daemon
// nor core/broker, so their in-package tests can use it.
package testkit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/match"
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

// CAPEM is a fresh self-signed CA certificate with the common name cn, as
// PEM.
func CAPEM(t testing.TB, cn string) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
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
