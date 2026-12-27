package k8s

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/platform"
)

// K8s design 6.1: a client certificate for a throwaway key, signed
// through the platform on the context's CA key, with the client profile and
// nothing more, ending at ttl_cert (or the CA's end, if sooner). The leaf's
// profile and checks are tested in core/certs, and pinned field by field in
// pin_test.go; here is what Issue adds: the identity, ttl_cert's range and
// the PEM.

func identity(user string, groups ...string) config.K8sIdentity {
	return config.K8sIdentity{User: user, Groups: groups}
}

func parseCred(t *testing.T, c Credential) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	cb, rest := pem.Decode(c.CertPEM)
	if cb == nil || cb.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("CertPEM is one certificate: %q", c.CertPEM)
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	kb, rest := pem.Decode(c.KeyPEM)
	if kb == nil || kb.Type != "EC PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("KeyPEM is one EC key: %v", kb)
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func TestIssueLifetime(t *testing.T) {
	s, p, _ := newStore(t)
	ca, err := s.Create("hydra", platform.AccessWhenUnlocked)
	if err != nil {
		t.Fatal(err)
	}
	for _, ttl := range []time.Duration{config.MinTTLCert, time.Hour} {
		c, err := Issue(ca, p, identity("a"), ttl, t0, 0)
		if err != nil {
			t.Fatal(err)
		}
		if cert, _ := parseCred(t, c); !cert.NotAfter.Equal(t0.Add(ttl)) {
			t.Fatalf("ttl %v: %v", ttl, cert.NotAfter)
		}
	}
	for _, ttl := range []time.Duration{0, -time.Minute, 59 * time.Second, time.Hour + time.Second} {
		if _, err := Issue(ca, p, identity("a"), ttl, t0, 0); err == nil {
			t.Fatalf("ttl %v must be refused", ttl)
		}
	}
	// Sub-second now: the certificate's whole seconds never pass now+ttl.
	odd := t0.Add(1500 * time.Millisecond)
	c, err := Issue(ca, p, identity("a"), 15*time.Minute, odd, 0)
	if err != nil {
		t.Fatal(err)
	}
	if cert, _ := parseCred(t, c); cert.NotAfter.After(odd.Add(15*time.Minute)) || !c.NotAfter.Equal(cert.NotAfter) {
		t.Fatalf("NotAfter %v past %v", cert.NotAfter, odd.Add(15*time.Minute))
	}
}

func TestIssueRefusesBadIdentities(t *testing.T) {
	s, p, _ := newStore(t)
	ca, err := s.Create("hydra", platform.AccessWhenUnlocked)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []config.K8sIdentity{identity(""), identity("a b"), identity("a", "x\ny"), identity("a\x00")} {
		if _, err := Issue(ca, p, id, 15*time.Minute, t0, 0); err == nil {
			t.Errorf("%+v must be refused", id)
		}
	}
}

func TestCACertProvider(t *testing.T) {
	s, p, _ := newStore(t)
	ca, err := s.Create("hydra", platform.AccessWhenUnlocked)
	if err != nil {
		t.Fatal(err)
	}
	ctx := &config.K8sContext{Name: "hydra", Credential: config.CredentialCACert, Identity: identity("admin", "system:masters"),
		TTLCert: 20 * time.Minute, Cluster: cluster.Pin{Server: "https://hydra.example"}}
	c, err := IssueCACert(s, p, IssueInput{Context: ctx, Approval: 9, Now: t0})
	if err != nil {
		t.Fatal(err)
	}
	cert, key := parseCred(t, c)
	if cert.Subject.CommonName != "admin" || !slices.Equal(cert.Subject.Organization, []string{"system:masters"}) ||
		!cert.NotBefore.Equal(t0.Add(-time.Minute)) || !cert.NotAfter.Equal(t0.Add(20*time.Minute)) || !c.NotAfter.Equal(cert.NotAfter) ||
		cert.CheckSignatureFrom(ca.Cert) != nil || p.Refs[len(p.Refs)-1] != 9 {
		t.Fatalf("%v %v – %v (NotAfter %v)", cert.Subject, cert.NotBefore, cert.NotAfter, c.NotAfter)
	}
	if pub, _ := cert.PublicKey.(*ecdsa.PublicKey); pub == nil || !pub.Equal(&key.PublicKey) {
		t.Fatal("KeyPEM is the certificate's key")
	}
	ctx.Name = "nope"
	if _, err := IssueCACert(s, p, IssueInput{Context: ctx, Now: t0}); !errors.Is(err, Errors.NotFound) {
		t.Fatalf("no CA: %v", err)
	}
	ctx.Name, ctx.Credential = "hydra", "stored"
	if _, err := IssueCACert(s, p, IssueInput{Context: ctx, Now: t0}); err == nil {
		t.Fatal("another kind's context must be refused")
	}
}

func FuzzParseExecInfo(f *testing.F) {
	f.Add(`{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","spec":{"cluster":{"server":"https://a","certificate-authority-data":"QUJD"}}}`)
	f.Add(`{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential"}`)
	f.Add(`{}`)
	f.Fuzz(func(t *testing.T, raw string) {
		info, err := ParseExecInfo(raw)
		var u *UsageError
		if err != nil && (!errors.As(err, &u) || info != nil) {
			t.Fatalf("an error is a usage error with no info: %v", err)
		}
		if err != nil && strings.Contains(err.Error(), raw) && len(raw) > 8 {
			t.Fatal("the error echoes the input")
		}
	})
}
