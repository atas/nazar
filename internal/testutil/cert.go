package testutil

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
)

// SelfSigned makes a fresh P-256 key and the certificate tmpl describes,
// signed with that key. A tmpl without a serial number gets 1, and one
// without dates is valid from an hour ago for two hours.
func SelfSigned(t testing.TB, tmpl *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if tmpl.SerialNumber == nil {
		tmpl.SerialNumber = big.NewInt(1)
	}
	if tmpl.NotBefore.IsZero() && tmpl.NotAfter.IsZero() {
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// CertPEM is a fresh self-signed certificate with the common name cn and
// the organizations orgs, a CA when isCA, as PEM.
func CertPEM(t testing.TB, cn string, orgs []string, isCA bool) []byte {
	t.Helper()
	cert, _ := SelfSigned(t, &x509.Certificate{Subject: pkix.Name{CommonName: cn, Organization: orgs},
		IsCA: isCA, BasicConstraintsValid: true})
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// ParseCert is the certificate in the first PEM block of pemData.
func ParseCert(t testing.TB, pemData []byte) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(pemData)
	if b == nil || b.Type != "CERTIFICATE" {
		t.Fatal("no PEM certificate")
	}
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatalf("the certificate does not parse: %v", err)
	}
	return cert
}
