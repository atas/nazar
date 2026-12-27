package testutil

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"testing"
)

// P256Key parses x963, the X9.63 uncompressed point CreateKey returns.
func P256Key(t testing.TB, x963 []byte) *ecdsa.PublicKey {
	t.Helper()
	if len(x963) != 65 || x963[0] != 4 {
		t.Fatalf("public key is %d bytes starting 0x%x, want a 65-byte 0x04 point", len(x963), x963[:min(1, len(x963))])
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), x963)
	if err != nil {
		t.Fatalf("public key is not a P-256 point: %v", err)
	}
	return pub
}

// VerifyP256 checks that sig is pub's DER ECDSA signature over SHA-256 of msg.
func VerifyP256(t testing.TB, pub *ecdsa.PublicKey, msg, sig []byte) {
	t.Helper()
	if len(sig) == 0 {
		t.Fatal("empty signature")
	}
	if sum := sha256.Sum256(msg); !ecdsa.VerifyASN1(pub, sum[:], sig) {
		t.Fatalf("signature %x does not verify as DER ECDSA over SHA-256 of %q", sig, msg)
	}
}

// P256Point is a valid peer public key for KeyAgreement calls whose result
// does not matter.
func P256Point(t testing.TB) []byte {
	t.Helper()
	return p256Private(t).PublicKey().Bytes()
}

// WantSharedSecret checks that agree, KeyAgreement with the key whose
// public half is pub, gives a new peer the 32-byte secret its own ECDH does.
func WantSharedSecret(t testing.TB, pub *ecdsa.PublicKey, agree func(peer []byte) ([]byte, error)) {
	t.Helper()
	local := p256Private(t)
	got, err := agree(local.PublicKey().Bytes())
	if err != nil {
		t.Fatalf("KeyAgreement: %v", err)
	}
	remote, err := pub.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	want, err := local.ECDH(remote)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 32 || !bytes.Equal(got, want) {
		t.Fatalf("shared secret %x, want the 32 bytes %x (local ECDH)", got, want)
	}
}

func p256Private(t testing.TB) *ecdh.PrivateKey {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// RandomBytes is n fresh random bytes.
func RandomBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}
