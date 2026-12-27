package k8s

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/atas/nazar/core/certs"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/fake"
)

// K8s design 6.1: one Secure Enclave CA key per context, its
// handle and its self-signed CA certificate kept together in the Vault item
// k8s-ca/<name>, which only nazar-agent can write. The store's behaviour is
// tested in core/certs, for this kind too; here is what this package adds:
// the kind's prefix, subject, name rule and errors.

var t0 = time.Date(2026, 10, 18, 0, 0, 0, 0, time.UTC)

func newStore(t *testing.T) (*certs.Store, *fake.Spy, *fake.SpyVault) {
	t.Helper()
	p := fake.NewSpy(t, t0)
	v := fake.NewSpyVault()
	return NewCAStore(p, v, func() time.Time { return t0 }), p, v
}

// mustCreate makes the CA of name, or stops the test.
func mustCreate(t *testing.T, s *certs.Store, name string, access platform.Access) *certs.CA {
	t.Helper()
	ca, err := s.Create(name, access)
	if err != nil {
		t.Fatalf("Create(%q): %v", name, err)
	}
	return ca
}

func TestCAStoreCreateGetDelete(t *testing.T) {
	s, _, v := newStore(t)
	ca := mustCreate(t, s, "hydra", platform.AccessWhenUnlocked)
	if ca.Cert.Subject.CommonName != "nazar k8s CA hydra" {
		t.Fatalf("subject %v", ca.Cert.Subject)
	}
	if names, _ := v.List(VaultPrefix); len(names) != 1 || names[0] != "k8s-ca/hydra" {
		t.Fatalf("vault %v", names)
	}
	got, err := s.Get("hydra")
	if err != nil || !bytes.Equal(got.Cert.Raw, ca.Cert.Raw) || !bytes.Equal(got.Handle, ca.Handle) {
		t.Fatalf("get: %v", err)
	}
	for _, again := range []string{"hydra", "HYDRA"} {
		if _, err := s.Create(again, platform.AccessWhenUnlocked); !errors.Is(err, Errors.Exists) {
			t.Fatalf("create %s again: %v", again, err)
		}
	}
	if _, err := s.Create("a/b", platform.AccessWhenUnlocked); !errors.Is(err, Errors.InvalidName) {
		t.Fatalf("an invalid name: %v", err)
	}
	if err := v.Vault.Put("k8s-ca/junk", []byte("{")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("junk"); !errors.Is(err, Errors.Broken) {
		t.Fatalf("junk: %v", err)
	}
	v.FailGetOf = map[string]error{"k8s-ca/hydra": errors.New("errSecInteractionNotAllowed")}
	if _, err := s.Get("hydra"); !errors.Is(err, Errors.Unreadable) {
		t.Fatalf("unreadable: %v", err)
	}
	v.FailGetOf = nil
	if err := s.Delete("hydra"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get("hydra"); !errors.Is(err, Errors.NotFound) {
		t.Fatalf("after delete: %v", err)
	}
	if err := s.Delete("hydra"); !errors.Is(err, Errors.NotFound) {
		t.Fatalf("a second delete: %v", err)
	}
}
