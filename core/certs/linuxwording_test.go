package certs

import (
	"errors"
	"testing"
	"time"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/fake"
)

// On Linux a when-unlocked CA says the screen is locked, not the Mac, and
// still matches platform.ErrLocked. Portable: runs on every OS.
func TestLinuxLockedCAMessages(t *testing.T) {
	k := k8sKind()
	spy := fake.NewSpy(t, t0)
	p := fake.Linux{Platform: spy}
	s := NewStore(k, p, fake.NewSpyVault(), func() time.Time { return t0 })
	hydra, err := s.Create("hydra", platform.AccessWhenUnlocked)
	if err != nil {
		t.Fatal(err)
	}
	spy.SetLocked(true)
	_, err = s.Create("other", platform.AccessWhenUnlocked)
	if want := "k8s: the screen is locked; a CA that signs only while it's unlocked can't be made now"; !errors.Is(err, platform.ErrLocked) || err.Error() != want {
		t.Errorf("Create while locked = %v, want %q", err, want)
	}
	_, err = hydra.Issue(p, leafFor("x", t0), t0, 0)
	if want := "k8s: the screen is locked; the CA of hydra signs only while it's unlocked"; !errors.Is(err, platform.ErrLocked) || err.Error() != want {
		t.Errorf("Issue while locked = %v, want %q", err, want)
	}
}

// The chip's name in error texts: "enclave" on macOS, "TPM" on Linux.
func TestLinuxUnusablePublicKeyMessage(t *testing.T) {
	for _, tc := range []struct {
		linux bool
		want  string
	}{{false, "k8s: the enclave returned an unusable public key: "}, {true, "k8s: the TPM returned an unusable public key: "}} {
		// New keys come with a public key that does not parse.
		spy := fake.NewSpy(t, t0)
		spy.PubFunc = func([]byte) []byte { return []byte{4, 1, 2} }
		var p platform.Platform = spy
		if tc.linux {
			p = fake.Linux{Platform: spy}
		}
		s := NewStore(k8sKind(), p, fake.NewSpyVault(), func() time.Time { return t0 })
		_, err := s.Create("hydra", platform.AccessWhenUnlocked)
		if err == nil || len(err.Error()) < len(tc.want) || err.Error()[:len(tc.want)] != tc.want {
			t.Errorf("linux %v: %v, want prefix %q", tc.linux, err, tc.want)
		}
	}
}
