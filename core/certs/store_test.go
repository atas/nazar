package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/fake"
)

// The engine's store and issuer, each test run for two kinds (aws design
// 11.1): the k8s one, and a test kind with other words, another prefix and
// another name rule, so nothing of one kind shows in the other.

var t0 = time.Date(2026, 10, 18, 0, 0, 0, 0, time.UTC)

var testNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func k8sKind() *Kind {
	return NewKind("k8s", "k8s-ca/", "context", "nazar k8s CA ", config.ValidK8sContextName)
}

func testKind() *Kind {
	return NewKind("test", "test-ca/", "entry", "nazar test CA ", testNameRE.MatchString)
}

// kinds runs f once per kind.
func kinds(t *testing.T, f func(t *testing.T, k *Kind)) {
	for name, k := range map[string]*Kind{"k8s": k8sKind(), "test": testKind()} {
		t.Run(name, func(t *testing.T) { f(t, k) })
	}
}

func newStore(t *testing.T, k *Kind) (*Store, *fake.Spy, *fake.SpyVault) {
	t.Helper()
	p := fake.NewSpy(t, t0)
	v := fake.NewSpyVault()
	return NewStore(k, p, v, func() time.Time { return t0 }), p, v
}

// leafFor is a 15-minute leaf for cn from now.
func leafFor(cn string, now time.Time, o ...string) LeafSpec {
	return LeafSpec{CN: cn, O: o, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(15 * time.Minute)}
}

func TestNewKindRefusesAnIncompleteKind(t *testing.T) {
	ok := func(string) bool { return true }
	for name, f := range map[string]func(){
		"no tag":        func() { NewKind("", "x-ca/", "entry", "nazar x CA ", ok) },
		"no slash":      func() { NewKind("x", "x-ca", "entry", "nazar x CA ", ok) },
		"empty prefix":  func() { NewKind("x", "/", "entry", "nazar x CA ", ok) },
		"no noun":       func() { NewKind("x", "x-ca/", "", "nazar x CA ", ok) },
		"no subject":    func() { NewKind("x", "x-ca/", "entry", "", ok) },
		"no name check": func() { NewKind("x", "x-ca/", "entry", "nazar x CA ", nil) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: NewKind must panic", name)
				}
			}()
			f()
		}()
	}
}

func TestKindErrorTexts(t *testing.T) {
	for k, want := range map[*Kind][5]string{
		k8sKind(): {"k8s: a CA of that name exists", "k8s: no CA of that name", "k8s: invalid context name",
			"k8s: the vault refused to return the CA record", "k8s: the CA record is unusable"},
		testKind(): {"test: a CA of that name exists", "test: no CA of that name", "test: invalid entry name",
			"test: the vault refused to return the CA record", "test: the CA record is unusable"},
	} {
		got := [5]string{k.Errors().Exists.Error(), k.Errors().NotFound.Error(), k.Errors().InvalidName.Error(), k.Errors().Unreadable.Error(), k.Errors().Broken.Error()}
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
		if k.Errors().NotFound != k.Errors().NotFound {
			t.Error("a kind's errors are values: errors.Is matches them")
		}
	}
	if k8sKind().Errors().NotFound == k8sKind().Errors().NotFound {
		t.Error("each kind has its own errors")
	}
}

func TestStoreCreateGetDelete(t *testing.T) {
	kinds(t, func(t *testing.T, k *Kind) {
		s, p, v := newStore(t, k)
		ca, err := s.Create("hydra", platform.AccessWhenUnlocked)
		if err != nil {
			t.Fatal(err)
		}
		c := ca.Cert
		if c.Subject.CommonName != k.subject+"hydra" || !c.IsCA || !c.BasicConstraintsValid || c.MaxPathLen != 0 || !c.MaxPathLenZero ||
			c.KeyUsage != x509.KeyUsageCertSign || len(c.ExtKeyUsage) != 0 {
			t.Fatalf("CA profile: %+v", c)
		}
		ski := sha256.Sum256(ca.PublicKey)
		if !bytes.Equal(c.SubjectKeyId, ski[:20]) || len(c.AuthorityKeyId) != 0 || c.SerialNumber.Sign() <= 0 || c.SerialNumber.BitLen() != 127 {
			t.Fatalf("SKI %x, AKI %x, serial %v (%d bits)", c.SubjectKeyId, c.AuthorityKeyId, c.SerialNumber, c.SerialNumber.BitLen())
		}
		pub, ok := c.PublicKey.(*ecdsa.PublicKey)
		if raw, _ := pub.Bytes(); !ok || !bytes.Equal(raw, ca.PublicKey) {
			t.Fatal("the certificate's key is the enclave key")
		}
		if !c.NotBefore.Equal(t0.Add(-time.Minute)) || !c.NotAfter.Equal(t0.AddDate(10, 0, 0)) {
			t.Fatalf("validity %v – %v", c.NotBefore, c.NotAfter)
		}
		if err := c.CheckSignatureFrom(c); err != nil {
			t.Fatalf("self-signed through the platform: %v", err)
		}
		b, _ := pem.Decode(ca.CertPEM())
		if b == nil || b.Type != "CERTIFICATE" || !bytes.Equal(b.Bytes, c.Raw) {
			t.Fatal("CertPEM")
		}
		if names, _ := v.List(""); len(names) != 1 || names[0] != k.prefix+"hydra" {
			t.Fatalf("vault %v", names)
		}
		got, err := s.Get("hydra")
		if err != nil || !bytes.Equal(got.Cert.Raw, c.Raw) || !bytes.Equal(got.Handle, ca.Handle) {
			t.Fatalf("get: %v", err)
		}
		list, err := s.List()
		sum := sha256.Sum256(c.Raw)
		if err != nil || len(list) != 1 || list[0].Name != "hydra" || list[0].Broken || list[0].Fingerprint != hex.EncodeToString(sum[:]) || !list[0].Created.Equal(t0) {
			t.Fatalf("list %+v %v", list, err)
		}
		for _, again := range []string{"hydra", "HYDRA"} {
			if _, err := s.Create(again, platform.AccessWhenUnlocked); !errors.Is(err, k.Errors().Exists) && !errors.Is(err, k.Errors().InvalidName) {
				t.Fatalf("create %s again: %v", again, err)
			}
		}
		if _, err := s.Create("a/b", platform.AccessWhenUnlocked); !errors.Is(err, k.Errors().InvalidName) {
			t.Fatalf("an invalid name: %v", err)
		}
		if err := s.Delete("hydra"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get("hydra"); !errors.Is(err, k.Errors().NotFound) {
			t.Fatalf("after delete: %v", err)
		}
		if _, err := p.Fake.Sign(ca.Handle, []byte("x"), 0); !errors.Is(err, platform.ErrNotFound) {
			t.Fatalf("the enclave key must be gone: %v", err)
		}
		if err := s.Delete("hydra"); !errors.Is(err, k.Errors().NotFound) {
			t.Fatalf("a second delete: %v", err)
		}
	})
}

func TestStoreCreateRollsBack(t *testing.T) {
	kinds(t, func(t *testing.T, k *Kind) {
		s, p, v := newStore(t, k)
		v.FailPut = errors.New("the keychain is locked")
		if _, err := s.Create("hydra", platform.AccessWhenUnlocked); err == nil {
			t.Fatal("a failed vault write must fail the create")
		}
		if len(p.Deleted) != 1 {
			t.Fatalf("the new key must be deleted: %d deletes", len(p.Deleted))
		}
		v.FailPut = nil
		p.WrongPub = true
		_, err := s.Create("hydra", platform.AccessWhenUnlocked)
		if err == nil || !strings.HasPrefix(err.Error(), k.tag+": making the CA certificate: ") {
			t.Fatalf("a platform whose public key is not its handle's: %v", err)
		}
		if len(p.Deleted) != 2 {
			t.Fatalf("the new keys must be deleted: %d deletes", len(p.Deleted))
		}
		if names, _ := v.List(""); len(names) != 0 {
			t.Fatalf("nothing stored: %v", names)
		}
		p.WrongPub = false
		p.SetLocked(true)
		if _, err := s.Create("hydra", platform.AccessWhenUnlocked); !errors.Is(err, platform.ErrLocked) ||
			err.Error() != k.tag+": the Mac is locked; a CA that signs only while it's unlocked can't be made now" {
			t.Fatalf("locked: %v", err)
		}
		p.SetLocked(false)
		if _, err := s.Create("hydra", platform.Access(3)); err == nil || err.Error() != k.tag+": unknown access access(3)" {
			t.Fatalf("unknown access: %v", err)
		}
		if _, err := v.Get(k.prefix + "hydra"); !errors.Is(err, platform.ErrNotFound) || len(p.Deleted) != 2 {
			t.Fatalf("a refused access left a record or made a key: %v, %d deletes", err, len(p.Deleted))
		}
		if _, err := s.Create("hydra", platform.AccessWhenUnlocked); err != nil {
			t.Fatalf("the name stays free: %v", err)
		}
	})
}

func TestStoreBrokenAndUnreadableRecords(t *testing.T) {
	kinds(t, func(t *testing.T, k *Kind) {
		s, p, v := newStore(t, k)
		hydra, err := s.Create("hydra", platform.AccessWhenUnlocked)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Create("other", platform.AccessWhenUnlocked); err != nil {
			t.Fatal(err)
		}
		v.Vault.PutRecord(t, k.prefix+"copy", v.Vault.Record(t, k.prefix+"hydra"))
		swapped := v.Vault.Record(t, k.prefix+"hydra")
		swapped["name"] = "swapped"
		swapped["certDER"] = v.Vault.Record(t, k.prefix+"other")["certDER"]
		v.Vault.PutRecord(t, k.prefix+"swapped", swapped)
		future := v.Vault.Record(t, k.prefix+"hydra")
		future["name"], future["version"] = "future", 2
		v.Vault.PutRecord(t, k.prefix+"future", future)
		if err := v.Vault.Put(k.prefix+"junk", []byte("{")); err != nil {
			t.Fatal(err)
		}
		leaf, err := hydra.Issue(p, leafFor("x", t0), t0, 0)
		if err != nil {
			t.Fatal(err)
		}
		lr := v.Vault.Record(t, k.prefix+"hydra")
		lr["name"] = "leaf"
		lr["certDER"] = leaf.Cert.Raw
		v.Vault.PutRecord(t, k.prefix+"leaf", lr)
		for name, why := range map[string]string{
			"copy":    "names another " + k.noun,
			"swapped": "holds a certificate of another key",
			"future":  "has format version 2",
			"junk":    "does not decode",
			"leaf":    "holds a certificate that is not a CA",
		} {
			_, err := s.Get(name)
			if want := k.tag + ": the CA record is unusable: " + k.prefix + name + " " + why; !errors.Is(err, k.Errors().Broken) || err.Error() != want {
				t.Errorf("%s: %v, want %q", name, err, want)
			}
		}
		v.FailGetOf = map[string]error{k.prefix + "other": errors.New("errSecInteractionNotAllowed")}
		_, err = s.Get("other")
		if want := k.tag + ": the vault refused to return the CA record: " + k.prefix + "other: errSecInteractionNotAllowed"; !errors.Is(err, k.Errors().Unreadable) || err.Error() != want {
			t.Fatalf("unreadable: %v", err)
		}
		_ = v.Vault.Put(k.prefix+"a:b", []byte("{}"))
		list, err := s.List()
		if err != nil {
			t.Fatal(err)
		}
		states := map[string]string{}
		var names []string
		for _, i := range list {
			names = append(names, i.Name)
			switch {
			case i.Unreadable:
				states[i.Name] = "unreadable"
			case i.Broken:
				states[i.Name] = "broken"
			default:
				states[i.Name] = "ok"
			}
			if strings.Contains(i.Problem, "PRIVATE") {
				t.Fatal("problem text")
			}
			if i.Name == "a:b" && i.Problem != "not a CA nazar made: its name is not "+k.article()+" "+k.noun+" name" {
				t.Errorf("foreign item: %q", i.Problem)
			}
		}
		if !slices.IsSorted(names) {
			t.Errorf("listed in name order: %v", names)
		}
		want := map[string]string{"a:b": "broken", "hydra": "ok", "other": "unreadable", "copy": "broken", "swapped": "broken", "future": "broken", "junk": "broken", "leaf": "broken"}
		if len(states) != len(want) {
			t.Errorf("states %v", states)
		}
		for n, st := range want {
			if states[n] != st {
				t.Errorf("%s: %s, want %s", n, states[n], st)
			}
		}
		nd, nv := len(p.Deleted), v.Trace.Count("Delete ")
		if err := s.Delete("other"); !errors.Is(err, k.Errors().Unreadable) || len(p.Deleted) != nd || v.Trace.Count("Delete ") != nv {
			t.Fatalf("delete of unreadable: %v", err)
		}
		v.FailGetOf = nil
		// The copy shares hydra's handle: its delete keeps hydra's key.
		if err := s.Delete("copy"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Get("hydra"); err != nil {
			t.Fatalf("hydra must survive the copy's delete: %v", err)
		}
		if _, err := hydra.Issue(p, leafFor("x", t0), t0, 0); err != nil {
			t.Fatalf("hydra's key must still sign: %v", err)
		}
	})
}

func TestStoreDeleteKeepsASharedKey(t *testing.T) {
	kinds(t, func(t *testing.T, k *Kind) {
		s, p, v := newStore(t, k)
		hydra, err := s.Create("hydra", platform.AccessWhenUnlocked)
		if err != nil {
			t.Fatal(err)
		}
		dup := v.Vault.Record(t, k.prefix+"hydra")
		dup["name"] = "dup"
		v.Vault.PutRecord(t, k.prefix+"dup", dup)
		if _, err := s.Get("dup"); err != nil {
			t.Fatalf("precondition: the duplicate reads: %v", err)
		}
		if err := s.Delete("dup"); err != nil {
			t.Fatal(err)
		}
		if len(p.Deleted) != 0 {
			t.Fatal("the key hydra uses must not be deleted")
		}
		if _, err := hydra.Issue(p, leafFor("x", t0), t0, 0); err != nil {
			t.Fatalf("hydra must still sign: %v", err)
		}
	})
}

// Another record the Vault won't return may carry the handle: the key is
// kept and the item removed.
func TestStoreDeleteKeepsTheKeyBesideAnUnreadableRecord(t *testing.T) {
	kinds(t, func(t *testing.T, k *Kind) {
		s, p, v := newStore(t, k)
		for _, n := range []string{"hydra", "other"} {
			if _, err := s.Create(n, platform.AccessWhenUnlocked); err != nil {
				t.Fatal(err)
			}
		}
		v.FailGetOf = map[string]error{k.prefix + "other": errors.New("errSecInteractionNotAllowed")}
		if err := s.Delete("hydra"); err != nil {
			t.Fatal(err)
		}
		if len(p.Deleted) != 0 {
			t.Fatal("a key another record may carry must not be deleted")
		}
		if _, err := s.Get("hydra"); !errors.Is(err, k.Errors().NotFound) {
			t.Fatalf("the item goes: %v", err)
		}
	})
}

func TestStoreKeepsAccess(t *testing.T) {
	kinds(t, func(t *testing.T, k *Kind) {
		s, _, v := newStore(t, k)
		if _, err := s.Create("bot", platform.AccessAfterFirstUnlock); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Create("hydra", platform.AccessWhenUnlocked); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]platform.Access{"bot": platform.AccessAfterFirstUnlock, "hydra": platform.AccessWhenUnlocked} {
			ca, err := s.Get(name)
			if err != nil || ca.Access != want || ca.Info().Access != want {
				t.Fatalf("Get(%s) = %+v, %v; want access %v", name, ca, err, want)
			}
		}
		if _, ok := v.Vault.Record(t, k.prefix+"hydra")["access"]; ok {
			t.Fatal("a when-unlocked record carries no access field")
		}
		m := v.Vault.Record(t, k.prefix+"hydra")
		m["access"] = 9
		v.Vault.PutRecord(t, k.prefix+"hydra", m)
		if _, err := s.Get("hydra"); !errors.Is(err, k.Errors().Broken) {
			t.Fatalf("access 9: %v", err)
		}
	})
}

// Security review: two creates of one name (or, where the kind's names
// allow it, of two names equal ignoring case) at once make one CA; the
// other is refused.
func TestStoreCreateIsSerialised(t *testing.T) {
	kinds(t, func(t *testing.T, k *Kind) {
		s, _, v := newStore(t, k)
		var wg sync.WaitGroup
		errs := make([]error, 2)
		second := "hydra"
		if k.valid("HYDRA") {
			second = "HYDRA"
		}
		for i, n := range []string{"hydra", second} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = s.Create(n, platform.AccessWhenUnlocked)
			}()
		}
		wg.Wait()
		ok := 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case !errors.Is(err, k.Errors().Exists):
				t.Fatal(err)
			}
		}
		if names, _ := v.List(""); ok != 1 || len(names) != 1 {
			t.Fatalf("one CA: %d made, %v", ok, names)
		}
	})
}

// Spec review: an item under the prefix whose name the kind can't make is
// listed as broken (main spec 9: listed, never used), in name order, and
// never read.
func TestStoreListsForeignItems(t *testing.T) {
	kinds(t, func(t *testing.T, k *Kind) {
		s, _, v := newStore(t, k)
		if _, err := s.Create("zeta", platform.AccessWhenUnlocked); err != nil {
			t.Fatal(err)
		}
		_ = v.Vault.Put(k.prefix+"a:b", []byte("{}"))
		if _, err := s.Create("alpha", platform.AccessWhenUnlocked); err != nil {
			t.Fatal(err)
		}
		list, err := s.List()
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, i := range list {
			names = append(names, i.Name)
			if i.Name == "a:b" && !i.Broken {
				t.Fatal("a foreign item is broken")
			}
		}
		if strings.Join(names, ",") != "a:b,alpha,zeta" {
			t.Fatalf("listed in order, foreign items included: %v", names)
		}
		if _, err := s.Get("a:b"); !errors.Is(err, k.Errors().InvalidName) {
			t.Fatalf("Get of a foreign name: %v", err)
		}
	})
}

// Two kinds over one Vault: neither lists, reads, deletes nor counts the
// other's records, and a name taken in one (ignoring case) is free in the
// other.
func TestKindsNeverCross(t *testing.T) {
	p := fake.NewSpy(t, t0)
	v := fake.NewSpyVault()
	kk, tk := k8sKind(), testKind()
	ks, ts := NewStore(kk, p, v, func() time.Time { return t0 }), NewStore(tk, p, v, func() time.Time { return t0 })
	kc, err := ks.Create("hydra", platform.AccessWhenUnlocked)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.Get("hydra"); !errors.Is(err, tk.Errors().NotFound) {
		t.Fatalf("the test kind reads k8s's record: %v", err)
	}
	if err := ts.Delete("hydra"); !errors.Is(err, tk.Errors().NotFound) {
		t.Fatalf("the test kind deletes k8s's record: %v", err)
	}
	tc, err := ts.Create("hydra", platform.AccessWhenUnlocked)
	if err != nil {
		t.Fatalf("a name of another kind is free: %v", err)
	}
	if _, err := ks.Create("HYDRA", platform.AccessWhenUnlocked); !errors.Is(err, kk.Errors().Exists) {
		t.Fatalf("case-folded within a kind: %v", err)
	}
	if tc.Cert.Subject.CommonName != "nazar test CA hydra" || kc.Cert.Subject.CommonName != "nazar k8s CA hydra" || bytes.Equal(tc.Handle, kc.Handle) {
		t.Fatal("each kind's CA has its own subject and key")
	}
	// An item of a third adapter, a copy of k8s's record, is nobody's here.
	raw, err := v.Vault.Get("k8s-ca/hydra")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Vault.Put("aws-ca/hydra", raw); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Store{ks, ts} {
		list, err := s.List()
		if err != nil || len(list) != 1 || list[0].Name != "hydra" || list[0].Broken {
			t.Fatalf("%s lists %+v %v", s.k.tag, list, err)
		}
	}
	if err := ts.Delete("hydra"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.Get("hydra"); err != nil {
		t.Fatalf("k8s's CA survives the test kind's delete: %v", err)
	}
	if _, err := kc.Issue(p, leafFor("x", t0), t0, 0); err != nil {
		t.Fatalf("k8s's key survives the test kind's delete: %v", err)
	}
	if _, err := v.Vault.Get("aws-ca/hydra"); err != nil {
		t.Fatal("another adapter's item is never deleted")
	}
	if names, _ := v.List(""); len(names) != 2 {
		t.Fatalf("left: %v", names)
	}
}
