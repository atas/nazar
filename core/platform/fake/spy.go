package fake

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"github.com/atas/nazar/core/platform"
)

// T is what the spies' helpers need of a *testing.T.
type T interface {
	Helper()
	Fatal(args ...any)
}

// Trace is a call log a SpyVault and a platform spy can share, so a test
// can check the order of their calls. A nil Trace records nothing.
type Trace struct {
	mu    sync.Mutex
	calls []string
}

// Add records one call.
func (t *Trace) Add(call string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.calls = append(t.calls, call)
	t.mu.Unlock()
}

// Calls returns the calls so far, in order.
func (t *Trace) Calls() []string {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.calls...)
}

// Count is the number of calls that start with prefix.
func (t *Trace) Count(prefix string) int {
	n := 0
	for _, c := range t.Calls() {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// Reset forgets the calls so far.
func (t *Trace) Reset() {
	t.mu.Lock()
	t.calls = nil
	t.mu.Unlock()
}

// SpyVault is a Vault whose reads, listings and deletes can be made to fail
// (a locked keychain, another build's item; Put failures come from
// Vault.FailPut) and which writes "Put <name>" and "Delete <name>" to
// Trace, before the call can fail. The Vault beneath stays reachable as
// .Vault, without the failures and the trace.
type SpyVault struct {
	*Vault
	FailGet    error            // every Get fails with this
	FailGetOf  map[string]error // Get of these names (with prefix) fails; the rest work
	FailList   error
	FailDelete error
	Trace      *Trace
}

// NewSpyVault returns a SpyVault over an empty Vault, with a Trace.
func NewSpyVault() *SpyVault { return &SpyVault{Vault: NewVault(), Trace: &Trace{}} }

func (v *SpyVault) Get(name string) ([]byte, error) {
	if v.FailGet != nil {
		return nil, v.FailGet
	}
	if err := v.FailGetOf[name]; err != nil {
		return nil, err
	}
	return v.Vault.Get(name)
}

func (v *SpyVault) Put(name string, value []byte) error {
	v.Trace.Add("Put " + name)
	return v.Vault.Put(name, value)
}

func (v *SpyVault) List(prefix string) ([]string, error) {
	if v.FailList != nil {
		return nil, v.FailList
	}
	return v.Vault.List(prefix)
}

func (v *SpyVault) Delete(name string) error {
	v.Trace.Add("Delete " + name)
	if v.FailDelete != nil {
		return v.FailDelete
	}
	return v.Vault.Delete(name)
}

// Record returns item's JSON record as a map, for a test to change.
func (v *Vault) Record(t T, item string) map[string]any {
	t.Helper()
	b, err := v.Get(item)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// PutRecord stores m as item's JSON record.
func (v *Vault) PutRecord(t T, item string, m map[string]any) {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(item, b); err != nil {
		t.Fatal(err)
	}
}

// Spy is a Fake that records what reaches the enclave and can misbehave.
type Spy struct {
	*Fake
	mu       sync.Mutex
	Refs     []platform.ApprovalRef // of every Sign
	Signed   [][]byte               // the data of every Sign
	Deleted  [][]byte               // the handle of every DeleteKey
	WrongPub bool                   // CreateKey returns another key's public key
	WrongSig bool                   // Sign signs with another key
	other    *ecdsa.PrivateKey
}

// NewSpy returns a Spy over a new Fake whose clock starts at now.
func NewSpy(t T, now time.Time) *Spy {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Spy{Fake: New(now), other: k}
}

func (p *Spy) CreateKey(purpose platform.Purpose, auth platform.AuthPolicy, access platform.Access) ([]byte, []byte, error) {
	h, pub, err := p.Fake.CreateKey(purpose, auth, access)
	if err == nil && p.WrongPub {
		pub, _ = p.other.PublicKey.Bytes()
	}
	return h, pub, err
}

func (p *Spy) Sign(handle, data []byte, ref platform.ApprovalRef) ([]byte, error) {
	p.mu.Lock()
	p.Refs = append(p.Refs, ref)
	p.Signed = append(p.Signed, append([]byte(nil), data...))
	bad := p.WrongSig
	p.mu.Unlock()
	if bad {
		sum := sha256.Sum256(data)
		return ecdsa.SignASN1(rand.Reader, p.other, sum[:])
	}
	return p.Fake.Sign(handle, data, ref)
}

func (p *Spy) DeleteKey(handle []byte) error {
	p.mu.Lock()
	p.Deleted = append(p.Deleted, append([]byte(nil), handle...))
	p.mu.Unlock()
	return p.Fake.DeleteKey(handle)
}
