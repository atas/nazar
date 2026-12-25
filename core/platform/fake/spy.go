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
	return RecordAs[map[string]any](t, v, item)
}

// RecordAs returns item's JSON record of v, parsed as an R (a package's
// own record type).
func RecordAs[R any](t T, v *Vault, item string) R {
	t.Helper()
	b, err := v.Get(item)
	if err != nil {
		t.Fatal(err)
	}
	var rec R
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	return rec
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

// Spy is a Fake that records what reaches the enclave and can misbehave
// the way a broken or hostile platform layer might. Set its fields before
// the calls they change.
type Spy struct {
	*Fake
	mu       sync.Mutex
	Purposes []platform.Purpose     // of every CreateKey, failed ones included
	Auths    []platform.AuthPolicy  // of every CreateKey, failed ones included
	Handles  [][]byte               // every handle CreateKey returned, in order
	Refs     []platform.ApprovalRef // of every Sign
	Signed   [][]byte               // the data of every Sign
	Deleted  [][]byte               // the handle of every DeleteKey

	CreateErr error                                                               // CreateKey fails with this
	WrongPub  bool                                                                // CreateKey returns another key's public key
	PubFunc   func(pub []byte) []byte                                             // rewrites the public key CreateKey returns
	WrongSig  bool                                                                // Sign signs with another key
	SignFunc  func(handle, data []byte, ref platform.ApprovalRef) ([]byte, error) // replaces Sign
	DeleteErr error                                                               // DeleteKey fails with this
	// Trace, when set, gets "CreateKey" and "DeleteKey" before the call can
	// fail: shared with a SpyVault, it shows the order of both.
	Trace *Trace

	live  map[string]bool // the handles created and not deleted
	other *ecdsa.PrivateKey
}

// NewSpy returns a Spy over a new Fake whose clock starts at now.
func NewSpy(t T, now time.Time) *Spy {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Spy{Fake: New(now), other: k, live: map[string]bool{}}
}

func (p *Spy) CreateKey(purpose platform.Purpose, auth platform.AuthPolicy, access platform.Access) ([]byte, []byte, error) {
	p.Trace.Add("CreateKey")
	p.mu.Lock()
	p.Purposes = append(p.Purposes, purpose)
	p.Auths = append(p.Auths, auth)
	p.mu.Unlock()
	if p.CreateErr != nil {
		return nil, nil, p.CreateErr
	}
	h, pub, err := p.Fake.CreateKey(purpose, auth, access)
	if err != nil {
		return nil, nil, err
	}
	p.mu.Lock()
	p.live[string(h)] = true
	p.Handles = append(p.Handles, append([]byte(nil), h...))
	p.mu.Unlock()
	if p.WrongPub {
		pub, _ = p.other.PublicKey.Bytes()
	}
	if p.PubFunc != nil {
		pub = p.PubFunc(pub)
	}
	return h, pub, nil
}

func (p *Spy) Sign(handle, data []byte, ref platform.ApprovalRef) ([]byte, error) {
	p.mu.Lock()
	p.Refs = append(p.Refs, ref)
	p.Signed = append(p.Signed, append([]byte(nil), data...))
	p.mu.Unlock()
	switch {
	case p.SignFunc != nil:
		return p.SignFunc(handle, data, ref)
	case p.WrongSig:
		sum := sha256.Sum256(data)
		return ecdsa.SignASN1(rand.Reader, p.other, sum[:])
	}
	return p.Fake.Sign(handle, data, ref)
}

func (p *Spy) DeleteKey(handle []byte) error {
	p.Trace.Add("DeleteKey")
	p.mu.Lock()
	p.Deleted = append(p.Deleted, append([]byte(nil), handle...))
	p.mu.Unlock()
	if p.DeleteErr != nil {
		return p.DeleteErr
	}
	err := p.Fake.DeleteKey(handle)
	if err == nil {
		p.mu.Lock()
		delete(p.live, string(handle))
		p.mu.Unlock()
	}
	return err
}

// Live is the number of enclave keys created through the Spy and not yet
// deleted through it.
func (p *Spy) Live() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.live)
}

// Linux is a platform describing itself as Linux.
type Linux struct{ platform.Platform }

func (Linux) Traits() platform.Traits { return platform.LinuxTraits }
