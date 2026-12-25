package daemon

import (
	"strings"
	"sync"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/control"
)

// keyUses remembers, per key, the last request the agent signed for
// (allowed or approved), from the audit events (Milestone 5: the Nazar
// window's "last used"). It lives in memory: since Nazar.app started.
type keyUses struct {
	mu sync.Mutex
	m  map[string]control.KeyUse
}

// record is the audit observer. Only the broker's sign decisions count:
// they carry a gate; control commands (key creation, deletion) don't.
func (u *keyUses) record(e audit.Event) {
	if e.Gate == "" || !strings.HasPrefix(e.Target, "ssh:") || (e.Decision != audit.Allowed && e.Decision != audit.Approved) {
		return
	}
	// The chain exactly as the audit line's chain= field has it (names
	// quoted, PIDs, identities, the deleted mark outside the name): joining
	// raw names would let a process named "a > b" read as two.
	chain := audit.FormatChain(e.Chain)
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.m == nil {
		u.m = map[string]control.KeyUse{}
	}
	u.m[strings.TrimPrefix(e.Target, "ssh:")] = control.KeyUse{Time: e.Time, Decision: string(e.Decision), App: e.App, Chain: chain}
}

// last returns the last use of key name, or nil.
func (u *keyUses) last(name string) *control.KeyUse {
	u.mu.Lock()
	defer u.mu.Unlock()
	if use, ok := u.m[name]; ok {
		return &use
	}
	return nil
}
