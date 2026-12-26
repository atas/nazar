package daemon

import (
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/platform"
)

// ConfigApplyCooldown is how long the daemon refuses to open another
// login prompt of its own (`nazar config apply`, `ssh-key create`,
// `ssh-key delete`, `trust`, and the background config prompt) after one
// ended denied, timed out or failed, so neither the control socket nor the
// config file can drive a prompt loop.
const ConfigApplyCooldown = 60 * time.Second

// maxSeenHashes bounds the memory a process rewriting the file without end
// can make the daemon hold; past it the set starts over, which can cost a
// second blocked line and warning for an old content, never a prompt while
// prompts are suppressed.
const maxSeenHashes = 4096

// PromptsVaultItem is the vault item that carries the config-prompt
// suppression and the cooldown across restarts. A same-user process
// can kill nazar-agent and let launchd relaunch it, so state that lived only
// in memory would hand it a fresh prompt per relaunch. The item is written
// when a prompt opens (so a process killed with the prompt on screen counts
// as not approved) and when it ends; it is removed once nothing is
// suppressed and no cooldown runs.
const PromptsVaultItem = "config/prompts"

// promptRecord is the vault item's content.
type promptRecord struct {
	Suppressed bool      `json:"suppressed"`
	Until      time.Time `json:"until"`
}

// errPromptOpen refuses a login prompt while another one is on screen.
var errPromptOpen = errors.New("an approval prompt is already open")

// cooldownError refuses a login prompt during the cooldown after one that
// ended without an approval.
type cooldownError struct{ left time.Duration }

func (e cooldownError) Error() string {
	return "the last approval prompt was denied, not answered, or approved after the file had changed; nazar can ask again in " + seconds(e.left)
}

// loginPrompts throttles every login prompt the daemon opens outside the
// agent socket: the background prompt for a staged config change and the
// prompts of the loosen commands (`config apply`, `ssh-key create`,
// `ssh-key delete`, `trust`, `trust --app`), which all look the same on
// screen (spec 4.8, 6, 8). The config file and the control socket are
// both open to any same-user process, which could otherwise keep a fresh
// prompt on screen for ever (a denial of service, and a lesson in approving
// by reflex). So:
//   - one such prompt is open at a time;
//   - a staged content hash is prompted for automatically at most once, and
//     never once a background prompt ended without its change being
//     applied: from then on only an approved `nazar config apply` turns the
//     automatic prompt back on;
//   - after any of these prompts ends denied, timed out, failed, or approved
//     without its change being applied (the file changed while it was
//     open), none of them opens for ConfigApplyCooldown.
//
// The suppression and the cooldown are kept in the vault (PromptsVaultItem),
// so a restart does not reset them; when the vault refuses to record an
// opening prompt, the prompt is not shown (a locked Keychain must not turn
// into an unthrottled prompt). Every vault write is made under mu, in the
// same step as the memory change it records: written after the unlock, a
// slow write (Keychain XPC) could land after a newer one and leave the vault
// describing an older state than memory, e.g. the Delete that ends an
// approved prompt erasing the record of the next prompt, claimed in that
// window, so that a kill-and-relaunch with it on screen finds no cooldown
// and no suppression. mu is a leaf lock and the vault never calls back, so
// holding it across the write only makes the other throttle calls wait. The
// sign prompts of the agent socket are governed by the rules and the
// approval cache instead.
type loginPrompts struct {
	vault   platform.Vault
	logf    func(string, ...any)
	timeout func() time.Duration // how long a prompt can stay open (the gate timeout); nil = unknown

	mu         sync.Mutex
	unreadable string              // why the vault item could not be read at load ("" = read, absent, or written since)
	seen       map[string]struct{} // config hashes prompted for or reported blocked since the active config last changed
	open       bool                // a login prompt is on screen
	suppressed bool                // no automatic config prompts until `nazar config apply` applies
	until      time.Time           // no login prompt before this
	blocked    int                 // contents blocked since the last applied config (the warning's count)
}

// load restores, at now, the suppression and cooldown a previous process
// left in the vault. A missing item means nothing is pending. An item that
// can't be read (an item of another build of nazar-agent, a locked keychain)
// or parsed is taken as suppressed (fail closed) and remembered in
// unreadable for `nazar status`: every claim must
// write the item first, so no login prompt opens until the user deletes it
// (or it reads again). The cooldown inherited is at most
// ConfigApplyCooldown from now: the record of a prompt that was open when
// the process died carries the prompt's whole timeout on top of the
// cooldown (claim), and a wall clock that jumped backwards since the write
// would otherwise turn any record into a lockout of hours, with `nazar
// config apply` refused until the clock catches up.
func (c *loginPrompts) load(now time.Time) {
	b, err := c.vault.Get(PromptsVaultItem)
	if errors.Is(err, platform.ErrNotFound) {
		return
	}
	var r promptRecord
	if err == nil {
		err = json.Unmarshal(b, &r)
	}
	if err != nil {
		c.logf("config: unreadable %s item, treating config prompts as suppressed: %v", PromptsVaultItem, err)
		r = promptRecord{Suppressed: true}
		c.mu.Lock()
		c.unreadable = err.Error()
		c.mu.Unlock()
	}
	if limit := now.Add(ConfigApplyCooldown); r.Until.After(limit) {
		r.Until = limit
	}
	c.mu.Lock()
	c.suppressed, c.until = r.Suppressed, r.Until
	c.mu.Unlock()
}

// unreadableReason is why the vault item could not be read at load, or ""
// once it was read, was absent, or has been written since.
func (c *loginPrompts) unreadableReason() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.unreadable
}

// persist writes r to the vault; a record that neither suppresses nor
// cools down removes the item. The caller holds mu (see loginPrompts).
func (c *loginPrompts) persist(r promptRecord, now time.Time) error {
	if !r.Suppressed && !r.Until.After(now) {
		if err := c.vault.Delete(PromptsVaultItem); err != nil && !errors.Is(err, platform.ErrNotFound) {
			return err
		}
		c.unreadable = ""
		return nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := c.vault.Put(PromptsVaultItem, b); err != nil {
		return err
	}
	c.unreadable = "" // the item now holds a record this build wrote
	return nil
}

// claim opens a login prompt at now(): it fails during the cooldown, while
// another one is on screen, and when the vault refuses to record the
// opening (then nothing is claimed). The record makes a relaunched process
// treat the prompt as not approved, with the cooldown counted from the
// latest moment the prompt can end (now + the gate timeout), not from now:
// a process killed with a long prompt on screen must relaunch into a
// cooldown however long the prompt had been open (load caps what it
// inherits at ConfigApplyCooldown). For a config prompt the record also
// suppresses the automatic prompts. The memory state is left alone, so an
// open prompt is still reported as open, not as denied. The returned claim
// is ended by its holder (loginClaim).
func (c *loginPrompts) claim(now func() time.Time, config bool) (*loginClaim, error) {
	at := now()
	until := at.Add(c.longest() + ConfigApplyCooldown)
	c.mu.Lock()
	defer c.mu.Unlock()
	if left := c.left(at); left > 0 {
		return nil, cooldownError{left}
	}
	if c.open {
		return nil, errPromptOpen
	}
	if err := c.persist(promptRecord{Suppressed: c.suppressed || config, Until: until}, at); err != nil {
		return nil, err
	}
	c.open = true
	return &loginClaim{c: c, config: config, now: now}, nil
}

// longest is how long a prompt claimed now can stay open: the gate
// timeout, or its built-in default when the throttle has no gate to ask.
func (c *loginPrompts) longest() time.Duration {
	if c.timeout != nil {
		if d := c.timeout(); d > 0 {
			return d
		}
	}
	return config.DefaultTimeout
}

// loginClaim is a claim on the login prompt (loginPrompts.claim), held by
// one command or background prompt and ended exactly once: by end once
// the prompt was shown (applied says whether the change it asked about
// took effect: only then is it an approval for the throttle), or by
// release when no prompt was shown after all. Every holder defers close
// right after claiming, so a claim left open by an early return after the
// approval (the config file became unreadable, the vault refused the
// write, the key could not be deleted) or by a panic is ended as not
// applied; otherwise the prompt would count as open for the rest of the
// process and every later login prompt would be refused as "already
// open", a denial of service any same-user process can arrange. A
// claim is used by one goroutine at a time.
type loginClaim struct {
	c      *loginPrompts
	config bool
	now    func() time.Time
	ended  bool
}

// end ends the claim of a prompt that was shown (loginPrompts.outcome).
func (l *loginClaim) end(applied bool) {
	if l.ended {
		return
	}
	l.ended = true
	l.c.outcome(applied, l.config, l.now())
}

// release ends the claim of a prompt that was never shown
// (loginPrompts.release).
func (l *loginClaim) release() {
	if l.ended {
		return
	}
	l.ended = true
	l.c.release(l.now())
}

// close is the deferred guard: a claim still open is ended as not applied.
func (l *loginClaim) close() { l.end(false) }

// release ends a claim whose prompt was never shown after all (the staged
// change moved on first): the vault goes back to the memory state.
func (c *loginPrompts) release(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.open = false
	if err := c.persist(promptRecord{Suppressed: c.suppressed, Until: c.until}, now); err != nil {
		c.logf("config: cannot record the prompt state in the vault: %v", err)
	}
}

// outcome ends a claim whose prompt was shown, in memory and in the vault.
// ok says the prompt was approved AND its change applied; anything else
// starts the cooldown, and for a config prompt suppresses the automatic
// prompts. An applied config lifts the suppression and forgets the contents
// seen so far (they were changes against the old config); another applied
// change leaves it alone. A vault that refuses the record of a failure
// leaves the one written when the prompt opened, which already cools down.
func (c *loginPrompts) outcome(ok, config bool, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.open = false
	switch {
	case ok && config:
		c.suppressed, c.until, c.blocked, c.seen = false, time.Time{}, 0, nil
	case !ok:
		c.until = now.Add(ConfigApplyCooldown)
		if config {
			c.suppressed = true
		}
	}
	if err := c.persist(promptRecord{Suppressed: c.suppressed, Until: c.until}, now); err != nil {
		c.logf("config: cannot record the prompt outcome in the vault: %v", err)
	}
}

// forget drops the contents seen so far: the active config changed under
// them (a tightening, an authenticated edit), so the same bytes staged
// again are a new change, to be prompted for or reported blocked once
// more. The suppression and the cooldown are untouched.
func (c *loginPrompts) forget() {
	c.mu.Lock()
	c.seen = nil
	c.mu.Unlock()
}

// see records hash as seen. It reports whether it was new, and whether the
// automatic prompts are suppressed, read in the same step.
func (c *loginPrompts) see(hash string) (fresh, suppressed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.seen[hash]; ok {
		return false, c.suppressed
	}
	if c.seen == nil || len(c.seen) >= maxSeenHashes {
		c.seen = map[string]struct{}{}
	}
	c.seen[hash] = struct{}{}
	return true, c.suppressed
}

// unsee forgets hash: it got no prompt and no report after all.
func (c *loginPrompts) unsee(hash string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.seen, hash)
}

// isOpen reports whether a login prompt is claimed or on screen.
func (c *loginPrompts) isOpen() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.open
}

// countBlocked counts one more content blocked since the last applied
// config and returns the count, for the warning.
func (c *loginPrompts) countBlocked() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.blocked++
	return c.blocked
}

// left is how long the cooldown still runs at now (0 = not at all), in
// whole seconds, rounded up. The caller holds mu.
func (c *loginPrompts) left(now time.Time) time.Duration {
	left := c.until.Sub(now)
	if left <= 0 {
		return 0
	}
	return (left + time.Second - 1).Truncate(time.Second)
}
