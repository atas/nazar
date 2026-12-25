// Package vaultrec is what the key registry and the secret store do the
// same way with their Vault records: one item per name under a prefix, each
// holding the handle of its own enclave key. The CA store shares the walk
// that finds a handle two records carry (HandleShared).
package vaultrec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/atas/nazar/core/platform"
)

// Records is the records of one kind: Prefix is their Vault name prefix
// ("ssh-key/"), Tag the package name its errors start with ("keys") and
// ErrExists what CheckFree returns for a name that is taken.
type Records struct {
	Platform  platform.Platform
	Vault     platform.Vault
	Prefix    string
	Tag       string
	ErrExists error
}

// Names lists the names that have a record, without the prefix.
func (r Records) Names() ([]string, error) {
	items, err := r.Vault.List(r.Prefix)
	if err != nil {
		return nil, fmt.Errorf("%s: list vault: %w", r.Tag, err)
	}
	var names []string
	for _, n := range items {
		if strings.HasPrefix(n, r.Prefix) {
			names = append(names, strings.TrimPrefix(n, r.Prefix))
		}
	}
	return names, nil
}

// List is the info of every record in name order: get's for each name, a
// record that is notFound by then left out (deleted meanwhile) and any
// other error made an info by broken. Only a Vault whose listing fails is
// an error.
func List[I any](r Records, notFound error, get func(name string) (I, error), broken func(name string, err error) I) ([]I, error) {
	names, err := r.Names()
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	out := make([]I, 0, len(names))
	for _, name := range names {
		info, err := get(name)
		switch {
		case errors.Is(err, notFound):
			continue
		case err != nil:
			info = broken(name, err)
		}
		out = append(out, info)
	}
	return out, nil
}

// Problem is what makes the record read for name unusable, or "": it
// names another record (recName), has no handle of the chip, or an auth
// policy or access nazar never writes.
func Problem(name, recName string, handle []byte, auth platform.AuthPolicy, access platform.Access, chip string) string {
	switch {
	case recName != name:
		return "record name does not match"
	case len(handle) == 0:
		return "no " + chip + " handle"
	case !auth.Valid():
		return "unknown auth policy " + auth.String()
	case !access.Valid():
		return "unknown access " + access.String()
	}
	return ""
}

// CheckFree reports ErrExists when name, or a name differing only in letter
// case, is taken (names become file names on a case-insensitive file
// system). A Vault that cannot be read is an error: the caller must not
// guess.
func (r Records) CheckFree(name string) error {
	if _, err := r.Vault.Get(r.Prefix + name); err == nil {
		return r.ErrExists
	} else if !errors.Is(err, platform.ErrNotFound) {
		return fmt.Errorf("%s: read vault: %w", r.Tag, err)
	}
	names, err := r.Vault.List(r.Prefix)
	if err != nil {
		return fmt.Errorf("%s: list vault: %w", r.Tag, err)
	}
	for _, n := range names {
		if strings.EqualFold(strings.TrimPrefix(n, r.Prefix), name) {
			return r.ErrExists
		}
	}
	return nil
}

// HandleShared reports whether a record other than name's carries the same
// enclave handle. Any record whose handle reads counts, broken or not: a
// duplicated or corrupted Keychain item (a restore, a migration) must never
// let deleting it wipe a different, working key. A Vault that cannot be
// read is an error, so a delete never guesses.
func (r Records) HandleShared(name string, handle []byte) (bool, error) {
	shared, err := HandleShared(r.Vault, r.Prefix, name, handle)
	var u *Unreadable
	switch {
	case errors.As(err, &u):
		return false, fmt.Errorf("%s: read vault item %s: %w", r.Tag, u.Item, u.Err)
	case err != nil:
		return false, fmt.Errorf("%s: list vault: %w", r.Tag, err)
	}
	return shared, nil
}

// Unreadable is HandleShared's error for a record the Vault lists and
// would not return: the caller decides what that means for the key.
type Unreadable struct {
	Item string
	Err  error
}

func (u *Unreadable) Error() string { return "read vault item " + u.Item + ": " + u.Err.Error() }
func (u *Unreadable) Unwrap() error { return u.Err }

// HandleShared is the walk behind Records.HandleShared, for the CA store
// too: whether an item under prefix other than prefix+name carries handle.
// Its errors are the Vault's List error as it is, or an *Unreadable.
func HandleShared(v platform.Vault, prefix, name string, handle []byte) (bool, error) {
	names, err := v.List(prefix)
	if err != nil {
		return false, err
	}
	for _, n := range names {
		if !strings.HasPrefix(n, prefix) || n == prefix+name {
			continue
		}
		b, err := v.Get(n)
		if errors.Is(err, platform.ErrNotFound) {
			continue // deleted between List and Get
		}
		if err != nil {
			return false, &Unreadable{Item: n, Err: err}
		}
		var other struct {
			Handle []byte `json:"handle"`
		}
		if json.Unmarshal(b, &other) == nil && bytes.Equal(other.Handle, handle) {
			return true, nil
		}
	}
	return false, nil
}

// FreeKey deletes the enclave key of name's record unless another record
// carries its handle; a key already gone is not an error.
func (r Records) FreeKey(name string, handle []byte) error {
	shared, err := r.HandleShared(name, handle)
	if err != nil || shared {
		return err
	}
	if err := r.Platform.DeleteKey(handle); err != nil && !errors.Is(err, platform.ErrNotFound) {
		return fmt.Errorf("%s: delete %s key: %w", r.Tag, r.chip(), err)
	}
	return nil
}

// CreateKey makes the enclave key of a new record. A chip that is locked
// is platform.Locked with the caller's sentence, locked; any other failure
// is wrapped as "<tag>: create <chip> key".
func (r Records) CreateKey(purpose platform.Purpose, auth platform.AuthPolicy, access platform.Access, locked string) (handle, pub []byte, err error) {
	handle, pub, err = r.Platform.CreateKey(purpose, auth, access)
	if errors.Is(err, platform.ErrLocked) {
		return nil, nil, platform.Locked(locked)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%s: create %s key: %w", r.Tag, r.chip(), err)
	}
	return handle, pub, nil
}

// Discard deletes a freshly created enclave key after a failed create and
// returns cause, joined with the delete error if that fails too.
func (r Records) Discard(handle []byte, cause error) error {
	if err := r.Platform.DeleteKey(handle); err != nil && !errors.Is(err, platform.ErrNotFound) {
		return errors.Join(cause, fmt.Errorf("%s: delete orphaned %s key: %w", r.Tag, r.chip(), err))
	}
	return cause
}

func (r Records) chip() string { return platform.TraitsOf(r.Platform).KeyChip() }
