// Package vaultrec is what the key registry and the secret store do the
// same way with their Vault records: one item per name under a prefix, each
// holding the handle of its own enclave key.
package vaultrec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
	names, err := r.Vault.List(r.Prefix)
	if err != nil {
		return false, fmt.Errorf("%s: list vault: %w", r.Tag, err)
	}
	for _, n := range names {
		if !strings.HasPrefix(n, r.Prefix) || n == r.Prefix+name {
			continue
		}
		b, err := r.Vault.Get(n)
		if errors.Is(err, platform.ErrNotFound) {
			continue // deleted between List and Get
		}
		if err != nil {
			return false, fmt.Errorf("%s: read vault item %s: %w", r.Tag, n, err)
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

// Discard deletes a freshly created enclave key after a failed create and
// returns cause, joined with the delete error if that fails too.
func (r Records) Discard(handle []byte, cause error) error {
	if err := r.Platform.DeleteKey(handle); err != nil && !errors.Is(err, platform.ErrNotFound) {
		return errors.Join(cause, fmt.Errorf("%s: delete orphaned %s key: %w", r.Tag, r.chip(), err))
	}
	return cause
}

func (r Records) chip() string { return platform.TraitsOf(r.Platform).KeyChip() }
