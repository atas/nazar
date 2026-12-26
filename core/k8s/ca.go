package k8s

import (
	"time"

	"github.com/atas/nazar/core/certs"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/platform"
)

// VaultPrefix is the Vault item prefix of the CA records: k8s-ca/<context>.
const VaultPrefix = "k8s-ca/"

// kind is the k8s contexts' CA records in the certificate engine
// (aws design 2).
var kind = certs.NewKind("k8s", VaultPrefix, "context", "nazar k8s CA ", config.ValidK8sContextName)

var (
	ErrExists      = kind.Errors().Exists
	ErrNotFound    = kind.Errors().NotFound
	ErrInvalidName = kind.Errors().InvalidName
	// ErrUnreadable: the Vault refused to return the record (an item of
	// another signature of the agent, a locked keychain; spec 9). Such a
	// record is never deleted by the store.
	ErrUnreadable = kind.Errors().Unreadable
	// ErrBroken: the record reads but can't be used (it names another
	// context, its certificate does not parse, is not a CA, or is not its
	// key's).
	ErrBroken = kind.Errors().Broken
)

// NewCAStore returns the store of the k8s contexts' CAs over p and v
// (certs.Store): names are compared ignoring letter case, as the context
// names in config are, and a record the Vault refuses to return is never
// deleted (ErrUnreadable; spec 9: a locked keychain reads like a lost item).
func NewCAStore(p platform.Platform, v platform.Vault, now func() time.Time) *certs.Store {
	return certs.NewStore(kind, p, v, now)
}
