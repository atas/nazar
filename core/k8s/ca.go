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

// Errors are the errors of the k8s contexts' CA records.
var Errors = kind.Errors()

// NewCAStore returns the store of the k8s contexts' CAs over p and v
// (certs.Store): names are compared ignoring letter case, as the context
// names in config are, and a record the Vault refuses to return is never
// deleted (Errors.Unreadable; spec 9: a locked keychain reads like a lost item).
func NewCAStore(p platform.Platform, v platform.Vault, now func() time.Time) *certs.Store {
	return certs.NewStore(kind, p, v, now)
}
