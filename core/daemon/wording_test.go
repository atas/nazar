package daemon

import (
	"strconv"

	"github.com/atas/nazar/core/keys"
)

// The wording tests name each kind's remedy and check by a short name, and
// take the macOS words without a daemon; production code calls
// vaultWords.remedy and vaultWords.checkFirst with the kind.

// keychainWords are macOS's.
var keychainWords = vaultWords{}

const (
	keyCheckFirst    = keychainCheck + keyCheckRest
	secretCheckFirst = keychainCheck + secretCheckRest
)

func deleteItem(item string) string   { return keychainWords.deleteItem(item) }
func keyRemedy(name string) string    { return keychainWords.keyRemedy(name) }
func secretRemedy(name string) string { return keychainWords.secretRemedy(name) }
func removeByHand(name string) string { return keychainWords.removeItemByHand(keys.VaultPrefix + name) }
func foreignItem(name string) string  { return strconv.QuoteToASCII(keys.VaultPrefix + name) }

func (w vaultWords) keyRemedy(name string) string    { return w.remedy(keyItem, name) }
func (w vaultWords) secretRemedy(name string) string { return w.remedy(secretItem, name) }
func (w vaultWords) k8sCARemedy(name string) string  { return w.remedy(&k8sKind.item, name) }
func (w vaultWords) awsCARemedy(name string) string  { return w.remedy(&awsKind.item, name) }
