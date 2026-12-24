package config

import (
	"errors"
	"strings"
)

// AWSEntrySpec is the entry `nazar aws ca create` writes (aws design 8).
type AWSEntrySpec struct {
	Name     string
	Identity AWSIdentity
	Rule     *RuleSpec // the terminal app's login rule; nil = none
}

// AddAWSEntry returns src with a new aws entry: the identity, the entry's
// own gate block, plus rule when it is not nil (as `ssh-key create` and
// AddK8sContext write theirs). No ARNs: the entry is connected by hand once
// AWS trusts the CA (aws design 10, step 4). The default duration is not
// written, and nothing names a program that receives the credential.
// Comments and everything already there are kept; an aws section that is
// not a mapping, a name already present (ignoring letter case) or anything
// Parse would refuse in the entry is an error.
func AddAWSEntry(src []byte, s AWSEntrySpec) ([]byte, error) {
	e := AWSRef(s.Name)
	if err := e.valid(); err != nil {
		return nil, err
	}
	if !ValidAWSUser(s.Identity.User) {
		return nil, errors.New("config: invalid identity user")
	}
	entry := mapNode(str("identity"), mapNode(str("user"), str(s.Identity.User)), str("gate"), str(string(GateBlock)))
	return addEntry(src, e, strings.EqualFold, entry, s.Rule)
}

// RemoveAWSEntry returns src without aws.<name> (exact name), what `nazar
// aws forget` writes; comments elsewhere are kept.
func RemoveAWSEntry(src []byte, name string) ([]byte, error) {
	return removeEntry(src, AWSRef(name))
}
