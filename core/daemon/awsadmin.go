package daemon

import (
	"fmt"

	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/platform"
)

// The aws management commands (aws design 8): ca create and show, list
// and forget, over caadmin.go as the k8s ones. nazar-agent never reads or
// writes ~/.aws and never calls AWS for setup.

// awsCACreate sets an entry up (createCA): its CA and its config entry
// (identity <user>-nazar, no ARNs yet). No program is pinned: whatever
// runs credential_process receives the credential when the rules allow
// whoever ran it (aws design 6.1).
func (d *Daemon) awsCACreate(args map[string]string, peer *caller.Chain, out control.Emitter) error {
	onlyWhenUnlocked, err := onlyWhenUnlockedArg("aws ca create", args)
	if err != nil {
		return err
	}
	access := createAccess(platform.AuthNone, onlyWhenUnlocked)
	name := args["name"]
	if !config.ValidAWSName(name) {
		return control.NewProblem(control.CodeUsage, "invalid aws entry name %s (letters, digits, . _ -)", awsDisplay(name))
	}
	host, err := d.o.RunHost(d.o.UID)
	if err != nil {
		return control.NewProblem(control.CodeError, "can't tell your user name, which the entry's identity is made of: %v", err)
	}
	s := config.AWSEntrySpec{Name: name, Identity: config.AWSIdentity{User: host.User + "-nazar"}}
	if !config.ValidAWSUser(s.Identity.User) {
		return control.NewProblem(control.CodeError, "your user name %s can't make the certificate's CN (%s: 1 to 61 of letters, digits and . _ @ : + = / -)",
			awsDisplay(host.User), awsDisplay(s.Identity.User))
	}
	return d.createCA(awsKind, caSetup{
		name: name, access: access,
		same: func(c *config.Config) bool { return c.AWS[name].Identity == s.Identity },
		add: func(data []byte, rule *config.RuleSpec) ([]byte, error) {
			s.Rule = rule
			return config.AddAWSEntry(data, s)
		},
		lines: func(rule *config.RuleSpec, diff []string) []string {
			lines := []string{
				"The CA key is made in " + d.traits.Chip + ". AWS accepts every certificate it issues for any role whose trust policy names its trust anchor.",
				accessLine(access, d.traits),
				"identity: CN=" + s.Identity.User,
				"the program that runs credential_process (the AWS CLI, an SDK, terraform …) gets the credential when the rules allow whoever ran it",
			}
			if rule == nil {
				lines = append(lines, "no rule yet: every caller is blocked until one is added (nazar aws rule add "+name+" …)")
			}
			lines = append(lines, "not connected yet: you add the trust anchor, profile and role ARNs once AWS trusts the CA")
			return append(lines, diff...)
		},
		reply: func() any { return d.awsSetupObj(name) },
	}, peer, out)
}

// awsSetupObj is ca create's reply: the entry, its CA with the certificate.
func (d *Daemon) awsSetupObj(name string) control.AWSEntry {
	o := d.awsObj(name, d.stager.Active())
	if pem := d.certPEM(awsKind, name); pem != "" && o.CA != nil {
		o.CA.CertPEM = pem
	}
	return o
}

// awsCAShow returns a CA with its certificate, read from the Vault record.
func (d *Daemon) awsCAShow(name string, out control.Emitter) error {
	if !config.ValidAWSName(name) {
		return control.NewProblem(control.CodeUsage, "invalid aws entry name %s", awsDisplay(name))
	}
	return d.showCA(awsKind, name, out)
}

// awsObj describes entry name as c configures it and its CA as stored,
// with its state and the remedy for it (as k8sObj).
func (d *Daemon) awsObj(name string, c *config.Config) control.AWSEntry {
	o := control.AWSEntry{TypeMeta: control.Meta(control.KindAWSEntry), Name: name, Rules: []string{}, Warnings: []string{}}
	if shown, staged := d.shownConfig(); shown.AWS[name] != nil {
		pol := entryRules(config.AWSRef(name), shown, staged)
		o.Policy, o.Warnings = &pol, entryWarnings(d.stager.LastProblems(), "aws.", name, shown.AWSNames())
	}
	e, ok := c.AWS[name]
	if ok {
		o.Configured, o.Duration = true, shortDuration(e.Duration)
		o.Identity = &control.AWSIdentity{User: e.Identity.User}
		o.TrustAnchorArn, o.ProfileArn, o.RoleArn, o.Region = e.TrustAnchorArn, e.ProfileArn, e.RoleArn, e.Region
		for _, r := range e.Rules {
			o.Rules = append(o.Rules, fmt.Sprintf("%d: %s", r.Index, r.Canonical()))
		}
		o.Rules = append(o.Rules, "fallback: "+c.AWSFallback(name).String())
	}
	st := d.caStatus(awsKind, name, o.Configured)
	if st.state == control.AWSStateOK && !e.Connected() {
		// Configured and a CA, no ARNs yet.
		st.state, st.remedy = control.AWSStateNotConnected, config.NotConnected(name)
	}
	o.CA, o.State, o.CABroken, o.UnusableReason, o.Remedy = st.ca, st.state, st.broken, st.reason, st.remedy
	return o
}

// awsList lists every configured entry and every CA record.
func (d *Daemon) awsList(out control.Emitter) error {
	c := d.stager.Active()
	names, err := d.caNames(awsKind, c)
	if err != nil {
		return err
	}
	res := control.AWSEntryList{TypeMeta: control.Meta(control.KindAWSEntryList), Items: []control.AWSEntry{}}
	for _, n := range names {
		res.Items = append(res.Items, d.awsObj(n, c))
	}
	return out.Emit(res)
}

// awsForget forgets an entry (forgetCA). AWS keeps trusting the CA's
// certificate until the trust anchor is disabled; nothing can be issued
// under it any more.
func (d *Daemon) awsForget(args map[string]string, peer *caller.Chain, out control.Emitter) error {
	name := args["name"]
	if !config.ValidAWSName(name) {
		return control.NewProblem(control.CodeUsage, "invalid aws entry name %s", awsDisplay(name))
	}
	return d.forgetCA(awsKind, name, "~/.aws/config is not touched; AWS keeps the trust anchor until you disable or delete it.",
		func() any { return d.awsObj(name, d.stager.Active()) }, peer, out)
}
