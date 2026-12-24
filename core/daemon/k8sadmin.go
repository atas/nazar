package daemon

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/platform"
)

// The k8s management commands (k8s design 7): ca create and show, list and
// forget, over caadmin.go. ca create sets a context up on one login prompt
// (its CA, its config entry written as ssh-key create writes a key's; no
// program is pinned); forget is login-gated like ssh-key delete.
// nazar-agent never reads or writes a kubeconfig (the CLI adds and removes
// its entries), and never touches a cluster.

// k8sSetupSpec reads and checks ca create's arguments (k8s
// design): the context entry to write. The
// identity is the agent's own reading of the user: <short user name>-nazar,
// with no groups (a ClusterRoleBinding gives it its role; system:masters
// would bypass RBAC and could not be revoked). Each value is checked again
// by Parse when the entry is previewed.
func (d *Daemon) k8sSetupSpec(args map[string]string) (config.K8sContextSpec, error) {
	bad := func(what string) (config.K8sContextSpec, error) {
		return config.K8sContextSpec{}, control.NewProblem(control.CodeUsage, "k8s ca create: invalid %s", what)
	}
	s := config.K8sContextSpec{Name: args["name"],
		Cluster: cluster.Pin{Server: args["server"], CASHA256: args["caSHA256"], TLSServerName: args["tlsServerName"], ProxyURL: args["proxyURL"]}}
	if !config.ValidK8sContextName(s.Name) {
		return config.K8sContextSpec{}, control.NewProblem(control.CodeUsage, "invalid context name %s (letters, digits, . _ @ -)", cluster.Display(s.Name))
	}
	if norm, err := cluster.NormalizeServer(s.Cluster.Server); err != nil || norm != s.Cluster.Server {
		return bad("cluster server")
	}
	if kc := args["kubeconfig"]; kc != "" && (!filepath.IsAbs(kc) || filepath.Clean(kc) != kc) {
		return bad("kubeconfig path")
	}
	host, err := d.o.RunHost(d.o.UID)
	if err != nil {
		return config.K8sContextSpec{}, control.NewProblem(control.CodeError, "can't tell your user name, which the context's identity is made of: %v", err)
	}
	s.Identity = config.K8sIdentity{User: host.User + "-nazar"}
	if !config.ValidK8sSubject(s.Identity.User) {
		return config.K8sContextSpec{}, control.NewProblem(control.CodeError, "your user name %s can't make a Kubernetes user name (%s: letters, digits and . _ @ : + = / -)",
			cluster.Display(host.User), cluster.Display(s.Identity.User))
	}
	if _, err := config.AddK8sContext(nil, s); err != nil {
		return bad("cluster")
	}
	return s, nil
}

func samePin(k *config.K8sContext, s config.K8sContextSpec) bool {
	return k.Cluster == s.Cluster && k.Identity.User == s.Identity.User && slices.Equal(k.Identity.Groups, s.Identity.Groups)
}

// k8sCACreate sets a context up (createCA): its CA and its config entry
// (credential ca-cert, the cluster pin, identity <user>-nazar with no
// groups). No program is pinned: whatever runs the plugin receives the
// credential when the rules allow whoever called it (k8s design 2.1). The
// CA signs while the Mac is locked unless onlyWhenUnlocked is "true"
// (createAccess).
func (d *Daemon) k8sCACreate(args map[string]string, peer *caller.Chain, out control.Emitter) error {
	onlyWhenUnlocked, err := onlyWhenUnlockedArg("k8s ca create", args)
	if err != nil {
		return err
	}
	access := createAccess(platform.AuthNone, onlyWhenUnlocked)
	s, err := d.k8sSetupSpec(args)
	if err != nil {
		return err
	}
	name := s.Name
	return d.createCA(k8sKind, caSetup{
		name: name, access: access,
		same: func(c *config.Config) bool { return samePin(c.K8s[name], s) },
		add: func(data []byte, rule *config.RuleSpec) ([]byte, error) {
			s.Rule = rule
			return config.AddK8sContext(data, s)
		},
		lines: func(rule *config.RuleSpec, diff []string) []string {
			lines := []string{
				"The CA key is made in " + d.traits.Chip + ". A cluster that trusts its certificate accepts every certificate nazar mints for " + name + ".",
				accessLine(access, d.traits),
				"identity: CN=" + s.Identity.User + " (no groups: a ClusterRoleBinding gives it its role)",
				"server: " + s.Cluster.Server,
				// Security review: the whole fingerprint, as `openssl x509
				// -fingerprint -sha256` prints it on the node (for one certificate
				// the pinned hash is its SHA-256).
				"server CA: sha256 Fingerprint=" + colonHex(s.Cluster.CASHA256),
			}
			if s.Cluster.TLSServerName != "" {
				lines = append(lines, "tls-server-name: "+s.Cluster.TLSServerName)
			}
			if s.Cluster.ProxyURL != "" {
				lines = append(lines, "proxy-url: "+s.Cluster.ProxyURL)
			}
			lines = append(lines, "the program that runs the plugin (kubectl, helm, k9s …) gets the credential when the rules allow whoever ran it")
			if rule == nil {
				lines = append(lines, "no rule yet: every caller is blocked until one is added (nazar k8s rule add "+name+" …)")
			}
			lines = append(lines, diff...)
			if kc := args["kubeconfig"]; kc != "" {
				lines = append(lines, "then the CLI adds the context "+name+" and its cluster and user "+"nazar-"+name+" to "+cluster.Display(kc)+"; nothing there is changed")
			}
			return lines
		},
		reply: func() any { return d.k8sSetupObj(name) },
	}, peer, out)
}

// colonHex renders a hex hash as openssl does: upper case, a colon
// between bytes.
func colonHex(h string) string {
	h = strings.ToUpper(h)
	var b strings.Builder
	for i := 0; i+1 < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// k8sSetupObj is ca create's reply: the context, its CA with the
// certificate (the CLI prints the cluster steps with it).
func (d *Daemon) k8sSetupObj(name string) control.K8sContext {
	o := d.k8sObj(name, d.stager.Active())
	if pem := d.certPEM(k8sKind, name); pem != "" && o.CA != nil {
		o.CA.CertPEM = pem
	}
	return o
}

// k8sObj describes context name as c configures it and its CA as stored,
// with its state and the remedy for it. Its policy and warnings are the
// config the window shows and edits (the staged change when there is one),
// as for a key or a secret; a context with no entry there has no
// policy: it is refused to every caller.
func (d *Daemon) k8sObj(name string, c *config.Config) control.K8sContext {
	o := control.K8sContext{TypeMeta: control.Meta(control.KindK8sContext), Name: name, Rules: []string{}, Warnings: []string{}}
	if shown, staged := d.shownConfig(); shown.K8s[name] != nil {
		pol := entryRules(config.K8sEntry(name), shown, staged)
		o.Policy, o.Warnings = &pol, entryWarnings(d.stager.LastProblems(), "k8s.contexts.", name, shown.K8sNames())
	}
	if k, ok := c.K8s[name]; ok {
		o.Configured, o.Credential, o.TTLCert = true, string(k.Credential), k.TTLCert.String()
		o.Identity = &control.K8sIdentity{User: k.Identity.User, Groups: append([]string{}, k.Identity.Groups...)}
		o.Cluster = &control.K8sCluster{Server: k.Cluster.Server, CASHA256: k.Cluster.CASHA256, TLSServerName: k.Cluster.TLSServerName, ProxyURL: k.Cluster.ProxyURL}
		for _, r := range k.Rules {
			o.Rules = append(o.Rules, fmt.Sprintf("%d: %s", r.Index, r.Canonical()))
		}
		o.Rules = append(o.Rules, "fallback: "+c.K8sFallback(name).String())
	}
	st := d.caStatus(k8sKind, name, o.Configured)
	o.CA, o.State, o.CABroken, o.UnusableReason, o.Remedy = st.ca, st.state, st.broken, st.reason, st.remedy
	return o
}

// k8sList lists every configured context and every CA record.
func (d *Daemon) k8sList(out control.Emitter) error {
	c := d.stager.Active()
	names, err := d.caNames(k8sKind, c)
	if err != nil {
		return err
	}
	res := control.K8sContextList{TypeMeta: control.Meta(control.KindK8sContextList), Items: []control.K8sContext{}}
	for _, n := range names {
		res.Items = append(res.Items, d.k8sObj(n, c))
	}
	return out.Emit(res)
}

// k8sForget forgets a context (forgetCA). kubeconfig names the file the
// CLI removes nazar's entries from once this succeeds, for the prompt.
func (d *Daemon) k8sForget(args map[string]string, peer *caller.Chain, out control.Emitter) error {
	name, kc := args["name"], args["kubeconfig"]
	if !config.ValidK8sContextName(name) {
		return control.NewProblem(control.CodeUsage, "invalid context name %s", cluster.Display(name))
	}
	if kc != "" && (!filepath.IsAbs(kc) || filepath.Clean(kc) != kc) {
		return control.NewProblem(control.CodeUsage, "k8s forget: invalid kubeconfig path")
	}
	last := "The kubeconfig is not touched."
	if kc != "" {
		last = "Then the CLI removes nazar's entries for " + name + " from " + cluster.Display(kc) + "; nothing else there is changed."
	}
	return d.forgetCA(k8sKind, name, last, func() any { return d.k8sObj(name, d.stager.Active()) }, peer, out)
}
