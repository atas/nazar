package policy

import (
	"fmt"

	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/match"
	"github.com/atas/nazar/core/platform"
)

// The reasons a k8s request is blocked before its rules are read (k8s
// design 2.1, 2.2). They are the audit line's reason and pick the block
// warning's text.
const (
	ReasonK8sContext = "no such k8s context"
	ReasonK8sCaller  = "the program that ran nazar can't be identified"
	// ReasonK8sLeftoverClients: the context still has a clients: line.
	ReasonK8sLeftoverClients = "the context still has a clients: line, which is no longer used: remove it and approve the change"
	ReasonNoCluster          = "no cluster info: exec.provideClusterInfo must be true"
	ReasonCluster            = "cluster mismatch"
)

// EvaluateK8s decides a request for context name's credential (k8s design
// 2): c is the chain of the nazar CLI that asked (its peer is the CLI,
// checked by the control server: check 0), got the request's spec.cluster
// (nil when client-go sent none). In order: a context the config does not
// have, or one off for a leftover clients: line, is blocked; check 1, the CLI's parent (chain[1], whatever program it
// is: there is no client list) must be identified, as it is the receiver
// of every approval; check 2, got must be the recorded cluster; check 3,
// the first-match walk over the context's rules on whoever called that
// program (chain[2:]; the program itself when launchd started it:
// caller.Chain.Callers), else its own policy or defaults.fallback. A request
// blocked at check 1 or 2 never reads a rule. nil c is an unknown chain
// with no parent.
func (e *Engine) EvaluateK8s(name string, c *caller.Chain, got *cluster.Info) Outcome {
	en := config.K8sEntry(name)
	c, out := start(en, c)
	ctx := e.cfg.K8s[name]
	// A kind other than ca-cert never parses; refusing it here is defence.
	if ctx == nil || ctx.Credential != config.CredentialCACert {
		return e.block(out, ReasonK8sContext, c)
	}
	if ctx.LeftoverClients {
		return e.block(out, ReasonK8sLeftoverClients, c)
	}
	client, ok := e.client(c)
	if !ok {
		return e.block(out, ReasonK8sCaller, c)
	}
	// Check 2: the cluster the request names is the recorded one.
	if got == nil {
		out.Receiver = match.Identity(client)
		return e.block(out, ReasonNoCluster, c)
	}
	if err := ctx.Cluster.Match(*got); err != nil {
		out.Receiver = match.Identity(client)
		return e.block(out, ReasonCluster+": "+err.Error(), c)
	}
	// Check 3: the rules, on whoever called the client. The view keeps the
	// chain's app and session; the CLI is never matched, nor is the client
	// unless launchd started it (nothing called it: Callers), so a program
	// outside every allowed chain gets nothing, whatever it runs.
	return e.credential(out, en, c, match.Identity(client))
}

// credential is check 3 of a k8s or aws credential: the first-match walk
// over entry en's rules on whoever called the program that ran the CLI
// (caller.Chain.Callers), else its own policy or defaults.fallback, with
// the rule id bound to what the entry mints and receiver as who receives.
// The scope is the full chain's: when the client is its own session root
// (an app running kubectl with no shell between), the view has no root and
// every run would share the app's.
func (e *Engine) credential(out Outcome, en config.Entry, c *caller.Chain, receiver string) Outcome {
	p := e.cfg.EntryPolicy(en)
	e.first(&out, p.Rules, p.Fallback, p.Own != nil, c.Callers(), nil)
	out.RuleID = binding(e.cfg, en)(out.RuleID)
	out.Receiver = receiver
	e.scope(&out, c)
	return out
}

// start opens the decision of a k8s or aws credential request for entry
// en: c as a chain (nil is an unknown one) and the outcome so far.
func start(en config.Entry, c *caller.Chain) (*caller.Chain, Outcome) {
	c = caller.OrUnknown(c)
	return c, Outcome{Target: en.Target(), Key: en.Name, Unknown: c.Unknown}
}

// client is check 1 of k8s and aws: chain[1], the program that ran the
// nazar CLI, is a live, full record with an identity an approval can be
// remembered under (identified).
func (e *Engine) client(c *caller.Chain) (platform.ProcessInfo, bool) {
	if len(c.Procs) < 2 || !e.identified(c.Procs[1]) {
		return platform.ProcessInfo{}, false
	}
	return c.Procs[1], true
}

// block is out blocked for reason, before any rule is read.
func (e *Engine) block(out Outcome, reason string, c *caller.Chain) Outcome {
	out.Policy = config.Policy{Scope: config.ScopeUse, Gate: config.GateBlock}
	out.RuleID = FallbackRuleID(out.Target, out.Policy)
	out.Reason = reason
	e.scope(&out, c)
	return out
}

// identified reports whether p, the program that ran the nazar CLI, can
// receive a credential (check 1 of k8s and aws): a full record (not PID-only) whose code signature
// verified and gives it an identity (a team, or a cdhash for ad-hoc code
// such as Homebrew's), which is the receiver of the approval (match.Identity).
// Without code signing (NoCodeSigning) the identity is the file and its hash.
func (e *Engine) identified(p platform.ProcessInfo) bool {
	if p.Ref.IsPIDOnly() || p.Ref.IsZero() {
		return false
	}
	if e.NoCodeSigning {
		// No signature exists to verify: the file and its hash are the
		// identity (match.Identity gives "path:<path>#<hash>"), and a
		// record missing either has none.
		return p.Path != "" && len(p.Code.CDHash) > 0
	}
	return p.Code.Signed && (p.Code.Team() != "" || len(p.Code.CDHash) > 0)
}

// k8sRuleID binds a rule's (or the fallback's) id to what the context
// mints: an approved change of the cluster, the identity, the kind or
// ttl_cert gives every rule a new id, so approvals remembered for the old
// credential end on reload.
func k8sRuleID(id string, ctx *config.K8sContext) string {
	s := fmt.Sprintf("%q %q %q %q %q %q %d", ctx.Credential, ctx.Cluster.Server, ctx.Cluster.CASHA256, ctx.Cluster.TLSServerName,
		ctx.Cluster.ProxyURL, ctx.Identity.User, ctx.TTLCert)
	for _, g := range ctx.Identity.Groups {
		s += fmt.Sprintf(" O=%q", g)
	}
	return id + "@" + config.ShortHash(s)
}
