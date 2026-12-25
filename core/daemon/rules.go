package daemon

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/configstage"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/keys"
)

// The commands the Nazar window needs from the CLI (spec 6, 6.1): a key's rules, the top-level apps, and edits of config.yaml that go
// through the usual staging. The window runs the CLI and nothing else, so
// everything it shows or changes is here, for people and agents too.

// shownConfig is the config whose rules `ssh-key rules`, `ssh-key list`
// and `apps list` show, and that config.edit edits: the staged change when
// there is one (it is what config.yaml says now), else the one in force.
func (d *Daemon) shownConfig() (*config.Config, bool) {
	if p, ok := d.stager.Pending(); ok {
		return p.Config, true
	}
	return d.stager.Active(), false
}

func policyInfo(p config.Policy) control.PolicyInfo {
	pi := control.PolicyInfo{Scope: string(p.Scope), Gate: string(p.Gate)}
	if p.Expire > 0 {
		pi.Expire = config.FormatDuration(p.Expire)
	}
	return pi
}

// matcherInfo describes m; Ref is how `--apps`/`--to` write it.
func matcherInfo(m config.Matcher) control.MatcherInfo {
	mi := control.MatcherInfo{Name: m.Name, Kind: string(m.Kind), Team: m.Team, ID: m.ID, Path: m.Path, Command: m.Command}
	switch {
	case m.Name != "":
		mi.Ref = m.Name
	case m.Kind == config.MatchApp:
		mi.Ref = "app:" + m.ID
	case m.Kind == config.MatchSigned && m.ID != "":
		mi.Ref = "signed:" + m.Team + ":" + m.ID
	case m.Kind == config.MatchSigned:
		mi.Ref = "signed:" + m.Team
	case m.Kind == config.MatchPath:
		mi.Ref = "path:" + m.Path
	}
	return mi
}

func matcherInfos(ms []config.Matcher) []control.MatcherInfo {
	out := []control.MatcherInfo{}
	for _, m := range ms {
		out = append(out, matcherInfo(m))
	}
	return out
}

// entryRules is the rules of e (an SSH key, a secret or a k8s context) in
// c: its rules, its own policy and the fallback for callers no rule
// matches.
func entryRules(e config.Entry, c *config.Config, staged bool) control.SSHKeyRules {
	r := control.SSHKeyRules{TypeMeta: control.Meta(control.KindSSHKeyRules), Name: e.Name, Staged: staged,
		ConfigHash: contentHash(c.Raw), Rules: []control.RuleInfo{}, FallbackSource: "defaults.fallback"}
	p := c.EntryPolicy(e)
	r.Fallback = policyInfo(p.Fallback)
	if !p.Configured {
		return r
	}
	r.Configured = true
	for _, rule := range p.Rules {
		r.Rules = append(r.Rules, control.RuleInfo{Index: rule.Index, Apps: matcherInfos(rule.Apps), To: matcherInfos(rule.To),
			Policy: policyInfo(rule.Policy)})
	}
	if p.Own != nil {
		o := policyInfo(*p.Own)
		r.Own, r.FallbackSource = &o, p.OwnSource
	}
	return r
}

// shownPolicy is the rules of e, a secret, a k8s context or an aws entry,
// in the config the window shows (shownConfig), and the parse warnings
// about its own entry; names lists the entries of e's section. The policy
// of an entry that config lacks has Configured false.
func (d *Daemon) shownPolicy(e config.Entry, names func(*config.Config) []string) (*control.SSHKeyRules, []string) {
	shown, staged := d.shownConfig()
	pol := entryRules(e, shown, staged)
	section := strings.TrimSuffix(e.String(), e.Name)
	return &pol, entryWarnings(d.stager.LastProblems(), section, e.Name, names(shown))
}

// sshKeyRules is `nazar ssh-key rules <name>`: for a key that exists, has
// a config entry, or both.
func (d *Daemon) sshKeyRules(name string, out control.Emitter) error {
	if !config.ValidKeyName(name) {
		return control.NewProblem(control.CodeUsage, "invalid key name %q", name)
	}
	c, staged := d.shownConfig()
	r := entryRules(config.KeyEntry(name), c, staged)
	if !r.Configured {
		if _, err := d.keys.Get(name); errors.Is(err, keys.ErrNotFound) {
			return control.NewProblem(control.CodeError, "no SSH key or config entry named %q", name)
		}
	}
	return out.Emit(r)
}

// keyWarnings is what config check and status say about key k: its Secure
// Enclave protection against its gates, and the warnings Parse gave about
// its entry (a rule that can never match, a field that is ignored).
func (d *Daemon) keyWarnings(k keys.Info, c *config.Config) []string {
	w := []string{}
	if !k.Broken {
		if msg := presenceAdvice(d.traits, c, k.Name, k.Auth); msg != "" {
			w = append(w, msg)
		}
	}
	prefix := "ssh_agent.keys." + k.Name
	for _, p := range d.stager.LastProblems() {
		if p.Severity == config.SevWarning && (p.Path == prefix || strings.HasPrefix(p.Path, prefix+".")) {
			w = append(w, p.Message)
		}
	}
	return w
}

// appsList is `nazar apps list`: the top-level apps: of the shown config,
// with pins, problems and the rules that use each.
func (d *Daemon) appsList(out control.Emitter) error {
	c, staged := d.shownConfig()
	res := control.AppList{TypeMeta: control.Meta(control.KindAppList), Staged: staged, ConfigHash: contentHash(c.Raw), Items: []control.AppEntry{}}
	problems := map[string]configstage.AppProblem{}
	for _, p := range configstage.AppProblems(c, d.trust, d.o.Platform) {
		problems[p.BundleID] = p
	}
	entry := func(name string, m config.Matcher, used []string) control.AppEntry {
		e := control.AppEntry{Name: name, Matcher: matcherInfo(m), UsedBy: append([]string{}, used...)}
		switch m.Kind {
		case config.MatchApp:
			if team, ok := d.trust.PinnedTeam(m.ID); ok {
				e.PinnedTeam = team
			}
			if p, ok := problems[m.ID]; ok {
				e.Problem, e.Fix = p.Reason, p.Fix
			}
		}
		return e
	}
	used := usedBy(c)
	for _, n := range slices.Sorted(maps.Keys(c.Apps)) {
		res.Items = append(res.Items, entry(n, c.Apps[n], used[n]))
	}
	// Then the matchers written inline in rules, once each, in key and rule
	// order (a config without top-level apps: is the common case).
	inline, order := map[string][]string{}, []config.Matcher{}
	for _, u := range ruleUses(c) {
		if u.m.Name != "" || (u.m.Kind != config.MatchApp && u.m.Kind != config.MatchSigned && u.m.Kind != config.MatchPath) {
			continue
		}
		k := u.m.Canonical()
		if _, seen := inline[k]; !seen {
			order = append(order, u.m)
		}
		inline[k] = append(inline[k], u.where)
	}
	for _, m := range order {
		res.Items = append(res.Items, entry("", m, inline[m.Canonical()]))
	}
	return out.Emit(res)
}

// usedBy maps each apps: name to the rules that use it ("github rule 1",
// "secret NOTES rule 2 (to)"), in the order of ruleUses.
func usedBy(c *config.Config) map[string][]string {
	out := map[string][]string{}
	for _, u := range ruleUses(c) {
		if u.m.Name != "" {
			out[u.m.Name] = append(out[u.m.Name], u.where)
		}
	}
	return out
}

// ruleUse is one matcher of one rule, and how the Apps list names that rule.
type ruleUse struct {
	m     config.Matcher
	where string
}

// ruleUses lists every matcher of every rule: the keys' ("github rule 1"),
// then the secrets' ("secret NOTES rule 1"), the k8s contexts' ("k8s hydra
// rule 1") and the aws entries' ("aws dev rule 1"), sorted by name, a rule's
// apps: before its to: ("... (to)"). The same name may be a key and a secret,
// hence the prefix.
func ruleUses(c *config.Config) []ruleUse {
	var out []ruleUse
	add := func(owner string, rules []config.Rule) {
		for _, r := range rules {
			for _, m := range r.Apps {
				out = append(out, ruleUse{m, fmt.Sprintf("%s rule %d", owner, r.Index)})
			}
			for _, m := range r.To {
				out = append(out, ruleUse{m, fmt.Sprintf("%s rule %d (to)", owner, r.Index)})
			}
		}
	}
	for _, e := range c.Entries() {
		owner := e.Name
		if !e.IsKey() {
			owner = strings.Replace(e.Target(), ":", " ", 1)
		}
		add(owner, c.EntryPolicy(e).Rules)
	}
	return out
}
