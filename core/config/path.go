package config

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// PathUse is one path: matcher of a config with where it is used: the
// rules list it sits in ("ssh_agent.keys.github.rules[1].apps") or the
// apps: entry ("apps.mytool").
type PathUse struct {
	Path  string
	Where string
}

// PathMatchers lists every path: matcher of c, apps: entries first, then
// the rules of keys, secrets, k8s contexts and aws entries, each in name
// order. A rule that uses a named entry is not listed again.
func (c *Config) PathMatchers() []PathUse {
	var out []PathUse
	for _, n := range slices.Sorted(maps.Keys(c.Apps)) {
		if m := c.Apps[n]; m.Kind == MatchPath {
			out = append(out, PathUse{Path: m.Path, Where: "apps." + n})
		}
	}
	c.EachMatcher(func(entry, side string, r Rule, m Matcher) {
		if m.Kind == MatchPath && m.Name == "" {
			out = append(out, PathUse{Path: m.Path, Where: entry + ".rules[" + strconv.Itoa(r.Index) + "]." + side})
		}
	})
	return out
}

// HasPathMatchers reports whether any rule of c has a path: matcher.
func (c *Config) HasPathMatchers() bool {
	found := false
	c.EachMatcher(func(_, _ string, _ Rule, m Matcher) { found = found || m.Kind == MatchPath })
	return found
}

// DropPathMatchers takes every path: matcher out of c's rules, in place,
// as if it matched nothing: a matcher beside others goes, and a rule left
// with no apps:, or with a to: that had only path: matchers, goes too (it
// could match no request). Rule indexes are kept. It is how a config
// approved while path: matched nothing is held until it is approved again
// (configstage).
func (c *Config) DropPathMatchers() {
	c.eachRules(func(_ string, rules *[]Rule) {
		var kept []Rule
		for _, r := range *rules {
			hadTo := len(r.To) > 0
			r.Apps, r.To = withoutPaths(r.Apps), withoutPaths(r.To)
			if len(r.Apps) == 0 || (hadTo && len(r.To) == 0) {
				continue
			}
			kept = append(kept, r)
		}
		*rules = kept
	})
}

func withoutPaths(ms []Matcher) []Matcher {
	var out []Matcher
	for _, m := range ms {
		if m.Kind != MatchPath {
			out = append(out, m)
		}
	}
	return out
}

// EachMatcher calls f with every matcher of c's rules: the entries in
// eachRules' order, each entry's rules in order, a rule's apps: (side
// "apps") before its to: (side "to"). entry is the entry's config path
// ("ssh_agent.keys.github"). The matchers of the top-level apps: are not
// visited on their own, only where a rule uses them.
func (c *Config) EachMatcher(f func(entry, side string, r Rule, m Matcher)) {
	c.eachRules(func(entry string, rules *[]Rule) {
		if rules == nil {
			return
		}
		for _, r := range *rules {
			for _, m := range r.Apps {
				f(entry, "apps", r, m)
			}
			for _, m := range r.To {
				f(entry, "to", r, m)
			}
		}
	})
}

// eachRules calls f with every rules list of c and its config path, in
// name order: keys, secrets, k8s contexts, aws entries.
func (c *Config) eachRules(f func(path string, rules *[]Rule)) {
	for _, e := range c.Entries() {
		rules, _ := c.rulesOf(e)
		f(e.String(), rules)
	}
}

// SystemPath reports whether p, a clean absolute path, is on the macOS
// system volume (/System, /bin, /sbin, /usr outside /usr/local): Apple's
// programs, which sit in almost every caller chain, as Apple-signed
// matchers do.
func SystemPath(p string) bool {
	for _, d := range []string{"/System", "/bin", "/sbin", "/usr"} {
		if p == d || strings.HasPrefix(p, d+"/") {
			return !(p == "/usr/local" || strings.HasPrefix(p, "/usr/local/"))
		}
	}
	return false
}
