package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
)

// Shell completion: `nazar __complete <args>` (cobra's protocol, run by the
// script `nazar completion <shell>` prints). It never runs a command and
// never prompts. The names it offers come from nazar-agent through
// completionCommands only, the read-only list calls of `nazar ssh-key
// list`, `secret list`, `k8s list`, `aws list` and `apps list`, over the same verified
// control socket, each bounded by completionTimeout; any error (no agent,
// a refused peer, a timeout, a malformed reply) offers no names and prints
// nothing. It reads no file, runs no program (no ssh -G, no git), writes
// nothing and stages nothing.

// completionTimeout bounds each list call, so a stalled agent can't hang
// the shell.
const completionTimeout = 500 * time.Millisecond

// completionCommands are the only control commands completion sends:
// read-only lists (TestCompletionSendsOnlyReadOnlyLists).
var completionCommands = map[string]string{
	control.CmdSSHKeyList: control.KindSSHKeyList,
	control.CmdSecretList: control.KindSecretList,
	control.CmdK8sList:    control.KindK8sContextList,
	control.CmdAWSList:    control.KindAWSEntryList,
	control.CmdAppsList:   control.KindAppList,
}

// complete serves `nazar __complete …`: cobra's completion of args, on
// stdout, nothing on stderr. Exit 0 always: the shell reads stdout only.
func (a *app) complete(args []string) int {
	defer func(w io.Writer) { a.stderr = w }(a.stderr)
	a.stderr = io.Discard // the NAZAR_TEST_PEER warning, say
	// cobra appends its debug lines to this file when it is set.
	os.Unsetenv("BASH_COMP_DEBUG_FILE")
	root := a.commands(true)
	root.SetArgs(args)
	root.SetOut(a.stdout)
	root.SetErr(io.Discard)
	root.SetIn(strings.NewReader(""))
	_ = root.Execute()
	return control.ExitOK
}

// completionList sends one read-only list call and decodes its reply into
// out; false on any error.
func (a *app) completionList(cmd string, out any) bool {
	kind, ok := completionCommands[cmd]
	if !ok {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), completionTimeout)
	defer cancel()
	return a.client().Call(ctx, control.NewRequest(cmd, nil), kind, out) == nil
}

// completionText is a reply string as a completion description: one line,
// no tab (cobra's separator), escaped as the human views escape it.
func completionText(s string) string {
	return strings.ReplaceAll(term(s), "\t", " ")
}

// entry is one key, secret, context or aws entry as completion sees it:
// its name, its description (with the tab that starts it, or empty) and
// its rules.
type entry struct {
	name, desc string
	policy     *control.SSHKeyRules
}

// listEntries is a ruleTarget's entries: one read-only list call, each
// item turned into an entry. Nothing on any error.
func listEntries[L, T any](a *app, cmd string, items func(*L) []T, toEntry func(T) entry) []entry {
	var l L
	if !a.completionList(cmd, &l) {
		return nil
	}
	var out []entry
	for _, item := range items(&l) {
		out = append(out, toEntry(item))
	}
	return out
}

// names offers t's names, and only those its validator accepts: a reply is
// never trusted to be one word for the shell.
func (a *app) names(t ruleTarget) []string {
	var out []string
	for _, e := range t.entries(a) {
		if t.valid(e.name) {
			out = append(out, e.name+e.desc)
		}
	}
	return out
}

// ruleNumbers offers the rule numbers of a key's, secret's, context's or
// entry's rules, each described by its apps, gate and scope.
func (a *app) ruleNumbers(t ruleTarget, name string) []string {
	var policy *control.SSHKeyRules
	for _, e := range t.entries(a) {
		if e.name == name {
			policy = e.policy
		}
	}
	if policy == nil {
		return nil
	}
	var out []string
	for _, r := range policy.Rules {
		if r.Index > 0 {
			out = append(out, fmt.Sprintf("%d\t%s", r.Index, completionText(fmt.Sprintf("apps %s, gate %s, scope %s", refList(r.Apps), r.Policy.Gate, r.Policy.Scope))))
		}
	}
	return out
}

// completeMatchers completes the last item of a --apps or --to list: any,
// unknown, the apps: names and inline matchers nazar-agent knows, and the
// app:, signed: and path: prefixes.
func (a *app) completeMatchers(_ *cobra.Command, _ []string, toComplete string) ([]cobra.Completion, cobra.ShellCompDirective) {
	prefix := ""
	if i := strings.LastIndex(toComplete, ","); i >= 0 {
		prefix = toComplete[:i+1]
	}
	refs := []string{"any\tany caller", "unknown\ta chain with no app", "app:\tapp:<bundle-id>", "signed:\tsigned:<team>[:<id>]", "path:\tpath:<absolute path>"}
	if a.linux { // no code signatures: no signed:, and app: names a desktop app id
		refs = []string{"any\tany caller", "unknown\ta chain with no app", "app:\tapp:<app-id>", "path:\tpath:<absolute path>"}
	}
	var l control.AppList
	if a.completionList(control.CmdAppsList, &l) {
		seen := map[string]bool{}
		for _, e := range l.Items {
			r := e.Matcher.Ref
			if r == "" || seen[r] || term(r) != r || strings.ContainsAny(r, " \t,") {
				continue
			}
			if _, err := config.ParseMatcherRef(r); err == nil {
				seen[r] = true
				refs = append(refs, r+"\t"+completionText(matcherText(e.Matcher)))
			}
		}
	}
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, prefix+r)
	}
	return out, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveNoSpace
}

// completeBundleIDs offers the bundle ids of the app: matchers nazar-agent
// knows (trust --app, revoke --app).
func (a *app) completeBundleIDs(*cobra.Command, []string, string) ([]cobra.Completion, cobra.ShellCompDirective) {
	var l control.AppList
	if !a.completionList(control.CmdAppsList, &l) {
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
	var out []string
	seen := map[string]bool{}
	for _, e := range l.Items {
		id := e.Matcher.ID
		if e.Matcher.Kind != string(config.MatchApp) || id == "" || seen[id] || term(id) != id || strings.ContainsAny(id, " \t") {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}

// completeTargets offers log --target values: ssh:<key>, secret:<name>,
// k8s:<context> and aws:<name>.
func (a *app) completeTargets(*cobra.Command, []string, string) ([]cobra.Completion, cobra.ShellCompDirective) {
	var out []string
	for _, t := range ruleTargets {
		for _, n := range a.names(t) {
			name, _, _ := strings.Cut(n, "\t")
			out = append(out, t.log+":"+name)
		}
	}
	return out, cobra.ShellCompDirectiveNoFileComp
}
