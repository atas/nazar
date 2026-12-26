package main

import (
	"context"
	"maps"
	"strings"
	"testing"

	"github.com/atas/nazar/core/control"
)

// ruleCase is a rule command and the config.edit arguments it sends.
type ruleCase struct {
	argv []string
	want map[string]string
}

// checkRuleCommands checks that each case sends config.edit with exactly
// its arguments, and that each bad command is a usage error found before
// anything is sent.
func checkRuleCommands(t *testing.T, h *harness, cases []ruleCase, bad [][]string) {
	t.Helper()
	h.serve(t, func(_ context.Context, req control.Request, out control.Emitter) {
		out.Emit(control.ConfigEdit{TypeMeta: control.Meta(control.KindConfigEdit), Op: req.Args["op"], Context: req.Args["context"], Secret: req.Args["secret"],
			Path: "/c.yaml", Changed: true, Applied: true, Problems: []control.ConfigProblem{}})
	})
	for _, c := range cases {
		h.mustRun(t, append([]string{"--json"}, c.argv...)...)
		r := h.requests()
		if got := r[len(r)-1]; got.Command != control.CmdConfigEdit || !maps.Equal(got.Args, c.want) {
			t.Fatalf("%q sent %s %v", c.argv, got.Command, got.Args)
		}
	}
	sent := len(h.requests())
	for _, argv := range bad {
		if code := h.run(argv...); code != control.ExitUsage {
			t.Errorf("%q: exit %d", argv, code)
		}
	}
	if len(h.requests()) != sent {
		t.Fatal("a usage error sent a request")
	}
}

// k8s rule add|set|remove send config.edit with context (never key
// or secret), with exactly the args ssh-key rule sends; --to and --no-to
// are a usage error that says why; checks run before anything is sent.
func TestK8sRuleCommands(t *testing.T) {
	h := newHarness(t)
	noTo := [][]string{
		{"k8s", "rule", "add", "hydra", "--apps", "iterm", "--gate", "login", "--to", "kubectl"},
		{"k8s", "rule", "add", "hydra", "--apps", "iterm", "--gate", "login", "--no-to"},
		{"k8s", "rule", "set", "hydra", "1", "--to", "kubectl"},
		{"k8s", "rule", "set", "hydra", "1", "--no-to"},
		{"k8s", "rule", "set", "hydra", "1", "--gate", "login", "--no-to"},
	}
	checkRuleCommands(t, h, []ruleCase{
		{[]string{"k8s", "rule", "add", "admin@hydra", "--apps", "iterm,signed:TOOLTEAM01:dev.example.tool", "--gate", "login", "--scope", "session", "--expire", "8h", "--at", "1", "--if-hash", "abc"},
			map[string]string{"op": "rule.add", "context": "admin@hydra", "apps": `["iterm","signed:TOOLTEAM01:dev.example.tool"]`, "gate": "login", "scope": "session", "expire": "8h", "at": "1", "ifHash": "abc"}},
		{[]string{"k8s", "rule", "set", "hydra", "2", "--gate", "dialog", "--no-expire"},
			map[string]string{"op": "rule.set", "context": "hydra", "index": "2", "gate": "dialog", "expire": ""}},
		{[]string{"k8s", "rule", "remove", "hydra.prod", "1", "--if-hash", "abc"}, map[string]string{"op": "rule.remove", "context": "hydra.prod", "index": "1", "ifHash": "abc"}},
	}, append([][]string{
		{"k8s", "rule"}, {"k8s", "rule", "move", "hydra"},
		{"k8s", "rule", "add", "a/b", "--apps", "iterm", "--gate", "login"},
		{"k8s", "rule", "add", "a:b", "--apps", "iterm", "--gate", "login"},
		{"k8s", "rule", "add", "a..b", "--apps", "iterm", "--gate", "login"},
		{"k8s", "rule", "remove", "-x", "1"},
		{"k8s", "rule", "add", "hydra", "--gate", "login"}, {"k8s", "rule", "add", "hydra", "--apps", "iterm", "--gate", "yes"},
		{"k8s", "rule", "set", "hydra", "0", "--gate", "login"}, {"k8s", "rule", "set", "hydra", "1"},
		{"k8s", "rule", "add", "hydra", "--apps", "iterm", "--gate", "login", "--no-expire"},
	}, noTo...))
	for _, bad := range noTo {
		h.errb.Reset()
		if code := h.run(bad...); code != control.ExitUsage || !strings.Contains(h.errb.String(), "k8s rules take no --to") {
			t.Errorf("%q: exit %d %s", bad, code, h.errb)
		}
	}
	if h.run("k8s", "rule", "set", "hydra", "1"); !strings.HasPrefix(h.errb.String(), "nazar: k8s rule set: give at least one of --apps, --scope") {
		t.Fatalf("k8s rule set's usage must not offer --to: %q", h.errb.String())
	}
	if !strings.HasSuffix(h.errb.String(), "nazar help k8s rule set: its flags and examples\n") {
		t.Fatalf("the usage error must point at k8s rule set's help: %s", h.errb)
	}
	if h.run("k8s"); !strings.Contains(h.errb.String(), "rule") {
		t.Fatalf("k8s's usage must list rule: %s", h.errb)
	}
}
