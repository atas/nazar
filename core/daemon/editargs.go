package daemon

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
)

// editFor checks config.edit's args (the CLI checked them too; this side
// trusts nothing) and returns the entry it edits (an SSH key's, a secret's
// a k8s context's or an aws entry's, looked up by its exact name in its
// own section) and the edit to run on config.yaml's bytes. A context's edit
// takes no to at all: the program that runs the plugin receives it (k8s
// design 2.1); nor does an aws entry's: the program that runs
// credential_process receives it (aws design 6.1).
func editFor(args map[string]string) (config.Entry, func([]byte) ([]byte, error), error) {
	e, err := entryArg(args)
	if err != nil {
		return config.Entry{}, nil, err
	}
	f, err := parseFields(args)
	if err != nil {
		return config.Entry{}, nil, err
	}
	edit, err := editOp(args, e, f)
	if err != nil {
		return config.Entry{}, nil, err
	}
	return e, edit, nil
}

// usageError is a usage problem as an error.
func usageError(format string, a ...any) error {
	return control.NewProblem(control.CodeUsage, format, a...)
}

// entryArg is the entry config.edit's args name: exactly one of key,
// secret, context and aws, with a valid name.
func entryArg(args map[string]string) (config.Entry, error) {
	key, isKey := args["key"]
	secret, isSecret := args["secret"]
	ctx, isK8s := args["context"]
	awsName, isAWS := args["aws"]
	named := 0
	for _, ok := range []bool{isKey, isSecret, isK8s, isAWS} {
		if ok {
			named++
		}
	}
	_, hasTo := args["to"]
	switch {
	case named != 1:
		return config.Entry{}, usageError("give exactly one of key, secret, context or aws, not both or neither")
	case isKey && !config.ValidKeyName(key):
		return config.Entry{}, usageError("invalid key name %q", key)
	case isKey:
		return config.KeyEntry(key), nil
	case isSecret && !config.ValidSecretName(secret):
		return config.Entry{}, usageError("invalid secret name %q", secret)
	case isSecret:
		return config.SecretEntry(secret), nil
	case isAWS && !config.ValidAWSName(awsName):
		return config.Entry{}, usageError("invalid aws entry name %q", awsName)
	case isAWS && hasTo:
		return config.Entry{}, usageError("aws rules take no to: the program that runs credential_process receives the credential")
	case isAWS:
		return config.AWSRef(awsName), nil
	case !config.ValidK8sContextName(ctx):
		return config.Entry{}, usageError("invalid context name %q", ctx)
	case hasTo:
		return config.Entry{}, usageError("k8s rules take no to: the program that runs the plugin receives the credential")
	}
	return config.K8sEntry(ctx), nil
}

// ruleFields are the rule fields config.edit's args carry. A nil pointer
// and a false has mean the field was not given.
type ruleFields struct {
	apps, to       []string
	hasApps, hasTo bool
	scope          *config.Scope
	gate           *config.Gate
	expire         *time.Duration
}

// parseFields reads and checks the rule fields of config.edit's args.
func parseFields(args map[string]string) (ruleFields, error) {
	refs := func(name string) ([]string, bool, error) {
		raw, ok := args[name]
		if !ok {
			return nil, false, nil
		}
		var list []string
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &list); err != nil {
				return nil, true, fmt.Errorf("%s must be a JSON list of matchers", name)
			}
		}
		for _, r := range list {
			if _, err := config.ParseMatcherRef(r); err != nil {
				return nil, true, err
			}
		}
		return list, true, nil
	}
	var f ruleFields
	var err error
	if f.apps, f.hasApps, err = refs("apps"); err != nil {
		return f, usageError("%v", err)
	}
	if f.to, f.hasTo, err = refs("to"); err != nil {
		return f, usageError("%v", err)
	}
	if v, ok := args["scope"]; ok {
		s := config.Scope(v)
		if s != config.ScopeUse && s != config.ScopeSession && s != config.ScopeApp {
			return f, usageError("scope must be use, session or app, not %q", v)
		}
		f.scope = &s
	}
	if v, ok := args["gate"]; ok {
		g := config.Gate(v)
		if g != config.GateLogin && g != config.GateDialog && g != config.GateNone && g != config.GateBlock {
			return f, usageError("gate must be login, dialog, none or block, not %q", v)
		}
		f.gate = &g
	}
	if v, ok := args["expire"]; ok {
		var d time.Duration
		if v != "" {
			if d, err = config.ParseDuration(v); err != nil {
				return f, usageError("expire: %v", err)
			}
		}
		f.expire = &d
	}
	return f, nil
}

// editOp is the edit args' op makes to entry e with the fields f, to run
// on config.yaml's bytes.
func editOp(args map[string]string, e config.Entry, f ruleFields) (func([]byte) ([]byte, error), error) {
	switch args["op"] {
	case control.EditRuleAdd:
		return addOp(args, e, f)
	case control.EditRuleSet:
		return setOp(args, e, f)
	case control.EditRuleRemove:
		return removeOp(args, e)
	case control.EditKeySet:
		return keySetOp(e, f)
	}
	return nil, usageError("unknown edit %q (rule.add, rule.set, rule.remove, key.set)", args["op"])
}

// ruleIndex is the rule number args carry under name, from 1. A missing
// one is 0 when zeroOK says it may be left out.
func ruleIndex(args map[string]string, name string, zeroOK bool) (int, error) {
	v, ok := args[name]
	if !ok && zeroOK {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return 0, usageError("%s must be a rule number from 1", name)
	}
	return n, nil
}

// addOp is rule.add: a new rule of e, at the place at names or last.
func addOp(args map[string]string, e config.Entry, f ruleFields) (func([]byte) ([]byte, error), error) {
	if !f.hasApps || len(f.apps) == 0 || f.gate == nil {
		return nil, usageError("rule.add needs apps and gate")
	}
	at, err := ruleIndex(args, "at", true)
	if err != nil {
		return nil, err
	}
	spec := config.RuleSpec{Apps: f.apps, To: f.to, Gate: *f.gate}
	if f.scope != nil {
		spec.Scope = *f.scope
	}
	if f.expire != nil {
		spec.Expire = *f.expire
	}
	return func(b []byte) ([]byte, error) { return config.AddRule(b, e, spec, at) }, nil
}

// setOp is rule.set: the fields given replace those of rule index of e.
func setOp(args map[string]string, e config.Entry, f ruleFields) (func([]byte) ([]byte, error), error) {
	i, err := ruleIndex(args, "index", false)
	if err != nil {
		return nil, err
	}
	if f.hasApps && len(f.apps) == 0 {
		return nil, usageError("a rule needs at least one apps matcher")
	}
	p := config.RulePatch{Scope: f.scope, Gate: f.gate, Expire: f.expire}
	if f.hasApps {
		p.Apps = f.apps
	}
	if f.hasTo {
		to := f.to
		if to == nil {
			to = []string{}
		}
		p.To = &to
	}
	return func(b []byte) ([]byte, error) { return config.SetRule(b, e, i, p) }, nil
}

// removeOp is rule.remove: rule index of e goes.
func removeOp(args map[string]string, e config.Entry) (func([]byte) ([]byte, error), error) {
	i, err := ruleIndex(args, "index", false)
	if err != nil {
		return nil, err
	}
	return func(b []byte) ([]byte, error) { return config.RemoveRule(b, e, i) }, nil
}

// keySetOp is key.set: the scope, gate and expire of an SSH key's own
// policy.
func keySetOp(e config.Entry, f ruleFields) (func([]byte) ([]byte, error), error) {
	if !e.IsKey() {
		return nil, usageError("key.set is for SSH keys; a %s's own gate stays what config.yaml says", e.Noun())
	}
	if f.hasApps || f.hasTo {
		return nil, usageError("key.set changes scope, gate and expire only")
	}
	p := config.PolicyPatch{Scope: f.scope, Gate: f.gate, Expire: f.expire}
	return func(b []byte) ([]byte, error) { return config.SetKeyPolicy(b, e.Name, p) }, nil
}
