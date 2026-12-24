package main

import (
	"fmt"
	"strings"

	"github.com/atas/nazar/core/control"
)

// What `nazar k8s ca` and `nazar aws ca`, and the two forgets, share.

// showCA is `k8s ca show` and `aws ca show`: it asks nazar-agent for the CA
// of name, and print prints it when its certificate, pemOf, is one.
func showCA[T any](a *app, t ruleTarget, cmd, kind, name string, pemOf func(T) string, print func(T)) int {
	var ca T
	if err := a.call(cmd, map[string]string{"name": name}, kind, &ca); err != nil {
		return a.fail(err)
	}
	if !plainCertPEM(pemOf(ca)) {
		return a.errorf("%s ca show: a malformed certificate came back", t.cmd)
	}
	return a.emit(ca, func() { print(ca) })
}

// plainCertPEM reports whether s is a PEM certificate and nothing a
// terminal could take for a control sequence.
func plainCertPEM(s string) bool {
	return strings.HasPrefix(s, "-----BEGIN CERTIFICATE-----\n") && !strings.ContainsFunc(s, func(r rune) bool { return r != '\n' && (r < ' ' || r > '~') })
}

// checkCAReply refuses a reply of nazar-agent's to `ca create` that the
// steps can't be printed from (certPEM is the CA's certificate, "" without
// a CA; identityOK says the rest of the reply is usable), or a CA that is
// not locked as asked.
func (a *app) checkCAReply(t ruleTarget, name, certPEM string, identityOK, whileLocked, onlyWhenUnlocked bool) error {
	if !plainCertPEM(certPEM) || !identityOK {
		return control.NewProblem(control.CodeError, "%s ca create: nazar-agent's reply has no usable CA certificate or identity; nazar %s list shows the %s", t.cmd, t.cmd, t.noun)
	}
	if onlyWhenUnlocked && whileLocked {
		return a.wrongAccess("the CA of "+name, "nazar "+t.cmd+" forget "+name)
	}
	return nil
}

// printCASetUp is the first two lines of `ca create`: where the CA is, the
// entry config.yaml has for it, and when the CA signs.
func (a *app) printCASetUp(t ruleTarget, name, fingerprint string, whileLocked bool) {
	fmt.Fprintf(a.stdout, "%s is set up: its CA is in %s (SHA-256 %s), config.yaml has %s%s.\n",
		name, a.traits().Chip, term(fingerprint), t.configPath, name)
	fmt.Fprintln(a.stdout, a.caLockedLine(whileLocked))
}

// printForgot is the first line of `k8s forget` and `aws forget`.
func (a *app) printForgot(name string) {
	fmt.Fprintf(a.stdout, "nazar forgot %s: it has no CA and no config.yaml entry now.\n", name)
}

// printCA and printCABroken are a CA's line in `k8s list` and `aws list`.
func (a *app) printCA(fingerprint, certFile string, whileLocked bool) {
	mark := ""
	if !whileLocked {
		mark = ", " + onlyWhenUnlockedMark
	}
	fmt.Fprintf(a.stdout, "  CA: SHA-256 %s, %s%s\n", term(fingerprint), term(certFile), mark)
}

func (a *app) printCABroken(reason, remedy string) {
	fmt.Fprintf(a.stdout, "  CA unusable: %s\n  fix: %s\n", term(reason), term(remedy))
}
