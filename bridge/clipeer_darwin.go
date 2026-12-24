//go:build darwin

package main

import (
	"github.com/atas/nazar/core/codesign"
	"github.com/atas/nazar/core/platform"
)

// cliVerifier is daemon.Options.VerifyCLI for this nazar-agent (secrets
// design 7.3): codesign.CLIVerifier, as the CLI checks the agent
// (cmd/nazar/verifier.go). The rule is built once, from the agent's own
// signature: its team, or, for an ad-hoc build, devCLIPin, the cdhash of
// the CLI `make agent` signed before linking this archive into the agent's
// executable, so the pin is part of the agent's code pages, which the
// kernel holds to its signature: no file on disk can change it. When the
// rule can't be built, no peer is the CLI: no value is returned to anyone.
func cliVerifier(p platform.Platform, logf func(string, ...any)) func(fd int) (platform.ProcessRef, error) {
	req, err := cliRequirement()
	if err != nil {
		logf("no nazar CLI can be trusted with a secret value: %v", err)
		return func(int) (platform.ProcessRef, error) { return platform.ProcessRef{}, err }
	}
	return codesign.CLIVerifier(p, req)
}

func cliRequirement() (string, error) {
	team, err := codesign.SelfTeamID()
	if err != nil {
		return "", err
	}
	return codesign.CLIRequirement(team, devCLIPin)
}
