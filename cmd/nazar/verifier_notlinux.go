//go:build !linux

package main

import (
	"errors"

	"github.com/atas/nazar/core/peertrust"
)

// checkLinuxAgent is the Linux check of the control socket's peer
// (verifier_linux.go). A build for another OS has no SO_PEERCRED and no
// /proc to check with, so a CLI put in Linux mode there (a.linux, which
// tests set) trusts no peer at all.
func checkLinuxAgent(int, peertrust.Dir, int) error {
	return errors.New("the check of nazar-agent is not in this build")
}
