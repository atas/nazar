//go:build !darwin || !cgo

package main

import "errors"

// There is no code-signature check off macOS, or in a macOS build without
// cgo: everything refuses rather than silently trusting. That includes a
// Linux CLI that is not in Linux mode (a.linux false); in Linux mode the CLI
// checks the listener's user and its own binary hash instead
// (checkLinuxAgent, verifier_linux.go).
var errNoCodeSigning = errors.New("no code-signature check for the control socket on this platform")

func checkAgentPeer(int, string) error             { return errNoCodeSigning }
func selfTeamID() (string, error)                  { return "", errNoCodeSigning }
func designatedRequirement(string) (string, error) { return "", errNoCodeSigning }
