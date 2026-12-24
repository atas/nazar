//go:build nazartest

package main

import "github.com/atas/nazar/core/layout"

// The nazartest build only (k8s design 1.1): the integration tests point
// k8s credential and aws credential at nazar-testd through
// NAZAR_TEST_CONTROL_SOCKET, with the
// same-user check (the test daemon is not the signed agent). HOME and
// NAZAR_CONTROL_SOCKET stay ignored in this build too. A tagged binary
// gains nothing against a real nazar-agent: it is not the genuine CLI, so
// check 0 refuses it.
//
// On Linux the same build takes the folders of the system layout from
// NAZAR_TEST_STATE, NAZAR_TEST_RUN and NAZAR_TEST_LIB (all three, or none),
// for the end-to-end test, whose agent is given the same ones. The record
// in the lib folder must still be root's, and the listener the nazar
// user's: nothing is trusted that the release build would not trust.
func init() {
	testSystem = func(getenv func(string) string) (layout.System, bool) {
		s := layout.System{State: getenv("NAZAR_TEST_STATE"), Run: getenv("NAZAR_TEST_RUN"), Lib: getenv("NAZAR_TEST_LIB")}
		return s, s.State != "" && s.Run != "" && s.Lib != ""
	}
	testCredentialSocket = func(getenv func(string) string) (string, bool) {
		s := getenv("NAZAR_TEST_CONTROL_SOCKET")
		return s, s != ""
	}
}
