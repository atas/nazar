//go:build !linux

package main

import "os"

// socketAnswers is the Linux probe of an old install's agent
// (oldagent_linux.go). install --system runs on Linux only; a build for
// another OS has no O_PATH to reach the socket safely with, so it reports
// an agent that answers and install refuses.
func socketAnswers(*os.File, int) bool { return true }
