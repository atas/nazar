//go:build !darwin && !linux

package mounts

import "github.com/atas/nazar/core/platform"

// New is nil off macOS and Linux: no mount watch, so late-env is refused.
func New() platform.Mounts { return nil }
