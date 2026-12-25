package main

import (
	"path/filepath"
	"testing"

	"github.com/atas/nazar/core/config"
)

// The example config of the short README and the skill's config.yaml
// reference load as written: every field they show is one nazar accepts.
// Warnings are allowed ("no to:" for the README's secret, kept out to keep
// it short); errors are not.
func TestDocConfigsLoad(t *testing.T) {
	for _, d := range []struct{ path, heading string }{
		{filepath.Join(repoRoot, "README.md"), "## Config"},
		{skillPath, "## config.yaml reference"},
	} {
		block := fenced(t, section(t, d.path, d.heading), "yaml")
		c, probs := config.Parse([]byte(block), config.Env{Home: t.TempDir()})
		for _, p := range probs {
			if p.Severity != config.SevWarning {
				t.Errorf("%s, %s: %v", d.path, d.heading, p)
			}
		}
		if c == nil {
			t.Fatalf("%s, %s: the config does not load:\n%v", d.path, d.heading, probs)
		}
	}
}
