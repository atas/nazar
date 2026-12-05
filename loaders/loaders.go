// Package loaders is nazar run's two loaders as nazar-agent is built with
// them (secrets design 6.3.1). make agent copies the same
// files into nazar-agent.app/Contents/Resources/loaders, and the agent
// refuses a run whose loader there is not byte for byte these: what runs in
// a receiver is decided by the agent's own code, which the kernel holds to
// its signature, not by the bundle's seal, which macOS checks only when
// Gatekeeper first assesses the app. On Linux there is no bundle: `sudo
// nazar install --system` writes the two files into /usr/lib/nazar/loaders
// (Install), root's, and the agent only reads them.
package loaders

import (
	_ "embed"
	"os"
	"path/filepath"
)

// Node is node/env.cjs.
//
//go:embed node/env.cjs
var Node string

// Python is python/sitecustomize.py.
//
//go:embed python/sitecustomize.py
var Python string

// files are the loaders by their path under a loader folder.
var files = []struct{ sub, name, body string }{
	{"node", "env.cjs", Node},
	{"python", "sitecustomize.py", Python},
}

// Install makes dir hold exactly the two loaders, node/env.cjs and
// python/sitecustomize.py, and nothing else: the layout the agent requires
// of its loader folder at every run. A folder that is already exactly that
// is left alone; anything else at dir is removed and written again. Only
// the Linux system install calls it, as root, on /usr/lib/nazar/loaders,
// and then sets the owner and the modes (0755 and 0644). The agent still
// checks the files against its own copies at every run, so Install is
// where the files come from, not why they are trusted.
func Install(dir string) error {
	if exact(dir) {
		return nil
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	// Mkdir, not MkdirAll: the folder above is the caller's, and must be
	// there already.
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	for _, f := range files {
		sub := filepath.Join(dir, f.sub)
		if err := os.Mkdir(sub, 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(sub, f.name), []byte(f.body), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// exact reports whether dir is a real folder that holds the two loader
// folders, each a real folder with its one file, byte for byte.
func exact(dir string) bool {
	if !holds(dir, len(files)) {
		return false
	}
	for _, f := range files {
		sub := filepath.Join(dir, f.sub)
		if !holds(sub, 1) {
			return false
		}
		p := filepath.Join(sub, f.name)
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			return false
		}
		if b, err := os.ReadFile(p); err != nil || string(b) != f.body {
			return false
		}
	}
	return true
}

// holds reports whether dir is a real folder with exactly n entries.
func holds(dir string, n int) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	ents, err := os.ReadDir(dir)
	return err == nil && len(ents) == n
}
