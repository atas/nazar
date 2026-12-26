package daemon

import (
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/atas/nazar/core/hexsum"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/secrets/run"
	"github.com/atas/nazar/loaders"
)

// loaderOK reports whether dir can be written into NODE_OPTIONS and
// PYTHONPATH as is: a clean absolute realpath without a quote, a
// backslash, a path-list separator or a control character, so neither
// Node's option parser nor Python's path splitting can read it as more
// than one path.
func loaderOK(dir string) bool {
	if dir == "" || !layout.CleanAbs(dir) || strings.ContainsAny(dir, "\"\\:") || !utf8.ValidString(dir) {
		return false
	}
	for _, r := range dir {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	real, err := filepath.EvalSymlinks(dir)
	return err == nil && real == dir
}

// loaderSHA256 is what each loader must hash to: the copy this nazar-agent
// was built with (package loaders), part of its own code.
var loaderSHA256 = map[run.Family]string{run.FamilyNode: hexsum.Of([]byte(loaders.Node)), run.FamilyPython: hexsum.Of([]byte(loaders.Python))}

// loader is what makes the receiver's runtime run nazar's loader (6.3.3):
// its variables, and the loader file, its folder and every folder above
// that the user can move, pinned. The file must be byte for byte
// the copy this nazar-agent was built with, and its folder must hold
// nothing else: CPython imports a package, an extension or cached bytecode
// beside its loader first. All are checked again at the exec and right
// before the write, so a loader changed, joined by another file, or
// swapped by moving a folder above it aside, at any moment in between is
// never served, even if put back. loaderOK leaves nothing in the path to
// escape.
func (d *Daemon) loader(fam run.Family) ([]string, []run.File, bool) {
	dir := d.o.LoaderDir
	if !loaderOK(dir) {
		return nil, nil, false
	}
	var sub, name string
	var vars []string
	switch fam {
	case run.FamilyNode:
		sub, name = "node", "env.cjs"
		// --disable-sigusr1: otherwise any process of the user can send
		// SIGUSR1, which opens Node's inspector, and read process.env over
		// it. Node older than 22.14 refuses the flag and does not start.
		vars = []string{"NODE_OPTIONS=--disable-sigusr1 --require \"" + filepath.Join(dir, sub, name) + "\""}
	case run.FamilyPython:
		sub, name = "python", "sitecustomize.py"
		// PYTHONDONTWRITEBYTECODE: otherwise Python writes __pycache__
		// beside the loader, into the signed bundle, and the folder pin
		// refuses every later run. The loader removes it again, so the
		// receiver's children write bytecode as usual.
		vars = []string{"PYTHONPATH=" + filepath.Join(dir, sub), "PYTHONDONTWRITEBYTECODE=1"}
	default:
		return nil, nil, false
	}
	folder, err := run.PinDir(filepath.Join(dir, sub), name)
	if err != nil {
		return nil, nil, false
	}
	file, err := run.Pin(filepath.Join(dir, sub, name))
	if err != nil || file.SHA256 != loaderSHA256[fam] {
		return nil, nil, false
	}
	above, err := (&run.Resolver{UID: d.o.UID}).PinAbove(folder.Path)
	if err != nil {
		return nil, nil, false
	}
	return vars, append([]run.File{folder, file}, above...), true
}
