package run

import (
	"encoding/json"
	"io"
	"path/filepath"
	"regexp"
	"strings"
)

// npmName is a package spec nazar run can name a target for: an npm
// package name, scoped or not, lower case, with an optional version that
// npm can't read as a path ("." and ".." would be).
var npmName = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*(@[A-Za-z0-9_~^<>=*+-][A-Za-z0-9._~^<>=*+-]*)?$`)

// npxTarget is the package `npx [-y|--yes] <package>[@version] [args…]`
// runs (secrets design 6.3, D2): its bin is the target. Any other npx
// command line is refused, because which process npx starts can't be told
// from it.
func npxTarget(tail []string) (string, error) {
	i := 0
	if i < len(tail) && (tail[i] == "-y" || tail[i] == "--yes") {
		i++
	}
	if i >= len(tail) || !npmName.MatchString(tail[i]) || len(tail[i]) > 214 {
		return "", usage("nazar run can't tell which process npx starts for this command line; write it as npx -y <package> [args]")
	}
	spec := tail[i]
	if at := strings.LastIndexByte(spec, '@'); at > 0 {
		spec = spec[:at]
	}
	return spec, nil
}

// maxPackageJSON bounds the package.json IsBinOf reads.
const maxPackageJSON = 1 << 20

// IsBinOf reports whether main, a launcher's descendant's main module, is a
// bin of package pkg (secrets design 6.3, D2): the same rule as the Node
// loader's. Its realpath lies under the first node_modules of the path, in
// node_modules/<pkg>/, with no node_modules after it, and that package's
// package.json names pkg and lists the file among its bins. A dependency's
// own copy, an install script and a look-alike package are not. It reads
// files a launcher wrote (its cache), so it is a selector, not a boundary:
// what a launcher runs is the launcher's choice (secrets design 10).
func IsBinOf(main, pkg string) bool {
	if main == "" || pkg == "" {
		return false
	}
	real, err := filepath.EvalSymlinks(main)
	if err != nil {
		return false
	}
	root := packageRoot(real, pkg)
	if root == "" {
		return false
	}
	for _, b := range binsOf(root, pkg) {
		if p, err := filepath.EvalSymlinks(filepath.Join(root, b)); err == nil && p == real {
			return true
		}
	}
	return false
}

// packageRoot is the folder of package pkg that the realpath real lies in:
// node_modules/<pkg> under the first node_modules of the path, with no
// node_modules after it. "" when real is not there.
func packageRoot(real, pkg string) string {
	const nm = "/node_modules/"
	i := strings.Index(real, nm)
	if i < 0 || !strings.HasPrefix(real[i+len(nm):], pkg+"/") {
		return ""
	}
	root := real[:i+len(nm)+len(pkg)]
	if strings.Contains(real[len(root):], nm) {
		return ""
	}
	return root
}

// binsOf is the bins the package.json in root lists, when it names pkg;
// none when it can't be read. It is opened as a pinned file is
// (openRegular), and must be of bounded size.
func binsOf(root, pkg string) []string {
	f, fi, err := openRegular(filepath.Join(root, "package.json"))
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi.Size() > maxPackageJSON {
		return nil
	}
	var pj struct {
		Name string          `json:"name"`
		Bin  json.RawMessage `json:"bin"`
	}
	if err := json.NewDecoder(io.LimitReader(f, maxPackageJSON)).Decode(&pj); err != nil || pj.Name != pkg {
		return nil
	}
	var bins []string
	var one string
	var many map[string]any
	switch {
	case json.Unmarshal(pj.Bin, &one) == nil:
		bins = []string{one}
	case json.Unmarshal(pj.Bin, &many) == nil:
		for _, b := range many {
			if s, ok := b.(string); ok { // npm skips what is not a path
				bins = append(bins, s)
			}
		}
	}
	return bins
}
