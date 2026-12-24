package config

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// How nazar reads a receiver's command line (secrets design 6.3): which
// names are interpreters, which elements name files, and when an
// interpreter would read its program from the caller's standard input.

// interpreterRE is the typed names of the interpreters nazar run has a
// loader for (secrets design 6.3 step 3): what a command: matcher's text
// shows. The run resolver decides the real kind from the realpath.
var interpreterRE = regexp.MustCompile(`(?i)^(node|nodejs|python|python3|python3\.[0-9]{1,3}t?)$`)

// Interpreter reports whether name, a file's base name, is a Node or
// Python interpreter, ignoring case (APFS does: NODE is node) and with the
// free-threaded python3.Nt builds.
func Interpreter(name string) bool { return interpreterRE.MatchString(name) }

// FileElement is one element of a command line that names a file (secrets
// design 6.3.7): Index is its position in argv, Path the file, which for
// --require=./x.cjs is the part after "=".
type FileElement struct {
	Index int
	Path  string
}

// fileFlags take a file to load as their value, separately or after "=".
var fileFlags = []string{"-r", "--require", "--import", "--env-file", "--env-file-if-exists", "--loader",
	"--experimental-loader", "--openssl-config", "--experimental-config-file", "--snapshot-blob"}

// codeFlags end an interpreter's options without a script: the next
// element is code or a module name, opaque to nazar.
var codeFlags = []string{"-m", "-c", "-e", "-p", "--eval", "--print"}

// valueFlags take a separate value that is not a file (python -W, -X).
var valueFlags = []string{"-W", "-X"}

var scriptExts = []string{".js", ".mjs", ".cjs", ".ts", ".py", ".pyw", ".sh", ".rb", ".pl"}

// fileShaped reports whether a reads as a path whatever its position: an
// absolute path, one starting ./ or ../ (or . and ..), or a name ending in
// a script extension.
func fileShaped(a string) bool {
	if strings.HasPrefix(a, "/") || a == "." || a == ".." || strings.HasPrefix(a, "./") || strings.HasPrefix(a, "../") {
		return true
	}
	if strings.HasPrefix(a, "-") {
		return false
	}
	for _, e := range scriptExts {
		if strings.HasSuffix(a, e) {
			return true
		}
	}
	return false
}

// FileElements returns the file elements of argv[1:] (secrets design
// 6.3.7): file-shaped elements, the values of the file flags, and, for an
// interpreter, its script: the first element after its own options unless
// one of them takes code or a module. The reading is conservative: a flag
// nazar does not know is taken to stand alone, so a value it takes may be
// read as the script and refused, never a script as a value.
func FileElements(argv []string, interpreter bool) []FileElement {
	var out []FileElement
	options := interpreter
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case slices.Contains(fileFlags, a):
			if i+1 < len(argv) {
				i++
				out = append(out, FileElement{Index: i, Path: argv[i]})
			}
			continue
		case strings.HasPrefix(a, "-") && strings.Contains(a, "="):
			// A file flag's value, and the path value of any other
			// --flag=value (6.3.7 (d)): pinned when absolute, refused when
			// relative, rather than left unchecked.
			k, v, _ := strings.Cut(a, "=")
			if slices.Contains(fileFlags, k) || strings.HasPrefix(k, "--") && fileShaped(v) {
				out = append(out, FileElement{Index: i, Path: v})
				continue
			}
		}
		if options {
			switch {
			case a == "--":
				options = false
				if i+1 < len(argv) {
					i++
					out = append(out, FileElement{Index: i, Path: argv[i]})
				}
			case slices.Contains(codeFlags, a):
				options = false
				i++ // the code or module is opaque
			case slices.Contains(valueFlags, a):
				i++
				// -X pycache_prefix=/path names a directory to load from.
				if i < len(argv) {
					if _, v, ok := strings.Cut(argv[i], "="); ok && fileShaped(v) {
						out = append(out, FileElement{Index: i, Path: v})
					}
				}
			case strings.HasPrefix(a, "-"):
			default:
				options = false
				out = append(out, FileElement{Index: i, Path: a})
			}
			continue
		}
		if fileShaped(a) {
			out = append(out, FileElement{Index: i, Path: a})
		}
	}
	return out
}

// interactiveFlags make node read the caller's standard input as a REPL.
var interactiveFlags = []string{"-i", "--interactive"}

// InterpreterStdin says why an interpreter's command line would run code
// from its standard input, which is the caller's (6.3.8): no script and no
// code or module flag, "-" as the script, or -i (node, or inside a python
// flag cluster such as -ui). "" when it does not. argv[0] is the
// interpreter; the reading of options is FileElements'.
func InterpreterStdin(argv []string) string {
	name := filepath.Base(argv[0])
	stdin := name + " with no script reads its program from standard input, which is the caller's; name the script"
	interactive := "-i makes " + name + " read the caller's standard input; remove it"
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "-":
			return stdin
		case a == "--":
			if i+1 >= len(argv) || argv[i+1] == "-" {
				return stdin
			}
			return ""
		case slices.Contains(interactiveFlags, a):
			return interactive
		case slices.Contains(codeFlags, a):
			if a == "-m" || a == "-c" {
				return "" // python: the rest are the code's arguments
			}
			// node: options may still follow -e and -p and their code.
			for j := i + 2; j < len(argv) && strings.HasPrefix(argv[j], "-"); j++ {
				if slices.Contains(interactiveFlags, argv[j]) {
					return interactive
				}
			}
			return ""
		case slices.Contains(valueFlags, a), slices.Contains(fileFlags, a):
			i++
		case strings.HasPrefix(a, "--"):
		case strings.HasPrefix(a, "-"):
			switch found, ended, next := ShortOptions(a, "i"); {
			case found != 0:
				return interactive
			case ended:
				return ""
			case next:
				i++
			}
		default:
			return "" // the script
		}
	}
	return stdin
}

// ShortOptions walks a, a cluster of python's short options such as -ui,
// for the letters of want. found is the first of them in it, or 0. ended:
// -c or -m comes before any, so the interpreter's options end in a. next:
// -W or -X comes before any and is a's last letter, so its value is the
// next argument; after either the rest of a is that option's value.
func ShortOptions(a, want string) (found rune, ended, next bool) {
	for j, c := range a[1:] {
		switch {
		case strings.ContainsRune(want, c):
			return c, false, false
		case c == 'c' || c == 'm':
			return 0, true, false
		case c == 'W' || c == 'X':
			return 0, false, j == len(a)-2
		}
	}
	return 0, false, false
}
