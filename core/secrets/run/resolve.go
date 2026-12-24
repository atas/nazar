// Package run is the agent's side of `nazar run` (secrets design 6.3): what
// a command line resolves to, pinned per request (D5), and the
// handover of a secret to the process that runs it.
package run

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/platform"
)

// MaxPinnedFileSize is the most of a file nazar reads to pin it (secrets
// design 6.3.7): a larger one, a sparse file included, is refused rather
// than hashed for minutes.
const MaxPinnedFileSize = 64 << 20

// maxShebang bounds the first line read as a shebang.
const maxShebang = 256

// Kind is what a resolved receiver is (secrets design 6.3.6 step 7).
type Kind string

const (
	KindInterpreter Kind = "interpreter" // node or python: the exec'd process is the target
	KindLauncher    Kind = "launcher"    // npx: the target is a process it starts
)

// Family says which loader reaches the receiver.
type Family string

const (
	FamilyNode   Family = "node"
	FamilyPython Family = "python"
)

// File is a regular file as nazar pinned it: its realpath, the SHA-256 of
// its bytes (empty for the image, which is pinned by its code identity),
// and its identity, which the CLI compares with its own fstat right before
// execve (6.3 step 5).
type File struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
	Dev     uint64 `json:"dev"`
	Ino     uint64 `json:"ino"`
	Size    int64  `json:"size"`
	MtimeNs int64  `json:"mtimeNs"`
	CtimeNs int64  `json:"ctimeNs"`
	// Dir marks a folder, pinned by its identity only.
	Dir bool `json:"dir,omitempty"`
}

// Resolution is what a nazar run command line resolves to.
type Resolution struct {
	Kind   Kind
	Family Family
	// Image is the file execve runs: the interpreter for a script, else
	// argv[0] itself; ImageCode its code identity (Platform.CodeHash),
	// which the running process must have after exec.
	Image     File
	ImageCode []byte
	// Script is the script the interpreter runs when argv[0] resolved to
	// one (npx-cli.js), nil otherwise.
	Script *File
	// ExecArgv is what the CLI passes to execve, derived here: the entry's
	// base name (the interpreter's for a script), never the caller's
	// string; then the shebang's argument, the script's realpath, and
	// argv[1:] as sent.
	ExecArgv []string
	// Files are the file elements of the command line, pinned.
	Files []File
	// Target is the package whose bin a launcher's handover goes to (npx);
	// "" for an interpreter, whose target is the exec'd process.
	Target string
	// Tail is argv[1:] as sent, which a command: matcher compares.
	Tail []string
}

// Refusal is why a command line can't be a nazar run receiver. Usage marks
// a command line that is wrong as written (a relative path), rather than
// one the config or the files refuse.
type Refusal struct {
	Usage bool
	Msg   string
	// denied is the path a file call refused for lack of permission, ""
	// for any other refusal (Resolver.worded).
	denied string
}

func (r *Refusal) Error() string { return r.Msg }

func refuse(format string, args ...any) error {
	return &Refusal{Msg: fmt.Sprintf(format, args...)}
}

// refuseFile is the refusal of a file call that failed on path.
func refuseFile(path string, err error) error {
	r := &Refusal{Msg: fmt.Sprintf("%s: %s", show(path), why(err))}
	if errors.Is(err, fs.ErrPermission) {
		r.denied = path
	}
	return r
}

func usage(format string, args ...any) error {
	return &Refusal{Usage: true, Msg: fmt.Sprintf(format, args...)}
}

// Resolver resolves command lines the way secrets design 6.3.6 says: a bare
// argv[0] only through TrustedPath, never the caller's PATH; symlinks to
// their realpath; a script's shebang by nazar itself, so /usr/bin/env never
// runs. The same function serves config check and every request.
type Resolver struct {
	TrustedPath []string
	// CodeHash is Platform.CodeHash: the code identity of the image, which
	// the running process must have after exec. nil refuses every run.
	CodeHash func(path string) ([]byte, error)
	// ShimDirs are directories whose interpreters are Apple's xcode-select
	// shims (/usr/bin on macOS, 6.3.6 step 4): the shim execs another
	// image in the same process, so it is refused, never resolved.
	ShimDirs []string
	// UID is the user the run is for; 0 means this process's own
	// (os.Geteuid()), and then nothing below applies. The Linux agent runs
	// as its own user and serves another (design 15.5). It then can't ask
	// access(2) what that user may write, so PinAbove judges a folder by
	// its owner and mode, and a file the agent may not read is refused
	// with a message that says so.
	UID int
}

// foreign reports whether the run is for a user other than this process's.
func (r *Resolver) foreign() bool { return r.UID != 0 && r.UID != os.Geteuid() }

// worded is err as the user should read it. A file the agent could not
// read for lack of permission is the agent's limit when it serves another
// user, not a fault of the file, so the refusal says that.
func (r *Resolver) worded(err error) error {
	var ref *Refusal
	if err == nil || !r.foreign() || !errors.As(err, &ref) || ref.denied == "" {
		return err
	}
	return &Refusal{Usage: ref.Usage, denied: ref.denied,
		Msg: fmt.Sprintf("%s: nazar-agent can't read it (it runs as its own user, not as you)", show(ref.denied))}
}

// show is s for a message: as is when plain, Go-quoted otherwise.
func show(s string) string {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._-+@~", r)) {
			return strconv.QuoteToASCII(s)
		}
	}
	return s
}

// why words a file error for a message: the errno alone, since a PathError
// repeats the path unquoted.
func why(err error) string {
	var pe *fs.PathError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "no such file"
	case errors.As(err, &pe):
		return pe.Err.Error()
	}
	return err.Error()
}

// Resolve resolves argv (as the caller typed it) into a pinned receiver.
func (r *Resolver) Resolve(argv []string) (*Resolution, error) {
	res, err := r.resolve(argv)
	return res, r.worded(err)
}

func (r *Resolver) resolve(argv []string) (*Resolution, error) {
	if len(argv) == 0 || argv[0] == "" {
		return nil, usage("nazar run needs a command after --; it is empty")
	}
	for _, a := range argv {
		if strings.ContainsRune(a, 0) {
			return nil, usage("an argument holds NUL, which no command line can carry")
		}
	}
	if r.CodeHash == nil {
		return nil, refuse("can't read the code identity of any receiver in this build")
	}
	res := &Resolution{Tail: slices.Clone(argv[1:])}
	exec0, entryBase, shebangArg, err := r.image(argv[0], res)
	if err != nil {
		return nil, err
	}
	if err := r.kind(res, entryBase, argv); err != nil {
		return nil, err
	}
	if err := refuseOptions(res, argv, exec0, shebangArg); err != nil {
		return nil, err
	}
	code, err := r.CodeHash(res.Image.Path)
	if err != nil || len(code) == 0 {
		return nil, refuse("can't read the code identity of %s", show(res.Image.Path))
	}
	res.ImageCode = code
	res.ExecArgv = execArgv(res, argv, exec0, shebangArg)
	if res.Files, err = pinElements(res, argv); err != nil {
		return nil, err
	}
	if res.Kind == KindLauncher {
		if res.Target, err = npxTarget(argv[1:]); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// image finds the file a0 runs and pins it as res.Image, or, when that
// file starts with a shebang, pins it with its bytes as res.Script and its
// interpreter as res.Image. exec0 is what to exec (the entry, or the
// shebang's interpreter as written), entryBase the entry's base name and
// shebangArg the shebang's argument, if any.
func (r *Resolver) image(a0 string, res *Resolution) (exec0, entryBase string, shebangArg []string, err error) {
	entry, err := r.locate(a0)
	if err != nil {
		return "", "", nil, err
	}
	real, err := r.real(a0, entry)
	if err != nil {
		return "", "", nil, err
	}
	first, head, err := pin(real, false)
	if err != nil {
		return "", "", nil, err
	}
	if !strings.HasPrefix(string(head), "#!") {
		res.Image = first
		return entry, filepath.Base(entry), nil, nil
	}
	script, _, err := pin(real, true)
	if err != nil {
		return "", "", nil, err
	}
	ientry, interp, arg, err := r.shebang(head, first.Size)
	if err != nil {
		return "", "", nil, err
	}
	img, ihead, err := pin(interp, false)
	if err != nil {
		return "", "", nil, err
	}
	if strings.HasPrefix(string(ihead), "#!") {
		return "", "", nil, refuse("unsupported shebang in %s: its interpreter %s is a script too", show(real), show(interp))
	}
	res.Image, res.Script = img, &script
	return ientry, filepath.Base(entry), arg, nil
}

// refuseOptions refuses the interpreter options a late-env delivery can't
// live with: python flags that skip the loader, node's debugger, and a
// program read from standard input, which is the caller's.
func refuseOptions(res *Resolution, argv []string, exec0 string, shebangArg []string) error {
	opts := slices.Clone(shebangArg)
	if res.Script == nil {
		opts = append(opts, argv[1:]...)
	}
	if res.Family == FamilyPython {
		if f := skipsSite(opts); f != "" {
			return refuse("python %s ignores PYTHONPATH or skips site, so the loader can't run; nazar can't deliver by late-env to it", f)
		}
	}
	if res.Family == FamilyNode && slices.ContainsFunc(opts, func(a string) bool { return strings.HasPrefix(a, "--inspect") }) {
		return refuse("node's debugger (--inspect) lets other processes read the receiver's memory; remove it")
	}
	if res.Kind == KindInterpreter {
		stdin := argv
		if res.Script != nil {
			stdin = append(append([]string{exec0}, shebangArg...), res.Script.Path)
		}
		if w := config.InterpreterStdin(stdin); w != "" {
			return refuse("%s", w)
		}
	}
	return nil
}

// execArgv is the command line the receiver is started with: exec0, the
// shebang's argument, the script, then the caller's arguments.
func execArgv(res *Resolution, argv []string, exec0 string, shebangArg []string) []string {
	out := append([]string{exec0}, shebangArg...)
	if res.Script != nil {
		out = append(out, res.Script.Path)
	}
	return append(out, argv[1:]...)
}

// pinElements pins the file elements of the command line (6.3.7).
func pinElements(res *Resolution, argv []string) ([]File, error) {
	var files []File
	for _, fe := range config.FileElements(argv, res.Kind == KindInterpreter && res.Script == nil) {
		f, err := element(fe.Path)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	return files, nil
}

// element pins a file element of the command line (6.3.7): absolute, not a
// symlink and under none, since a link re-pointed after the pin would hand
// the interpreter another file than the one pinned.
func element(path string) (File, error) {
	if !filepath.IsAbs(path) {
		return File{}, usage("%s is relative: the receiver runs in /; pass the absolute path", strconv.Quote(path))
	}
	p, err := filepath.EvalSymlinks(path)
	if err != nil {
		return File{}, refuseFile(path, err)
	}
	if p != path {
		return File{}, refuse("%s is a symlink or under one; pass its realpath (%s)", show(path), show(p))
	}
	f, _, err := pin(p, true)
	return f, err
}

// locate finds the entry argv[0] names: an absolute path as is, a bare
// name as the first executable regular file of that name in TrustedPath.
// A relative path with a slash has nothing to be relative to: the receiver
// never runs in the caller's directory (6.3.6 step 2).
func (r *Resolver) locate(a0 string) (string, error) {
	if strings.Contains(a0, "/") {
		if !filepath.IsAbs(a0) {
			return "", usage("%s is relative: the receiver runs in /; pass the absolute path", strconv.Quote(a0))
		}
		return a0, nil
	}
	for _, dir := range r.TrustedPath {
		p := filepath.Join(dir, a0)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", refuse("%s not found in defaults.trustedPath [%s]; pass an absolute path or add its directory", show(a0), strings.Join(r.TrustedPath, ", "))
}

// shimTools are the version managers whose shims run the tool they pick
// at run time, which would make the pin meaningless (6.3.3).
var shimTools = []string{"mise", "rtx", "asdf"}

// real is entry's realpath, refusing version-manager shims (6.3.3): a
// realpath named after the manager, or an entry or realpath in a shims
// directory.
func (r *Resolver) real(typed, entry string) (string, error) {
	p, err := filepath.EvalSymlinks(entry)
	if err != nil {
		return "", refuseFile(entry, err)
	}
	if t := strings.ToLower(filepath.Base(p)); slices.Contains(shimTools, t) {
		return "", refuse("%s resolves to a %s shim; use `%s which %s` and add the directory it prints to defaults.trustedPath", show(typed), t, t, show(filepath.Base(typed)))
	}
	for _, d := range []string{entry, p} {
		if strings.EqualFold(filepath.Base(filepath.Dir(d)), "shims") {
			return "", refuse("%s is a shim (%s); add the directory of the real program to defaults.trustedPath instead", show(filepath.Base(typed)), show(d))
		}
	}
	return p, nil
}

// shebang reads a script's first line (6.3.6 step 6): `#!/usr/bin/env
// NAME` with NAME found through TrustedPath, or `#!/absolute/interpreter`
// with at most one argument. It returns the entry (what execArgv[0] gets,
// as the kernel or env would pass it), the interpreter's realpath and the
// argument. Anything else is refused.
func (r *Resolver) shebang(head []byte, size int64) (string, string, []string, error) {
	line, _, ok := strings.Cut(string(head), "\n")
	if !ok && int64(len(head)) < size || len(line) > maxShebang {
		return "", "", nil, refuse("unsupported shebang: the first line is longer than %d bytes", maxShebang)
	}
	bad := func() (string, string, []string, error) {
		return "", "", nil, refuse("unsupported shebang %s: nazar runs #!/usr/bin/env NAME or #!/absolute/interpreter with at most one argument", show(strings.TrimRight(line, "\r")))
	}
	if strings.ContainsRune(line, 0) {
		return bad()
	}
	f := strings.Fields(strings.TrimPrefix(line, "#!"))
	var entry string
	var arg []string
	switch {
	case len(f) == 2 && (f[0] == "/usr/bin/env" || f[0] == "/bin/env") && !strings.HasPrefix(f[1], "-") && !strings.Contains(f[1], "/"):
		p, err := r.locate(f[1])
		if err != nil {
			return "", "", nil, err
		}
		entry = p
	case (len(f) == 1 || len(f) == 2) && filepath.IsAbs(f[0]) && filepath.Base(f[0]) != "env":
		entry, arg = f[0], f[1:]
	default:
		return bad()
	}
	p, err := r.real(filepath.Base(entry), entry)
	if err != nil {
		return "", "", nil, err
	}
	return entry, p, arg, nil
}

// refusedNames are receivers S12 showed the loaders can't reach, or that
// this version has no target rule for (secrets design 6.3, D7), by base
// name ignoring case: the entry's, the image's, the script's, and a direct
// interpreter's script or -m module.
var refusedNames = map[string]string{
	"pipx":       "pipx removes PYTHONPATH before it runs the tool, so nazar's loader never runs there; run the tool's own command instead",
	"bun":        "Bun ignores NODE_OPTIONS, so nazar's loader never runs in it",
	"bunx":       "Bun ignores NODE_OPTIONS, so nazar's loader never runs in it",
	"npm-cli.js": "npm is not a nazar run launcher in this version; use npx",
	"npm":        "npm is not a nazar run launcher in this version; use npx",
	"pnpm.cjs":   "pnpm is not a nazar run launcher in this version",
	"pnpm":       "pnpm is not a nazar run launcher in this version",
	"pnpx":       "pnpm is not a nazar run launcher in this version",
	"uvx":        "uvx is not a nazar run launcher in this version",
	"uv":         "uv is not a nazar run launcher in this version",
	"yarn":       "yarn is not a nazar run launcher in this version",
	"yarn.js":    "yarn is not a nazar run launcher in this version",
}

// npxScript is the realpath base name of npm's bin/npx.
const npxScript = "npx-cli.js"

// usePython is where a refusal of a python that can't be a receiver sends
// the user: spike S14 saw mise's pythons run as exec'd.
const usePython = "use another python3, such as mise's, and add its folder to defaults.trustedPath"

// frameworkStub reports whether image is a framework build's python,
// <X>.framework/Versions/<v>/bin/<python>: a stub that execs
// Resources/Python.app/Contents/MacOS/Python in the same process (Homebrew's,
// python.org's, Xcode's; spike S14), which the agent refuses as a second
// exec. Refused at resolve, before any dialog.
func frameworkStub(image string) bool {
	versions := filepath.Dir(filepath.Dir(filepath.Dir(image)))
	return strings.EqualFold(filepath.Base(filepath.Dir(image)), "bin") &&
		strings.EqualFold(filepath.Base(versions), "Versions") &&
		strings.HasSuffix(strings.ToLower(filepath.Base(filepath.Dir(versions))), ".framework")
}

// kind decides Kind and Family from base names, ignoring case as APFS
// does (6.3.6 step 7), and refuses what no loader reaches.
func (r *Resolver) kind(res *Resolution, entryBase string, argv []string) error {
	names := []string{entryBase, filepath.Base(res.Image.Path)}
	if res.Script != nil {
		names = append(names, filepath.Base(res.Script.Path))
	}
	for _, n := range names {
		if why, ok := refusedNames[strings.ToLower(n)]; ok {
			return refuse("%s", why)
		}
	}
	img := filepath.Base(res.Image.Path)
	switch {
	case !config.Interpreter(img):
		return refuse("late-env needs node or python; %s is a program, which no loader can reach", show(entryBase))
	case slices.Contains(r.ShimDirs, filepath.Dir(res.Image.Path)):
		return refuse("%s is Apple's xcode-select shim; Apple's %s can't take a secret by late-env: %s", show(img), show(img), usePython)
	case strings.HasPrefix(strings.ToLower(img), "node"):
		res.Family = FamilyNode
	case frameworkStub(res.Image.Path):
		return refuse("%s is a framework build of Python, which starts itself again, so it can't take a secret by late-env: %s", show(img), usePython)
	default:
		res.Family = FamilyPython
	}
	res.Kind = KindInterpreter
	if res.Script != nil {
		if strings.EqualFold(filepath.Base(res.Script.Path), npxScript) && res.Family == FamilyNode {
			res.Kind = KindLauncher
		}
		return nil
	}
	// A launcher run as a direct interpreter's script or module would get
	// the value in its own process (D7): it runs by its own name or not.
	var scripts []string
	for _, fe := range config.FileElements(argv, true) {
		scripts = append(scripts, filepath.Base(fe.Path))
	}
	if i := slices.Index(argv, "-m"); i > 0 && i+1 < len(argv) {
		scripts = append(scripts, argv[i+1])
	}
	for _, n := range scripts {
		if _, ok := refusedNames[strings.ToLower(n)]; ok || strings.EqualFold(n, npxScript) {
			return refuse("%s must be run by its own name, not as a script of %s", show(n), show(img))
		}
	}
	return nil
}

// skipsSite returns the first python option in opts that keeps the loader
// from running (-I, -E, -S, alone or combined, 6.3.1 step 5), or "".
// Options end at the first argument that is not one, at "--", and at -c
// or -m; -W, -X and --check-hash-based-pycs take a value.
func skipsSite(opts []string) string {
	for i := 0; i < len(opts); i++ {
		a := opts[i]
		switch {
		case a == "--" || a == "-" || !strings.HasPrefix(a, "-"):
			return ""
		case a == "--check-hash-based-pycs":
			i++
			continue
		case strings.HasPrefix(a, "--"):
			continue
		}
	cluster:
		for j, c := range a[1:] {
			switch c {
			case 'I', 'E', 'S':
				return "-" + string(c)
			case 'c', 'm':
				return ""
			case 'W', 'X':
				if j == len(a)-2 {
					i++ // the value is the next argument
				}
				break cluster
			}
		}
	}
	return ""
}

// Recheck checks that every file res pinned is still what was pinned: the
// image by its identity and code identity, the script and the file
// elements by their bytes (6.3 steps 3 and 6). It is what the agent runs
// again right before it hands the value over.
func (r *Resolver) Recheck(res *Resolution) error {
	if err := Repin(res.Image); err != nil {
		return err
	}
	if r.CodeHash == nil {
		return refuse("can't read the code identity of %s", show(res.Image.Path))
	}
	if code, err := r.CodeHash(res.Image.Path); err != nil || !slices.Equal(code, res.ImageCode) {
		return refuse("%s changed", show(filepath.Base(res.Image.Path)))
	}
	if res.Script != nil {
		if err := Repin(*res.Script); err != nil {
			return err
		}
	}
	for _, f := range res.Files {
		if err := Repin(f); err != nil {
			return err
		}
	}
	return nil
}

// Identity is the receiver's identity for approvals (secrets design 6.3,
// D5): every realpath, the image's code identity, the hash of every other
// pinned file and the command line. Other bytes, another file or another
// argument is another receiver, so a remembered approval never serves it.
func (res *Resolution) Identity() string {
	var b strings.Builder
	fmt.Fprintf(&b, "run:%s#%x", strconv.Quote(res.Image.Path), res.ImageCode)
	if res.Script != nil {
		fmt.Fprintf(&b, " script:%s#%s", strconv.Quote(res.Script.Path), res.Script.SHA256)
	}
	for _, f := range res.Files {
		fmt.Fprintf(&b, " file:%s#%s", strconv.Quote(f.Path), f.SHA256)
	}
	b.WriteString(" argv:")
	for i, a := range res.ExecArgv {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Quote(a))
	}
	return b.String()
}

// Receiver is the record the run is judged and remembered by (caller.
// Synthetic): the realpath argv[0] resolved to (the script, for a
// script) and its own tail as argv, the directory it runs in, and as its
// code hash a digest of Identity and of env, the environment the receiver
// gets apart from what changes every run (the agent passes it), so the
// approval key changes with any pinned byte, argument, envAllow value or
// PATH (secrets design 6.3, D5). It claims no signature.
func (res *Resolution) Receiver(env []string) platform.ProcessInfo {
	path := res.Image.Path
	if res.Script != nil {
		path = res.Script.Path
	}
	h := sha256.New()
	h.Write([]byte(res.Identity()))
	sorted := slices.Clone(env)
	slices.Sort(sorted)
	for _, kv := range sorted {
		h.Write([]byte("\x00" + kv))
	}
	return platform.ProcessInfo{Path: path, Args: append([]string{path}, res.Tail...), Cwd: "/", Code: platform.CodeIdentity{CDHash: h.Sum(nil)}}
}

// Locate is the realpath argv0 names, the way Resolve finds it (through
// TrustedPath, shims refused) without pinning anything: what a command:
// matcher's argv[0] is compared by (match.Evaluator.Command).
func (r *Resolver) Locate(argv0 string) (string, error) {
	if argv0 == "" {
		return "", usage("empty")
	}
	entry, err := r.locate(argv0)
	if err != nil {
		return "", err
	}
	return r.real(argv0, entry)
}
