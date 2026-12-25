package daemon

import (
	"path/filepath"
	"strings"

	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/platform"
)

// gitReceiver is the receiver of a git credential request (secrets design
// 6.1): the CLI's parent, which is git's HTTPS transport when the
// transport runs the helper by its path. For `credential.helper = nazar`
// git runs `git credential-nazar get`, which runs the CLI as its child: a
// parent that is Apple's own git (by signature, never by path or name)
// running exactly that is skipped, once, and its parent is the receiver.
// Anything else, a look-alike git included, is the receiver itself.
//
// Without code signatures (Linux) there is no Apple git to recognise, and
// git runs every helper through `/bin/sh -c`, which on Debian and Ubuntu
// is dash and stays as the helper's parent (macOS's sh execs it). So there
// the dispatcher is known by what it runs (a `git` running
// `credential-nazar`) and the shell by what it was told to run (the
// helper's command line, nothing else), and each is stepped over once. A
// to: rule still has to match what is left, and only the file the kernel
// reports as running can match path: (match.Evaluator.path). Both must be
// the system's own files (isSystemGit, isSystemShell): a git or sh from a
// folder the user can write to is not stepped over, so it is the receiver
// itself and a to: rule that names the transport refuses it. Otherwise a
// look-alike git set as the helper would run the real one, read the token
// and pass as the transport above it.
func (d *Daemon) gitReceiver(peer *caller.Chain) *caller.Chain {
	recv := peer.Parent()
	p, ok := recv.Peer()
	if !ok {
		return recv
	}
	if d.traits.CodeSigning {
		if p.Code.Team() == platform.AppleTeam && p.Code.SigningID == "com.apple.git" && len(p.Args) >= 2 && p.Args[1] == "credential-nazar" {
			return recv.Parent()
		}
		return recv
	}
	if isSystemGit(p) && len(p.Args) >= 2 && p.Args[1] == "credential-nazar" {
		recv = recv.Parent()
		if p, ok = recv.Peer(); !ok {
			return recv
		}
	}
	if isHelperShell(p) {
		return recv.Parent()
	}
	return recv
}

// isSystemGit reports whether p runs the system's git: the file the kernel
// reports is git under /bin, /usr/bin or git's own folder there, which only
// root can write to. A git elsewhere (Homebrew's, one under the home
// folder) is a program like any other, and is the receiver itself.
func isSystemGit(p platform.ProcessInfo) bool {
	switch dir, base := filepath.Split(p.Path); dir {
	case "/bin/", "/usr/bin/", "/usr/lib/git-core/", "/usr/libexec/git-core/":
		return base == "git"
	}
	return false
}

// isHelperShell reports whether p is the /bin/sh git runs a credential
// helper through (run-command.c, prepare_shell_cmd, which passes the
// command again as $0): `sh -c '<helper> get' '<helper> get'`, or `sh -c
// '<cmd> "$@"' <cmd> <args…>` for a command with separate arguments. It
// must be the system's shell (sh, dash or bash under /bin or /usr/bin, by
// the file the kernel reports) given that one command and nothing else:
// the command runs the nazar helper (`git credential-nazar …` or the
// `git-credential-nazar` link by its path), with no `;`, `|`, `&&` or
// redirection, which would make the shell a program of its own. The
// positional parameters ($0 and the "$@" arguments) are not parsed by
// the shell, so they are only required to be what git puts there.
func isHelperShell(p platform.ProcessInfo) bool {
	if !isSystemShell(p) || len(p.Args) < 3 || p.Args[1] != "-c" {
		return false
	}
	command, rest := p.Args[2], p.Args[3:]
	switch {
	case len(rest) == 0:
	case len(rest) == 1 && rest[0] == command:
	default:
		c, ok := strings.CutSuffix(command, ` "$@"`)
		if !ok || len(rest) < 2 || rest[0] != c {
			return false
		}
		command = c
	}
	if strings.ContainsAny(command, ";|&<>()`$\n") {
		return false
	}
	f := strings.Fields(command)
	if len(f) == 0 {
		return false
	}
	if len(f) == 1 {
		// `sh -c '<link> "$@"' <link> get`: the link by its path alone.
		return len(rest) >= 2 && filepath.Base(f[0]) == "git-credential-nazar"
	}
	switch filepath.Base(f[0]) {
	case "git":
		return f[1] == "credential-nazar"
	case "git-credential-nazar":
		return true
	}
	return false
}

// isShellC reports whether p is the system's shell running one command
// line for a program (`/bin/sh -c "<command>"`, as the SDKs run
// credential_process): sh, dash or bash under /bin or /usr/bin, by the
// file the kernel reports, with -c and the command as its only arguments.
// What the command is does not matter here: the pipe check says whether
// the shell can read the output, and the rules are judged on the chain.
func isShellC(p platform.ProcessInfo) bool {
	return isSystemShell(p) && len(p.Args) == 3 && p.Args[1] == "-c"
}

// isSystemShell reports whether p runs the system's shell: sh, dash or
// bash under /bin or /usr/bin, by the file the kernel reports (never
// argv[0], which the caller chooses).
func isSystemShell(p platform.ProcessInfo) bool {
	dir, base := filepath.Split(p.Path)
	if dir != "/bin/" && dir != "/usr/bin/" {
		return false
	}
	switch base {
	case "sh", "dash", "bash":
		return true
	}
	return false
}
