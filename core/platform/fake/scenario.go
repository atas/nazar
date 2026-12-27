package fake

import (
	"crypto/sha256"
	"os"

	"github.com/atas/nazar/core/platform"
)

// Well-known identities used across tests (values from spec 4.2 and spike S3).
var (
	ITermCode  = platform.CodeIdentity{Signed: true, TeamID: "H7V7XYVQ7D", SigningID: "com.googlecode.iterm2", CDHash: []byte{0x17}}
	ClaudeCode = platform.CodeIdentity{Signed: true, TeamID: "Q6L2SF6YDW", SigningID: "com.anthropic.claude-code", CDHash: []byte{0xc1}}
	AppleCode  = func(id string) platform.CodeIdentity {
		return platform.CodeIdentity{Signed: true, Apple: true, SigningID: id, CDHash: []byte(id)}
	}
	Unsigned = platform.CodeIdentity{}
	// NazarCLICode, AWSCode and KubectlCode sign NazarCLIProc, AWSProc and
	// KubectlProc.
	NazarCLICode = platform.CodeIdentity{Signed: true, TeamID: "NAZARTEAM0", SigningID: "dev.nazar.cli", CDHash: []byte{0x9a}}
	AWSCode      = platform.CodeIdentity{Signed: true, TeamID: "94KV3E626L", SigningID: "aws", CDHash: []byte{0xa5}}
	KubectlCode  = platform.CodeIdentity{Signed: true, TeamID: "KUBETEAM01", SigningID: "kubectl", CDHash: []byte{0x0c}}
)

// FileCodeHash is a CodeHashFunc that hashes the real file at path: the
// first 20 bytes of its SHA-256, the length of a cdhash.
func FileCodeHash(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:20], nil
}

// InstallITerm installs iTerm2 with its real team, as on a typical Mac:
// app: team pins come from the INSTALLED app when a config is approved
// (spec 4.2), so a test that approves `app: com.googlecode.iterm2` gets a
// working matcher.
func (f *Fake) InstallITerm() {
	f.InstallApp("/Applications/iTerm.app", "com.googlecode.iterm2", ITermCode)
}

// Chain is the shape spike S3 observed for a command in an iTerm2 tab:
// iTerm2 → iTermServer → /usr/bin/login (root) → bash (login shell) → extra
// processes (outermost first).
type Chain struct {
	App, Server, Login, Shell platform.ProcessRef
	Procs                     []platform.ProcessRef // extra processes, outermost first
}

// Peer is the innermost process.
func (c Chain) Peer() platform.ProcessRef {
	if len(c.Procs) == 0 {
		return c.Shell
	}
	return c.Procs[len(c.Procs)-1]
}

// ITermTab launches a fresh iTerm-style tab (reusing app when non-zero) and
// then extra processes under its shell, each a child of the previous one.
func (f *Fake) ITermTab(app platform.ProcessRef, extra ...Proc) Chain {
	if app.IsZero() {
		app = f.Launch(platform.ProcessRef{}, iTermApp())
	}
	c := f.tabUnder(f.Launch(app, Proc{Path: "/Applications/iTerm.app/Contents/MacOS/iTermServer-3.6", Code: ITermCode}), extra...)
	c.App = app
	return c
}

// iTermApp is iTerm2 itself, as launchd starts it.
func iTermApp() Proc {
	return Proc{
		Path: "/Applications/iTerm.app/Contents/MacOS/iTerm2", Code: ITermCode,
		App: &App{BundleID: "com.googlecode.iterm2", Name: "iTerm2"},
	}
}

// tabUnder launches a tab's processes under its server: /usr/bin/login
// (root), the login shell, and extra under the shell, each a child of the
// previous one. The chain's App is the caller's to set.
func (f *Fake) tabUnder(server platform.ProcessRef, extra ...Proc) Chain {
	c := Chain{Server: server}
	c.Login = f.Launch(c.Server, Proc{Path: "/usr/bin/login", Root: true, Code: AppleCode("com.apple.login")})
	c.Shell = f.Launch(c.Login, Proc{Path: "/bin/bash", Args: []string{"-bash"}, Cwd: "/Users/u/projects/foo", Code: AppleCode("com.apple.bash")})
	parent := c.Shell
	for _, p := range extra {
		parent = f.Launch(parent, p)
		c.Procs = append(c.Procs, parent)
	}
	return c
}

// AppleProc is a program of macOS at path, which Apple signs as id; args
// are its whole argv.
func AppleProc(path, id string, args ...string) Proc {
	return Proc{Path: path, Args: args, Cwd: "/Users/u/projects/foo", Code: AppleCode(id)}
}

// SSHProc is Apple's /usr/bin/ssh as a peer.
func SSHProc(args ...string) Proc {
	return AppleProc("/usr/bin/ssh", "com.apple.openssh", append([]string{"ssh"}, args...)...)
}

// GitFetchProc is the `git fetch origin` of Apple's Command Line Tools.
func GitFetchProc() Proc {
	return AppleProc("/Library/Developer/CommandLineTools/usr/bin/git", "com.apple.git", "git", "fetch", "origin")
}

// GitTransportProc is the HTTPS transport that git fetch starts, the
// receiver of a credential helper's answer.
func GitTransportProc() Proc {
	return AppleProc("/Library/Developer/CommandLineTools/usr/libexec/git-core/git-remote-http", "com.apple.git-remote-http", "git-remote-https", "origin", "https://github.com/atas/nazar.git")
}

// NazarCLIProc is the installed nazar CLI, signed as NazarCLICode.
func NazarCLIProc(args ...string) Proc {
	return Proc{Path: "/Users/u/Library/nazar/nazar-agent.app/Contents/MacOS/nazar", Args: append([]string{"nazar"}, args...), Code: NazarCLICode}
}

// GitHelperProc is the nazar CLI as git's credential helper.
func GitHelperProc() Proc {
	p := NazarCLIProc()
	p.Args = []string{"git-credential-nazar", "get"}
	return p
}

// AWSProc is the AWS CLI, signed as AWSCode.
func AWSProc(args ...string) Proc {
	return Proc{Path: "/usr/local/aws-cli/aws", Args: append([]string{"aws"}, args...), Cwd: "/Users/u/projects/foo", Code: AWSCode}
}

// KubectlProc is a team-signed kubectl, KubectlCode.
func KubectlProc(args ...string) Proc {
	return Proc{Path: "/usr/local/bin/kubectl", Args: append([]string{"kubectl"}, args...), Cwd: "/Users/u/projects/foo", Code: KubectlCode}
}

// ClaudeProc is Claude Code's CLI.
func ClaudeProc() Proc {
	return Proc{Path: "/Users/u/.local/bin/claude", Args: []string{"claude"}, Code: ClaudeCode}
}

// GitProc is Apple's git, a step between a tool and ssh.
func GitProc(args ...string) Proc {
	return AppleProc("/usr/bin/git", "com.apple.git", append([]string{"git"}, args...)...)
}

// OrphanedITermTab is a tab nazar-agent never saw below its iTerm2: the tab
// was opened and iTerm2 updated and restarted before anything in the tab
// used the agent. Its server (iTermServer copied to Application Support,
// signed by iTerm2's team) is parented by launchd and answers for itself,
// and a new iTerm2 runs. Server is the orphaned helper, App the new iTerm2;
// extra runs under the tab's login shell as in ITermTab. No Resolver saw the
// server below an app, so the chain is unknown (THREAT-MODEL 5.14).
func (f *Fake) OrphanedITermTab(extra ...Proc) Chain {
	old := f.Launch(platform.ProcessRef{}, iTermApp())
	c := f.tabUnder(f.Launch(old, Proc{
		Path: "/Users/u/Library/Application Support/iTerm2/iTermServer-3.7.4",
		Code: platform.CodeIdentity{Signed: true, TeamID: "H7V7XYVQ7D", SigningID: "iTermServer", CDHash: []byte{0x5e}},
	}), extra...)
	f.Exit(old) // the update restarted iTerm2: the server is re-parented to launchd
	c.App = f.Launch(platform.ProcessRef{}, iTermApp())
	return c
}

// OrphanedClaudeTab is Claude Code in an orphaned iTerm2 tab:
// iTermServer-3.7.4 (orphaned, never seen) > login > bash > claude > bash >
// git > ssh. Procs[0] is claude; the peer is ssh.
func (f *Fake) OrphanedClaudeTab() Chain {
	bash := AppleProc("/bin/bash", "com.apple.bash", "bash", "-c", "git fetch")
	return f.OrphanedITermTab(ClaudeProc(), bash, GitProc("fetch"), SSHProc("git@github.com"))
}

// LaunchApp launches an app as launchd starts it: the executable at path,
// signed as code, with the bundle ID and name the platform lists it under.
func (f *Fake) LaunchApp(path, bundleID, name string, code platform.CodeIdentity) platform.ProcessRef {
	return f.Launch(platform.ProcessRef{}, Proc{Path: path, Code: code, App: &App{BundleID: bundleID, Name: name}})
}

// ClaudeApp launches Claude.app, which Claude Code's team signs.
func (f *Fake) ClaudeApp() platform.ProcessRef {
	return f.LaunchApp("/Applications/Claude.app/Contents/MacOS/Claude", "com.anthropic.claudefordesktop", "Claude", ClaudeCode)
}
