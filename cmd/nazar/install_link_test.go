package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/atas/nazar/internal/testutil"
)

// pkgBin makes a package manager's bin folder: a nazar link to the
// bundle's CLI, and tells the CLI it was run through that link.
func pkgBin(t *testing.T, h *harness) (bin string) {
	t.Helper()
	bin = filepath.Join(h.home, "pkg", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.Symlink(t, h.app.CLI, filepath.Join(bin, cliExeName))
	h.a.selfPath = func() (string, error) { return filepath.Join(bin, cliExeName), nil }
	return bin
}

func installedProgram(t *testing.T, h *harness) string {
	t.Helper()
	plist := filepath.Join(h.home, "Library", "LaunchAgents", "dev.nazar.agent.plist")
	return plutil(t, "-extract", "ProgramArguments.0", "raw", "-o", "-", plist)
}

// Run through a link that has a nazar-agent link to this bundle's agent
// beside it (Homebrew's bin), install names that link in the LaunchAgent,
// so an upgrade that moves the link needs no new install, and makes no
// links of its own: the ones it was run through are kept by whoever made
// them, and links into the versioned bundle would dangle after an upgrade.
func TestInstallNamesTheAgentLinkNextToTheLinkItWasRunThrough(t *testing.T) {
	h := newHarness(t)
	bin := pkgBin(t, h)
	link := filepath.Join(bin, appExeName)
	testutil.Symlink(t, h.app.MainExe, link)
	h.mustRun(t, "--json", "install")
	if got := installedProgram(t, h); got != link {
		t.Fatalf("program %q, want the link %q", got, link)
	}
	wantNoLinks(t, filepath.Join(h.home, ".local", "bin"), linkNames...)
	if inst := decodeOut[Installation](t, h); inst.App != h.app.Bundle || len(inst.Links) != 0 || inst.PathHint != "" {
		t.Fatalf("%+v", inst)
	}
	// A link through another link is followed to the end.
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	hop := filepath.Join(h.home, "pkg", "opt-nazar-agent")
	testutil.Symlink(t, h.app.MainExe, hop)
	testutil.Symlink(t, hop, link)
	h.mustRun(t, "install")
	if got := installedProgram(t, h); got != link {
		t.Fatalf("program %q, want the link %q", got, link)
	}
	// Asked for links, it makes them; the LaunchAgent still names the link.
	mine := filepath.Join(h.home, "mine")
	h.mustRun(t, "install", "--bin-dir", mine)
	wantLinks(t, mine, h.app.CLI, linkNames...)
	if got := installedProgram(t, h); got != link {
		t.Fatalf("with --bin-dir: program %q, want the link %q", got, link)
	}
}

// Only a link to this bundle's agent counts. A nazar-agent next to the CLI's
// link that is a link to another file, a link to nothing, a copy or a
// folder is not used: the LaunchAgent names the bundle's agent and install
// makes its links, as it does when run by the bundle's own path.
func TestInstallIgnoresALookAlikeAgentLink(t *testing.T) {
	other := func(h *harness) string { return fakeBundle(t, filepath.Join(h.home, "other")).MainExe }
	cases := map[string]func(t *testing.T, h *harness, link string){
		"no agent link": func(*testing.T, *harness, string) {},
		"link to another bundle's agent": func(t *testing.T, h *harness, link string) {
			testutil.Symlink(t, other(h), link)
		},
		"link to this bundle's CLI": func(t *testing.T, h *harness, link string) {
			testutil.Symlink(t, h.app.CLI, link)
		},
		"dangling link": func(t *testing.T, h *harness, link string) {
			testutil.Symlink(t, filepath.Join(h.home, "gone", appExeName), link)
		},
		"a file, not a link": func(t *testing.T, h *harness, link string) {
			testutil.Script(t, link)
		},
		"a folder": func(t *testing.T, _ *harness, link string) {
			if err := os.Mkdir(link, 0o755); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			bin := pkgBin(t, h)
			setup(t, h, filepath.Join(bin, appExeName))
			h.mustRun(t, "install")
			if got := installedProgram(t, h); got != h.app.MainExe {
				t.Fatalf("program %q, want the bundle's agent %q", got, h.app.MainExe)
			}
			wantLinks(t, filepath.Join(h.home, ".local", "bin"), h.app.CLI, linkNames...)
		})
	}
	t.Run("run by the bundle's own path", func(t *testing.T) {
		h := newHarness(t)
		h.a.selfPath = func() (string, error) { return h.app.CLI, nil }
		h.mustRun(t, "install")
		if got := installedProgram(t, h); got != h.app.MainExe {
			t.Fatalf("program %q, want %q", got, h.app.MainExe)
		}
		wantLinks(t, filepath.Join(h.home, ".local", "bin"), h.app.CLI, linkNames...)
	})
	t.Run("a relative path", func(t *testing.T) {
		h := newHarness(t)
		pkgBin(t, h)
		h.a.selfPath = func() (string, error) { return "nazar", nil }
		h.mustRun(t, "install")
		if got := installedProgram(t, h); got != h.app.MainExe {
			t.Fatalf("program %q, want %q", got, h.app.MainExe)
		}
	})
}

// The link's path goes into the plist, so it is checked like the bundle's.
func TestInstallRefusesAnAgentLinkThatCannotBeWrittenIntoAPlist(t *testing.T) {
	h := newHarness(t)
	bin := filepath.Join(h.home, "pkg\x01", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.Symlink(t, h.app.CLI, filepath.Join(bin, cliExeName))
	testutil.Symlink(t, h.app.MainExe, filepath.Join(bin, appExeName))
	h.a.selfPath = func() (string, error) { return filepath.Join(bin, cliExeName), nil }
	if code := h.run("install"); code != 1 {
		t.Fatalf("exit %d %s", code, h.errb)
	}
	lstatGone(t, filepath.Join(h.home, "Library", "LaunchAgents", "dev.nazar.agent.plist"), "plist")
	if len(h.launchctl) != 0 {
		t.Fatalf("launchctl ran: %q", h.launchctl)
	}
}
