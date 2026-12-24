package main

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/atas/nazar/core/control"
)

// editFixture is a Linux CLI at a terminal with a stub agent that holds a
// config file and serves config.read, config.write and config.check.
type editFixture struct {
	h       *harness
	file    []byte   // what the stub agent holds
	written [][]byte // every config.write's data
	bases   []string // and its base
	refuse  *control.Problem
	edited  []string // the paths the editor seam was given
}

func hashOf(data []byte) string { return "h" + base64.StdEncoding.EncodeToString(data) }

func newEditFixture(t *testing.T, file string) *editFixture {
	t.Helper()
	f := &editFixture{h: linuxHarness(t), file: []byte(file)}
	f.h.a.stdinTerminal = func() bool { return true }
	f.h.serve(t, func(_ context.Context, req control.Request, out control.Emitter) {
		switch req.Command {
		case control.CmdConfigRead:
			out.Emit(control.ConfigFile{TypeMeta: control.Meta(control.KindConfigFile), Data: f.file, Hash: hashOf(f.file)})
		case control.CmdConfigWrite:
			if f.refuse != nil {
				out.Emit(f.refuse)
				return
			}
			data, err := base64.StdEncoding.DecodeString(req.Args["data"])
			if err != nil {
				t.Errorf("config.write data: %v", err)
			}
			f.written, f.bases = append(f.written, data), append(f.bases, req.Args["base"])
			f.file = data
			out.Emit(control.ConfigFile{TypeMeta: control.Meta(control.KindConfigFile), Hash: hashOf(data)})
		case control.CmdConfigCheck:
			out.Emit(control.ConfigCheck{TypeMeta: control.Meta(control.KindConfigCheck), Path: f.h.a.configPath(), Valid: true,
				ActiveHash: "abc", Problems: []control.ConfigProblem{}})
		default:
			replyFor(req, out)
		}
	})
	return f
}

// editor sets the editor seam: it records the file and replaces its
// content with what change gives for it.
func (f *editFixture) editor(t *testing.T, change func(old string) string) {
	f.h.a.editor = func(path string) error {
		f.edited = append(f.edited, path)
		fi, err := os.Stat(path)
		if err != nil {
			return err
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("the editor's copy has mode %v, want 0600", fi.Mode().Perm())
		}
		old, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(path, []byte(change(string(old))), 0o600)
	}
}

func (f *editFixture) commands() []string {
	var out []string
	for _, r := range f.h.requests() {
		out = append(out, r.Command)
	}
	return out
}

const editConfig = "apiVersion: nazar/v1\nkind: Config\n"

// config edit reads the file from the agent, runs the editor on a private
// copy, sends the new content with the hash it read, and then prints what
// config check prints. The copy is gone afterwards.
func TestLinuxConfigEditWritesAChange(t *testing.T) {
	f := newEditFixture(t, editConfig)
	runtime := t.TempDir()
	f.h.env["XDG_RUNTIME_DIR"] = runtime
	var seen string
	f.editor(t, func(old string) string { seen = old; return old + "# edited\n" })
	if code := f.h.run("config", "edit"); code != control.ExitOK {
		t.Fatalf("exit %d, stderr %q", code, f.h.errb)
	}
	if seen != editConfig {
		t.Fatalf("the editor saw %q, want the agent's file", seen)
	}
	if len(f.written) != 1 || string(f.written[0]) != editConfig+"# edited\n" || f.bases[0] != hashOf([]byte(editConfig)) {
		t.Fatalf("written %q with base %q", f.written, f.bases)
	}
	if got, want := f.commands(), []string{control.CmdConfigRead, control.CmdConfigWrite, control.CmdConfigCheck}; !slices.Equal(got, want) {
		t.Fatalf("requests %v, want %v", got, want)
	}
	if len(f.edited) != 1 || filepath.Dir(f.edited[0]) != runtime {
		t.Fatalf("the editor was given %v, want one file in $XDG_RUNTIME_DIR %s", f.edited, runtime)
	}
	if _, err := os.Lstat(f.edited[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the copy was left behind: %v", err)
	}
	if ents, _ := os.ReadDir(runtime); len(ents) != 0 {
		t.Fatalf("left in the runtime folder: %v", ents)
	}
	// What config check prints.
	edit := f.h.out.String()
	if code := f.h.run("config", "check"); code != control.ExitOK || f.h.out.String() != edit || edit == "" {
		t.Fatalf("config edit printed %q, config check prints %q", edit, f.h.out.String())
	}
}

// Content the editor left as it was is not written.
func TestLinuxConfigEditUnchangedWritesNothing(t *testing.T) {
	f := newEditFixture(t, editConfig)
	f.editor(t, func(old string) string { return old })
	if code := f.h.run("config", "edit"); code != control.ExitOK {
		t.Fatalf("exit %d, stderr %q", code, f.h.errb)
	}
	if len(f.written) != 0 || slices.Contains(f.commands(), control.CmdConfigWrite) {
		t.Fatalf("an unchanged file was written: %v", f.commands())
	}
	if !strings.Contains(f.h.errb.String(), "no change") {
		t.Fatalf("stderr %q does not say nothing changed", f.h.errb)
	}
	if _, err := os.Lstat(f.edited[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the copy was left behind: %v", err)
	}
}

// Without a terminal there is no editor to run: nothing is asked of the
// agent.
func TestLinuxConfigEditNeedsATerminal(t *testing.T) {
	f := newEditFixture(t, editConfig)
	f.h.a.stdinTerminal = func() bool { return false }
	f.editor(t, func(old string) string { t.Error("the editor ran"); return old })
	if code := f.h.run("config", "edit"); code != control.ExitError || !strings.Contains(f.h.errb.String(), "terminal") {
		t.Fatalf("exit %d, stderr %q", code, f.h.errb)
	}
	if len(f.h.requests()) != 0 {
		t.Fatalf("requests %v", f.commands())
	}
}

// An editor that fails writes nothing, and the copy is removed.
func TestLinuxConfigEditEditorFails(t *testing.T) {
	f := newEditFixture(t, editConfig)
	f.h.a.editor = func(path string) error {
		f.edited = append(f.edited, path)
		os.WriteFile(path, []byte("half an edit"), 0o600)
		return errors.New("exit status 1")
	}
	if code := f.h.run("config", "edit"); code != control.ExitError || !strings.Contains(f.h.errb.String(), "exit status 1") {
		t.Fatalf("exit %d, stderr %q", code, f.h.errb)
	}
	if len(f.written) != 0 {
		t.Fatalf("written after a failed editor: %q", f.written)
	}
	if _, err := os.Lstat(f.edited[0]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the copy was left behind: %v", err)
	}
}

// When the agent refuses the write (the file changed meanwhile), the edit
// is not lost: the copy stays and the message names it.
func TestLinuxConfigEditKeepsARefusedEdit(t *testing.T) {
	f := newEditFixture(t, editConfig)
	f.refuse = control.NewProblem(control.CodeError, "config.yaml changed since the edit started; nothing was written")
	f.editor(t, func(old string) string { return old + "# mine\n" })
	if code := f.h.run("config", "edit"); code != control.ExitError {
		t.Fatalf("exit %d, stderr %q", code, f.h.errb)
	}
	t.Cleanup(func() { os.Remove(f.edited[0]) })
	if got := f.h.errb.String(); !strings.Contains(got, "changed since the edit started") || !strings.Contains(got, f.edited[0]) {
		t.Fatalf("stderr %q names neither the reason nor the copy", got)
	}
	if b, err := os.ReadFile(f.edited[0]); err != nil || string(b) != editConfig+"# mine\n" {
		t.Fatalf("the copy: %q, %v", b, err)
	}
}

// The copy goes to the system temp folder when $XDG_RUNTIME_DIR is unset
// or not an absolute path.
func TestLinuxConfigEditTempDir(t *testing.T) {
	for _, dir := range []string{"", "relative/run"} {
		f := newEditFixture(t, editConfig)
		f.h.env["XDG_RUNTIME_DIR"] = dir
		f.editor(t, func(old string) string { return old })
		if code := f.h.run("config", "edit"); code != control.ExitOK {
			t.Fatalf("exit %d, stderr %q", code, f.h.errb)
		}
		if got := filepath.Dir(f.edited[0]); got != filepath.Clean(os.TempDir()) {
			t.Fatalf("XDG_RUNTIME_DIR=%q: the copy was in %s, want %s", dir, got, os.TempDir())
		}
	}
}

// The editor is $VISUAL, else $EDITOR, else vi, run by the shell with the
// file as its argument, so a value with flags works.
func TestEditorCommand(t *testing.T) {
	for _, c := range []struct {
		visual, editor, want string
	}{
		{"", "", "vi"},
		{"", "nano", "nano"},
		{"code -w", "nano", "code -w"},
		{"  ", "nano", "nano"},
	} {
		env := map[string]string{"VISUAL": c.visual, "EDITOR": c.editor}
		argv := editorCommand(func(k string) string { return env[k] }, "/run/user/1000/nazar-config-1.yaml")
		want := []string{"/bin/sh", "-c", c.want + ` "$1"`, "sh", "/run/user/1000/nazar-config-1.yaml"}
		if !slices.Equal(argv, want) {
			t.Errorf("VISUAL=%q EDITOR=%q: %q, want %q", c.visual, c.editor, argv, want)
		}
	}
}

// config edit is in the Linux usage, help and completion. macOS has no
// such command: it stays an unknown subcommand, exactly as before.
func TestConfigEditIsLinuxOnly(t *testing.T) {
	h := linuxHarness(t)
	h.run("help")
	if !strings.Contains(h.out.String(), "  config edit") {
		t.Fatalf("the Linux usage has no config edit:\n%s", h.out)
	}
	if code := h.run("config", "edit", "--help"); code != control.ExitOK || !strings.Contains(h.out.String(), "$VISUAL") {
		t.Fatalf("config edit --help: exit %d\n%s%s", code, h.out, h.errb)
	}
	if got, _ := h.complete(t, "config", ""); !slices.Contains(got, "edit") {
		t.Fatalf("Linux completion of config: %v", got)
	}

	m := newHarness(t)
	m.a.stdinTerminal = func() bool { return true }
	m.a.editor = func(string) error { t.Error("the editor ran on macOS"); return nil }
	m.serve(t, func(_ context.Context, req control.Request, out control.Emitter) { replyFor(req, out) })
	code := m.run("config", "edit")
	if code != control.ExitUsage || !strings.Contains(m.errb.String(), `unknown config subcommand "edit"`) {
		t.Fatalf("macOS config edit: exit %d, stderr %q", code, m.errb)
	}
	if len(m.requests()) != 0 {
		t.Fatalf("macOS config edit sent %v", m.requests())
	}
	m.run("help")
	if strings.Contains(m.out.String(), "config edit") {
		t.Fatal("the macOS usage names config edit")
	}
	if got, _ := m.complete(t, "config", ""); slices.Contains(got, "edit") {
		t.Fatalf("macOS completion of config: %v", got)
	}
	if code := m.run("config"); code != control.ExitUsage || !strings.Contains(m.errb.String(), "config needs a subcommand: check, apply\n") {
		t.Fatalf("macOS config: exit %d, stderr %q", code, m.errb)
	}
}
