package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
)

func (a *app) config(args []string) int {
	if len(args) == 0 {
		if a.linux {
			return a.usageError("config needs a subcommand: check, apply, edit")
		}
		return a.usageError("config needs a subcommand: check, apply")
	}
	sub, args := args[0], args[1:]
	switch {
	case sub == "check", sub == "apply":
	case sub == "edit" && a.linux:
	default:
		return a.usageError("unknown config subcommand %q", sub)
	}
	if _, err := a.parse(a.flags("config "+sub), args, 0); err != nil {
		return a.fail(err)
	}
	switch sub {
	case "check":
		return a.configCheck()
	case "edit":
		return a.configEditor()
	}
	return a.configApply()
}

// configEditor is `nazar config edit`, on Linux only. There config.yaml is
// the agent's file: you can read it and not write it (design 15.6). The
// command asks the agent for the file, runs your editor on a private copy,
// and sends the copy back when it changed, with the hash of what it read:
// the agent writes nothing when the file changed in between. A write is a
// hand edit. A tightening applies at once and a loosening is staged, so
// the command ends with what `nazar config check` prints.
//
// The copy is 0600 in $XDG_RUNTIME_DIR, or in the system temp folder
// without one, and is removed. It stays only when the agent refused the
// write, so the edit is not lost, and the message names it.
func (a *app) configEditor() int {
	if a.stdinTerminal == nil || !a.stdinTerminal() {
		return a.fail(control.NewProblem(control.CodeError, "config edit needs a terminal for the editor; to change a rule without one, use the rule commands (nazar help)"))
	}
	var file control.ConfigFile
	if err := a.call(control.CmdConfigRead, nil, control.KindConfigFile, &file); err != nil {
		return a.fail(err)
	}
	dir := a.getenv("XDG_RUNTIME_DIR")
	if !filepath.IsAbs(dir) {
		dir = os.TempDir()
	}
	f, err := os.CreateTemp(filepath.Clean(dir), "nazar-config-*.yaml")
	if err != nil {
		return a.fail(control.NewProblem(control.CodeError, "config edit: %v", err))
	}
	tmp := f.Name()
	keep := false
	defer func() {
		if !keep {
			os.Remove(tmp)
		}
	}()
	_, err = f.Write(file.Data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return a.fail(control.NewProblem(control.CodeError, "config edit: %v", err))
	}
	edit := a.editor
	if edit == nil {
		edit = a.runEditor
	}
	if err := edit(tmp); err != nil {
		return a.fail(control.NewProblem(control.CodeError, "config edit: the editor failed, nothing was written: %v", err))
	}
	data, err := readCapped(tmp, control.MaxConfigFileSize)
	if err != nil {
		return a.fail(control.NewProblem(control.CodeError, "config edit: nothing was written: %v", err))
	}
	if bytes.Equal(data, file.Data) {
		fmt.Fprintln(a.stderr, "nazar: no change; nothing was written")
		return a.configCheck()
	}
	var written control.ConfigFile
	err = a.call(control.CmdConfigWrite, map[string]string{"data": base64.StdEncoding.EncodeToString(data), "base": file.Hash}, control.KindConfigFile, &written)
	if err != nil {
		keep = true
		p := control.AsProblem(err)
		return a.fail(control.NewProblem(p.Code, "%s; your edit is kept in %s", p.Message, tmp))
	}
	return a.configCheck()
}

// readCapped reads the regular file at path, at most max bytes of it.
func readCapped(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > max {
		return nil, fmt.Errorf("the file is larger than %d bytes", max)
	}
	return data, nil
}

// configApply is `nazar config apply`: for a change made by hand in
// config.yaml, or one an edit left staged (denied, or its prompt not
// shown). It first asks nazar-agent what is staged (status, which reads
// what the agent has observed and observes nothing itself, so no
// background prompt starts here) and shows it, as `config check` does, so
// the person reads the change before the prompt; then it sends the
// config.apply bound to exactly that change (the hash from the reply,
// never typed or printed): when config.yaml holds anything else by then,
// nazar-agent asks nothing (exit 1) and `nazar config apply` again shows
// what it holds now. A hand edit the agent has not observed yet is not
// shown here: config.apply observes it and its prompt shows the diff.
func (a *app) configApply() int {
	var st control.Status
	if err := a.call(control.CmdStatus, nil, control.KindStatus, &st); err != nil {
		return a.fail(err)
	}
	var req map[string]string
	if st.Staged != nil {
		if err := checkStagedHash(st.Staged.Hash); err != nil {
			return a.fail(err)
		}
		req = map[string]string{"hash": st.Staged.Hash}
		if !a.json {
			fmt.Fprintf(a.stdout, "staged in config.yaml, waiting for your approval (%s):\n", a.approval())
			a.printStaged(st.Staged.Changes, st.Staged.Loosening)
		}
	}
	var d control.ConfigDiff
	if err := a.call(control.CmdConfigApply, req, control.KindConfigDiff, &d); err != nil {
		return a.fail(err)
	}
	return a.emit(d, func() {
		if d.Applied {
			fmt.Fprintln(a.stdout, "config change approved and applied")
			for _, c := range d.Changes {
				fmt.Fprintf(a.stdout, "  %s\n", term(c))
			}
		} else {
			fmt.Fprintln(a.stdout, "nothing is staged")
		}
	})
}

// printStaged is the human view of a staged change: what changes, then
// what of it loosens access.
func (a *app) printStaged(changes, loosening []string) {
	for _, c := range changes {
		fmt.Fprintf(a.stdout, "  %s\n", term(c))
	}
	for _, l := range loosening {
		fmt.Fprintf(a.stdout, "  loosens: %s\n", term(l))
	}
}

// validConfigHash reports whether h is the content hash of a config file
// as nazar-agent writes them: 64 lowercase hex digits. ("missing", its hash
// for no file, is not one: a staged change always has a file.)
func validConfigHash(h string) bool {
	if len(h) != 64 {
		return false
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// checkStagedHash refuses a hash nazar-agent gave for a staged change that
// is not a content hash: it is never sent back.
func checkStagedHash(hash string) error {
	if !validConfigHash(hash) {
		return control.NewProblem(control.CodeError, "nazar-agent staged the change under an invalid hash; run `nazar config check`")
	}
	return nil
}

// configCheck validates the file locally (so it works without Nazar.app),
// then asks Nazar.app for the staged diff. Exit: 1 invalid (beats staged),
// 4 staged, 0 ok.
func (a *app) configCheck() int {
	path := a.configPath()
	res := control.ConfigCheck{TypeMeta: control.Meta(control.KindConfigCheck), Path: path, Problems: []control.ConfigProblem{}}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		res.Valid = true
		res.Problems = append(res.Problems, control.ConfigProblem{Severity: string(config.SevWarning), Message: "no config file; every key is blocked"})
	case err != nil:
		return a.fail(control.NewProblem(control.CodeError, "reading %s: %v", path, err))
	default:
		// On Linux the file is judged as nazar-agent there judges it:
		// signed: and app: with team: are refused, since nothing can match
		// them.
		env := config.Env{Home: a.home(), NoCodeSigning: a.linux}
		if a.linux {
			// And ssh_agent.socket can't be set there (design 15.2).
			env.AgentSocket = a.system().AgentSocket()
		}
		_, probs := config.Parse(data, env)
		res.Valid = !probs.HasErrors()
		for _, p := range probs {
			res.Problems = append(res.Problems, control.ConfigProblem{Severity: string(p.Severity), Path: p.Path, Line: p.Line, Message: p.Message})
		}
	}
	running := true
	var remote control.ConfigCheck
	if err := a.call(control.CmdConfigCheck, nil, control.KindConfigCheck, &remote); err != nil {
		if control.AsProblem(err).Code != control.CodeUnavailable {
			return a.fail(err)
		}
		running = false
	} else if filepath.Clean(remote.Path) == filepath.Clean(path) {
		// The staged diff and Nazar.app's problems (unpinned app: matchers,
		// keys whose Secure Enclave policy no longer fits their gates) only
		// mean something for the file we validated. Nazar.app parses the
		// same file, so a parse problem it repeats is shown once.
		res.Staged, res.ActiveHash = remote.Staged, remote.ActiveHash
		res.Problems = mergeProblems(res.Problems, remote.Problems)
	}
	code := control.ExitOK
	switch {
	case !res.Valid:
		code = control.ExitError
	case res.Staged != nil:
		code = control.ExitStaged
	}
	if rc := a.emit(res, func() { a.printConfigCheck(res, running) }); rc != control.ExitOK {
		return rc
	}
	return code
}

// mergeProblems appends to local every problem of remote that local does
// not already hold (same severity, path, line and message), in order.
func mergeProblems(local, remote []control.ConfigProblem) []control.ConfigProblem {
	seen := make(map[control.ConfigProblem]bool, len(local))
	for _, p := range local {
		seen[p] = true
	}
	for _, p := range remote {
		if !seen[p] {
			seen[p] = true
			local = append(local, p)
		}
	}
	return local
}

// printConfigCheck is the human view. Problem paths and messages carry
// config-derived names (a key name is spliced into both), so every value
// goes through term.
func (a *app) printConfigCheck(res control.ConfigCheck, running bool) {
	for _, p := range res.Problems {
		loc := term(p.Path)
		if p.Line > 0 {
			loc = fmt.Sprintf("line %d: %s", p.Line, term(p.Path))
		}
		if loc == "" {
			fmt.Fprintf(a.stdout, "%s: %s\n", term(p.Severity), term(p.Message))
		} else {
			fmt.Fprintf(a.stdout, "%s: %s: %s\n", term(p.Severity), loc, term(p.Message))
		}
	}
	if res.Valid {
		fmt.Fprintf(a.stdout, "%s is valid\n", term(res.Path))
	} else {
		fmt.Fprintf(a.stdout, "%s is invalid; nazar-agent keeps the last approved config\n", term(res.Path))
	}
	if res.Staged != nil {
		fmt.Fprintf(a.stdout, "staged, waiting for approval (%s):\n", a.approval())
		a.printStaged(res.Staged.Changes, res.Staged.Loosening)
		fmt.Fprintln(a.stdout, "run `nazar config apply` to show the prompt again")
	}
	if !running {
		fmt.Fprintln(a.stdout, "nazar-agent isn't running, so nothing is applied")
	}
}

// trust pins the installed app's team for app: matchers (`trust --app
// <bundle id>`, the fix every unpinned-app message names). Anything else,
// a path among them (a path: rule needs no trust, spec 4.2), is decided
// locally as a usage error and reaches nothing. It is a loosening:
// Nazar.app shows the login gate.
func (a *app) trust(args []string) int {
	fs := a.flags("trust")
	var appID onceFlag
	fs.Var(&appID, "app", "bundle id of an installed app to pin")
	pos, err := a.parseArgs(fs, args)
	if err != nil {
		return a.fail(err)
	}
	switch {
	case len(pos) > 0:
		return a.usageError("%s", a.say("trust: a path: rule needs no trust; trust takes --app <bundle-id>"))
	case !appID.set:
		return a.usageError("%s", a.say("trust: expected --app <bundle-id>"))
	case appID.value == "":
		return a.usageError("%s", a.say("trust: --app needs a bundle id"))
	}
	return a.trustApp(appID.value)
}

// trustApp sends `trust --app`. Every field of the reply is Nazar.app's
// reading of the config and the disk, so the human view prints it through
// term.
func (a *app) trustApp(bundleID string) int {
	var pin control.AppPin
	if err := a.call(control.CmdTrustApp, map[string]string{"app": bundleID}, control.KindAppPin, &pin); err != nil {
		return a.fail(err)
	}
	// On Linux the pin is the app's executable hash (Team holds it).
	pinWord := a.traits().PinWord
	return a.emit(pin, func() {
		switch {
		case !pin.Changed:
			fmt.Fprintf(a.stdout, "app %s is already pinned to %s %s (installed at %s)\n", term(pin.BundleID), pinWord, term(pin.Team), term(pin.Path))
		case pin.OldTeam != "":
			fmt.Fprintf(a.stdout, "pinned app %s to %s %s, replacing %s (installed at %s)\n", term(pin.BundleID), pinWord, term(pin.Team), term(pin.OldTeam), term(pin.Path))
		default:
			fmt.Fprintf(a.stdout, "pinned app %s to %s %s (installed at %s)\n", term(pin.BundleID), pinWord, term(pin.Team), term(pin.Path))
		}
		if a.linux {
			fmt.Fprintln(a.stdout, "app: matchers for this app now match that executable")
		} else {
			fmt.Fprintln(a.stdout, "app: matchers for this bundle id now match that team")
		}
	})
}
