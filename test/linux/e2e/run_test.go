//go:build linux && linuxe2e

package e2e

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/internal/rune2e"
	"github.com/atas/nazar/internal/testutil"
)

// probeConfig is a config that gives the secret API_KEY by late-env to
// `python3 <script>` behind the dialog gate, asked on every use.
func probeConfig(script string) string {
	return "apiVersion: nazar/v1\nkind: Config\napps:\n  probe: {command: [python3, " + strconv.Quote(script) + "]}\n" +
		"defaults:\n  trustedPath: [/usr/bin, /bin]\n" +
		"secrets:\n  API_KEY:\n    deliver: [late-env]\n    envAllow: [E2E_REPORT]\n    rules:\n" +
		"      - apps: [any]\n        to: [probe]\n        gate: dialog\n        scope: use\n"
}

// probeCommand is `nazar run --secret API_KEY -- python3 <script>` and
// what follows it, the program first.
func probeCommand(script string, extra ...string) []string {
	return append([]string{filepath.Join(bin, "nazar"), "run", "--secret", "API_KEY", "--", "python3", script}, extra...)
}

// runProbe runs probeCommand as the user, the probe's report going to the
// file report.
func runProbe(w *world, report, script string, extra ...string) (string, int) {
	w.t.Helper()
	c := probeCommand(script, extra...)
	return w.run("", []string{"E2E_REPORT=" + report}, c[0], c[1:]...)
}

// probeScript is the program nazar run starts: it reports whether it has the
// secret (by hash, never the value), and whether its own startup
// environment or command line holds it, as any process of the user could
// read them from /proc.
const probeScript = `import hashlib, json, os
v = os.environ.get("API_KEY")
start = open("/proc/self/environ", "rb").read() + open("/proc/self/cmdline", "rb").read()
rep = {"pid": os.getpid(), "hash": None if v is None else hashlib.sha256(v.encode()).hexdigest(),
       "atStart": v is not None and v.encode() in start, "loader": b"PYTHONPATH=" in start,
       "leftover": [k for k in os.environ if k.startswith("NAZAR_") or k == "PYTHONPATH"]}
with open(os.environ["E2E_REPORT"], "w") as f:
    json.dump(rep, f)
`

// runReport is what probeScript writes.
type runReport struct {
	rune2e.Report
	AtStart bool `json:"atStart"`
	Loader  bool `json:"loader"`
}

// runWorld is a world with the secret API_KEY (rune2e.Value), the probe, and a rule that
// gives the secret by late-env to `python3 <probe>` behind the dialog gate.
// The probe and its reports are outside the home: in the test the home's
// parent is /tmp, which anyone can write, so the agent pins the home
// folder too, and a file made in it during a run would refuse the run
// (a real home is in root's /home and is not pinned).
func runWorld(t *testing.T) (w *world, probe, report string) {
	t.Helper()
	w = newWorld(t)
	// The nazar user must be able to enter the folder: the agent pins the
	// script by its path (design 15.5).
	dir := testutil.OpenDir(t)
	probe, report = filepath.Join(dir, "probe.py"), filepath.Join(dir, "report.json")
	if err := os.WriteFile(probe, []byte(probeScript), 0o644); err != nil {
		t.Fatal(err)
	}
	// fakedialog's log exists before any run, for the same reason.
	if err := os.WriteFile(w.dialogLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w.addSecret("API_KEY", rune2e.Value)
	w.approveConfig(probeConfig(probe))
	return w, probe, report
}

func readRunReport(t *testing.T, path string) (runReport, bool) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		return runReport{}, false
	}
	var rep runReport
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("report %s: %v\n%s", path, err, b)
	}
	return rep, true
}

// TestRunDeliversLateEnv: `nazar run --secret` on Linux, through the real
// agent and the real CLI with a real python3. The program has the value in
// os.environ, set by the loader in root's lib folder, which the agent, the
// nazar user, checks and can't write; its
// startup environment and command line never held it; one dialog was shown
// and the log says late-env. Another command line is refused before any
// prompt and runs nothing.
func TestRunDeliversLateEnv(t *testing.T) {
	w, probe, report := runWorld(t)
	w.q.Push(true)
	cmd := probeCommand(probe)
	out, code := w.run("", []string{"E2E_REPORT=" + report, "PYTHONPATH=/nonexistent", "LD_PRELOAD=/nonexistent.so"}, cmd[0], cmd[1:]...)
	if code != 0 || strings.Contains(out, "not delivered") {
		t.Fatalf("nazar run: exit %d\n%s", code, out)
	}
	rep, ok := readRunReport(t, report)
	if !ok {
		t.Fatalf("the program did not run:\n%s", out)
	}
	if !rep.Got() {
		t.Fatalf("the program did not get the value: %+v\n%s", rep, out)
	}
	if rep.AtStart {
		t.Fatal("the value was in the program's startup environment or command line")
	}
	if !rep.Loader {
		t.Fatal("the program's startup environment has no PYTHONPATH: the check above would prove nothing")
	}
	if len(rep.Leftover) != 0 {
		t.Errorf("the loader left %q in the program's environment", rep.Leftover)
	}
	if strings.Contains(out, rune2e.Value) {
		t.Fatal("nazar run printed the value")
	}
	w.wantDialogs(1)
	w.wantLog([]string{"--decision", "approved", "--target", "secret:API_KEY"}, "delivery=late-env")
	w.wantRootOwnedLoaders()
	// The run's socket is gone, and no file of the home holds the value.
	w.wantNoRunSocketLeft()
	rune2e.NoValueIn(t, []string{w.home})

	// Another command line: no rule names it, so it is refused before any
	// prompt, exit 3, and python3 never starts.
	os.Remove(report)
	w.q.Push(true)
	out, code = runProbe(w, report, probe, "extra")
	if code != 3 {
		t.Fatalf("another command line: exit %d, want 3\n%s", code, out)
	}
	if _, ran := readRunReport(t, report); ran {
		t.Fatal("a refused run started the program")
	}
	w.wantNoPrompt("the refused run")
}

// TestRunFromASandboxRunsNothing: a caller in a user and mount namespace
// of its own (what an unprivileged sandbox is) can put any file in front
// of the ones the agent pinned, where the agent's mount watch does not
// look. It gets nowhere: from there the CLI can't check that the process
// on the control socket is nazar-agent, so it stops before it asks. No
// prompt, no program, no value. (A mount namespace alone needs root to
// make; the agent refuses a program in one at its exec, which package
// procfs tests.)
func TestRunFromASandboxRunsNothing(t *testing.T) {
	w, probe, report := runWorld(t)
	w.q.Push(true)
	out, code := w.run("", []string{"E2E_REPORT=" + report}, "/usr/bin/unshare",
		append([]string{"--user", "--map-user=" + strconv.Itoa(os.Getuid()), "--map-group=" + strconv.Itoa(os.Getgid()), "--mount"}, probeCommand(probe)...)...)
	if code != 1 || !strings.Contains(out, "is not nazar-agent") {
		t.Fatalf("nazar run in a sandbox: exit %d, want 1 and the agent check's words\n%s", code, out)
	}
	if _, ran := readRunReport(t, report); ran {
		t.Fatal("the program ran")
	}
	w.wantNoPrompt("the run")
	w.wantDialogs(0)
}

// wantRootOwnedLoaders checks that the loaders are install's, in root's
// folder: root owns the folder and the file, and nobody else can write
// either.
func (w *world) wantRootOwnedLoaders() {
	t := w.t
	t.Helper()
	for _, p := range []string{w.sys.LoaderDir(), filepath.Join(w.sys.LoaderDir(), "python"), filepath.Join(w.sys.LoaderDir(), "python", "sitecustomize.py")} {
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			t.Fatal(err)
		}
		if st.Uid != 0 || st.Mode&0o022 != 0 {
			t.Errorf("%s: owner %d, mode %o; want root's and not writable by others", p, st.Uid, st.Mode&0o7777)
		}
	}
}

// wantNoRunSocketLeft checks that the run folder, which is the agent's to
// list, holds no run socket.
func (w *world) wantNoRunSocketLeft() {
	t := w.t
	t.Helper()
	ls, code := asNazar(t, "/bin/ls", "-A", w.sys.Run)
	if code != 0 {
		t.Fatalf("ls %s as nazar: exit %d\n%s", w.sys.Run, code, ls)
	}
	for _, n := range strings.Fields(ls) {
		if n != "agent.sock" && n != "control.sock" && n != "session.sock" && n != "known_hosts" {
			t.Errorf("run socket left: %s", n)
		}
	}
}
