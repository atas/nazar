package daemon

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/atas/nazar/core/layout"

	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/broker"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/secrets/envpolicy"
	"github.com/atas/nazar/core/secrets/run"
	"github.com/atas/nazar/core/unixsock"
)

// secret.run, the agent's half of `nazar run --secret NAME -- cmd…`
// (secrets design 6.3; D1, D2, D8–D10). The agent resolves the
// command line itself, builds the receiver's whole environment, asks, and
// replies with the RunPlan the CLI execs. The value never travels on the
// control socket: it waits on a per-run socket and goes to exactly one
// peer, after the agent saw the CLI's exec and found the exec'd process
// to be the plan: the exec'd process itself for an interpreter, a bin of
// the target package below it for npx.

const (
	// errRunUnavailable refuses late-env in an agent built without the
	// exec seam or the loaders (D8, D9).
	errRunUnavailable = "late-env is not available in this nazar-agent"
	// errMounted refuses a run during which a volume was mounted or
	// unmounted (D12): a mount over a folder hides what it holds without
	// changing a pin.
	errMounted = "receiver changed at exec: a volume was mounted or unmounted"
	// errUnexpectedPeer is the audit reason of a refused socket peer.
	errUnexpectedPeer = "unexpected socket peer"
	// runWriteTimeout bounds writing the one line to the accepted peer.
	runWriteTimeout = 5 * time.Second
	// runMaxPeerLines bounds the refused-peer audit lines of one run.
	runMaxPeerLines = 16
)

// runArgs are the only arguments secret.run takes: the request never
// chooses a directory (6.3.7), a loader or a target.
var runArgs = map[string]bool{"name": true, "argv": true, "callerEnv": true}

// defaultRunHost reads the receiver's home and user name from the user
// database, never from the caller. Only the served user (Options.UID) is
// served: the control socket accepts no one else. The per-user temporary
// directory comes from the agent's own environment (launchd's), so it is
// taken only when the agent runs as the user it serves. An agent that
// serves another user knows nothing of that user's environment.
func defaultRunHost(served, uid int) (envpolicy.Host, error) {
	if uid != served {
		return envpolicy.Host{}, fmt.Errorf("uid %d is not the agent's user", uid)
	}
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return envpolicy.Host{}, err
	}
	h := envpolicy.Host{Home: u.HomeDir, User: u.Username}
	if t := os.Getenv("TMPDIR"); served == os.Getuid() && filepath.IsAbs(t) {
		h.TmpDir = t
	}
	return h, nil
}

// runDir is where run sockets are: Options.RunDir, or ~/.nazar/run.
func (d *Daemon) runDir() string {
	if d.o.RunDir != "" {
		return d.o.RunDir
	}
	return layout.RunDir(d.o.Home)
}

// runSocket is a fresh per-run socket path in Options.RunDir: the agent's
// own ~/.nazar/run unless set (Daemon.listen makes and checks the folder).
func (d *Daemon) runSocket() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	p := filepath.Join(d.runDir(), hex.EncodeToString(b[:])+".sock")
	if len(p) > unixsock.MaxPathLen {
		return "", fmt.Errorf("the socket path %s is longer than %d bytes", p, unixsock.MaxPathLen)
	}
	return p, nil
}

// runProblem turns a refusal before the gate into one blocked audit line
// and the CLI's Problem.
func (d *Daemon) runProblem(name string, peer *caller.Chain, code, msg string) error {
	d.broker.Refuse(broker.Request{Entry: config.SecretEntry(name), Delivery: config.DeliverLateEnv, Chain: peer, Operation: "nazar run"}, msg)
	if code == control.CodeUsage {
		return control.NewProblem(code, "%s", msg)
	}
	return control.NewProblem(code, "refused: %s", msg)
}

// secretRun serves secret.run. Serve has checked the peer is the genuine
// CLI. Every refusal but the policy's comes before the gate; once the plan
// is emitted the CLI execs, so nothing more is said on this connection and
// the outcome is the audit line.
func (d *Daemon) secretRun(args map[string]string, peer *caller.Chain, out control.Emitter) error {
	name, argv, callerEnv, err := parseRunArgs(args)
	if err != nil {
		return err
	}
	peer = caller.OrUnknown(peer)
	cli, ok := peer.Peer()
	if !ok || cli.Ref.IsZero() {
		return d.runProblem(name, peer, control.CodeRefused, "the nazar CLI could not be identified")
	}
	if d.o.Exec == nil || d.o.Mounts == nil || d.o.LoaderDir == "" {
		return d.runProblem(name, peer, control.CodeRefused, errRunUnavailable)
	}
	if err := d.usableSecret(name, "nazar run", "", peer); err != nil {
		return err
	}
	// Every mount and unmount from here to the write is seen (D12): the
	// watch is on before the first pin is taken.
	mounted, unwatch, err := d.o.Mounts.WatchMounts()
	if err != nil {
		return d.runProblem(name, peer, control.CodeRefused, "nazar run: the volumes can't be watched")
	}
	defer unwatch()
	c := d.stager.Active()
	h, receiver, passed, err := d.planRun(c, name, argv, callerEnv, cli, peer)
	if err != nil {
		return err
	}
	h.mounted = mounted
	built := c.Hash
	var emitted bool
	r := d.broker.Handle(broker.Request{
		Entry: config.SecretEntry(name), Delivery: config.DeliverLateEnv, Chain: peer,
		Receiver:  receiver,
		Summary:   "nazar run " + strings.Join(audit.RedactArgs(argv), " "),
		Operation: "nazar run", EnvPassed: passed,
		Do: func(ref platform.ApprovalRef) error {
			// A change applied while the prompt was open (a tightening
			// applies at once) is not in the plan: run nothing.
			if d.stager.Active().Hash != built {
				return errors.New("config.yaml changed while the prompt was open; nothing was run")
			}
			return h.run(ref, func() error {
				emitted = true
				return out.Emit(h.plan)
			})
		},
	})
	if emitted {
		return nil // the CLI has exec'd: the audit line is the outcome
	}
	return resultProblem(r)
}

// parseRunArgs checks secret.run's args and returns the secret's name, the
// command and the caller's environment.
func parseRunArgs(args map[string]string) (name string, argv, callerEnv []string, err error) {
	if _, ok := args["cwd"]; ok {
		return "", nil, nil, control.NewProblem(control.CodeUsage, "nazar run takes no cwd: the command always runs in /")
	}
	for k := range args {
		if !runArgs[k] {
			return "", nil, nil, control.NewProblem(control.CodeUsage, "secret.run: unknown argument %s", strconv.QuoteToASCII(k))
		}
	}
	name = args["name"]
	if !config.ValidSecretName(name) {
		return "", nil, nil, control.NewProblem(control.CodeUsage, "invalid secret name %q", name)
	}
	if err := json.Unmarshal([]byte(args["argv"]), &argv); err != nil || len(argv) == 0 {
		return "", nil, nil, control.NewProblem(control.CodeUsage, "secret.run: argv must be a non-empty list of strings")
	}
	if a := args["callerEnv"]; a != "" {
		if err := json.Unmarshal([]byte(a), &callerEnv); err != nil {
			return "", nil, nil, control.NewProblem(control.CodeUsage, "secret.run: callerEnv must be a list of strings")
		}
	}
	return name, argv, callerEnv, nil
}

// planRun resolves argv under the config c and builds the run's handover
// (all but its mount watch, which the caller started before any pin is
// taken here), the chain of the program that would receive the secret and
// the names of the envAllow variables the caller passed. Every refusal is
// audited (runProblem).
func (d *Daemon) planRun(c *config.Config, name string, argv, callerEnv []string, cli platform.ProcessInfo, peer *caller.Chain) (*handover, *caller.Chain, []string, error) {
	fail := func(code, msg string) (*handover, *caller.Chain, []string, error) {
		return nil, nil, nil, d.runProblem(name, peer, code, msg)
	}
	resolver := &run.Resolver{TrustedPath: c.Defaults.TrustedPath, CodeHash: d.o.Platform.CodeHash, ShimDirs: d.o.ShimDirs, UID: d.o.UID}
	res, err := resolver.Resolve(argv)
	if err != nil {
		var rf *run.Refusal
		if errors.As(err, &rf) && rf.Usage {
			return fail(control.CodeUsage, "nazar run: "+rf.Msg)
		}
		return fail(control.CodeRefused, "nazar run: "+err.Error())
	}
	loader, pins, ok := d.loader(res.Family)
	if !ok {
		return fail(control.CodeRefused, errRunUnavailable+": its loaders are missing or were changed")
	}
	host, err := d.o.RunHost(cli.UID)
	if err != nil || !filepath.IsAbs(host.Home) || host.User == "" {
		return fail(control.CodeRefused, "nazar run: the home folder or user name of the receiver could not be read")
	}
	sock, err := d.runSocket()
	if err != nil {
		return fail(control.CodeRefused, "nazar run: "+err.Error())
	}
	var allow []string
	if s, ok := c.Secrets[name]; ok {
		allow = s.EnvAllow
	}
	stable := append(loader, "NAZAR_SECRET_NAMES="+name)
	if res.Target != "" {
		stable = append(stable, "NAZAR_TARGET="+res.Target)
	}
	stableEnv, passed := envpolicy.Build(envpolicy.Input{TrustedPath: c.Defaults.TrustedPath, Host: host, CallerEnv: callerEnv, Allow: allow, Loader: stable})
	env := append(slices.Clone(stableEnv), "NAZAR_SECRET_SOCK="+sock, "NAZAR_RUN_PID="+strconv.Itoa(cli.Ref.PID))
	plan, err := runPlan(res, env)
	if err != nil {
		return fail(control.CodeRefused, "nazar run: "+err.Error())
	}
	h := &handover{d: d, name: name, res: res, resolver: resolver, plan: plan, cli: cli.Ref, sock: sock, loader: pins}
	return h, caller.Synthetic(res.Receiver(stableEnv)), passed, nil
}

// runPlan is what the CLI execs: the image's realpath and the resolver's
// argv, in /, with env; and the identities of every pinned file, which the
// CLI compares with its own fstat right before execve.
func runPlan(res *run.Resolution, env []string) (control.RunPlan, error) {
	var st syscall.Stat_t
	if err := syscall.Stat("/", &st); err != nil {
		return control.RunPlan{}, err
	}
	p := control.RunPlan{TypeMeta: control.Meta(control.KindRunPlan), ExecPath: res.Image.Path, ExecArgv: res.ExecArgv, Env: env,
		Cwd: "/", CwdDev: uint64(st.Dev), CwdIno: uint64(st.Ino)}
	files := []run.File{res.Image}
	if res.Script != nil {
		files = append(files, *res.Script)
	}
	for _, f := range append(files, res.Files...) {
		p.Files = append(p.Files, control.RunFile{Path: f.Path, Dev: f.Dev, Ino: f.Ino, Size: f.Size, MtimeNs: f.MtimeNs, CtimeNs: f.CtimeNs})
	}
	return p, nil
}

// sweepRunSockets removes the run sockets a stopped agent left in
// Options.RunDir (no run outlives the agent that served it). Only sockets
// with a run's name are removed.
func (d *Daemon) sweepRunSockets() {
	dir := d.runDir()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		n := e.Name()
		if e.Type() != os.ModeSocket || len(n) != 37 || !strings.HasSuffix(n, ".sock") {
			continue
		}
		if _, err := hex.DecodeString(strings.TrimSuffix(n, ".sock")); err == nil {
			os.Remove(filepath.Join(dir, n))
		}
	}
}
