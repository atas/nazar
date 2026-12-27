// Package daemon wires the core together: config staging, policy, approval
// cache, broker, SSH agent socket and control socket. nazar-agent
// runs it with the Swift platform; tests and nazar-testd run it with the fake.
package daemon

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/atas/nazar/core/approval"
	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/aws"
	"github.com/atas/nazar/core/broker"
	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/certs"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/configstage"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/k8s"
	"github.com/atas/nazar/core/keys"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/match"
	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/policy"
	"github.com/atas/nazar/core/secrets"
	"github.com/atas/nazar/core/secrets/envpolicy"
	"github.com/atas/nazar/core/secrets/run"
	"github.com/atas/nazar/core/sshagent"
	"github.com/atas/nazar/core/trust"
	"github.com/atas/nazar/core/unixsock"
)

// Options configures a Daemon. Paths default from Home.
type Options struct {
	Platform      platform.Platform
	Vault         platform.Vault
	AuditSink     audit.Sink
	Home          string
	ConfigPath    string // ~/.nazar/config/config.yaml
	ControlSocket string // ~/.nazar/run/control.sock
	KnownHosts    string // ~/.ssh/known_hosts
	PubKeyDir     string // ~/.nazar/keys
	Now           func() time.Time
	PollInterval  time.Duration        // config file polling (1s)
	GateTimeout   func() time.Duration // overrides defaults.timeout (tests)
	Logf          func(string, ...any) // diagnostics (not the audit log)
	// VerifyCLI checks that a control connection's peer is the genuine
	// nazar CLI and returns the process it checked (secrets design 7.3;
	// control.Server.VerifyCLI): the bridge sets it from the agent's own
	// signature. nil returns no secret value to anyone.
	VerifyCLI func(fd int) (platform.ProcessRef, error)

	// Exec is the exec seam nazar run's late-env handover needs (secrets
	// design 6.3, D8); nil refuses late-env before any prompt.
	Exec platform.Exec
	// Mounts tells a late-env run whether a volume was mounted or unmounted
	// while it ran (D12); nil refuses late-env before any prompt.
	Mounts platform.Mounts
	// Pipes tells whether the CLI's stdout is a pipe its parent reads
	// (THREAT-MODEL 5.16); nil refuses k8s.credential before any
	// prompt.
	Pipes platform.Pipes
	// LoaderDir holds the loaders (node/env.cjs, python/sitecustomize.py):
	// the agent bundle's Contents/Resources/loaders, a realpath (D9). ""
	// refuses late-env before any prompt.
	LoaderDir string
	// RunHost is what the agent knows of a run's user (home, name, temp
	// folder) from its own sources (defaultRunHost).
	RunHost func(uid int) (envpolicy.Host, error)
	// ShimDirs are the folders of Apple's xcode-select shims (run.Resolver;
	// /usr/bin on macOS).
	ShimDirs []string
	// RunExecTimeout bounds the wait for the CLI's exec (10 s) and
	// RunHandoverTimeout the wait for the target to connect (120 s).
	RunExecTimeout     time.Duration
	RunHandoverTimeout time.Duration
	// AWS is the IAM Roles Anywhere client (aws design 9.4); nil is AWS
	// itself. Only the daemon's tests point it at a fake endpoint
	// (core/aws/awstest); never config, the environment or nazar-testd,
	// which leaves it nil (it sets no VerifyCLI, so check 0 refuses every
	// aws credential there before AWS could be called).
	AWS *aws.Client

	// The options below are for an agent that runs as its own user and
	// serves another (the Linux system agent, design 15). Each one left at
	// its zero value keeps the per-user agent's behaviour.

	// UID is the user the daemon serves: whose sockets these are, whose
	// run host is looked up, whose write access a path: rule is judged by.
	// 0 means the daemon's own (os.Getuid()).
	UID int
	// VaultDir is the file vault's folder, for the messages that name an
	// item's file (the remedies of nazar status, the delete prompts). ""
	// means the system layout's for UID, /var/lib/nazar/<uid>/vault. Only
	// a platform with a file vault uses it.
	VaultDir string
	// SharedSockets is for a daemon whose user is not UID. Run then leaves
	// the home alone (no layout.Prepare, no layout.Migrate: it is not the
	// daemon's), binds the control socket, the agent socket and every run
	// socket with unixsock.ListenShared, open to connect, and closes any
	// peer whose uid is not UID before it reads a byte. The folders of the
	// sockets must exist.
	SharedSockets bool
	// RunDir is where run sockets are made and swept; "" means
	// layout.RunDir(Home).
	RunDir string
	// AgentSocket fixes the agent socket's path (config.Env.AgentSocket):
	// config.yaml can't name another. "" lets the file choose.
	AgentSocket string
	// ConfigFileMode is the mode of config.yaml (and its .bak) whenever the
	// daemon writes it. 0 means 0600 for a new file and the mode it has
	// for one that exists.
	ConfigFileMode fs.FileMode
	// KnownHostsPath, when set, gives the known_hosts file the ssh agent
	// reads, at each use, instead of KnownHosts.
	KnownHostsPath func() string
	// ConfigOverControl serves config.read and config.write on the control
	// socket, for a config.yaml the user can't write (design 15.6). When
	// false they are unknown commands.
	ConfigOverControl bool
}

// Daemon is the running core.
type Daemon struct {
	o        Options
	traits   platform.Traits // o.Platform's: what it can match and the words its messages use
	vault    vaultWords      // how its vault's reasons and remedies are worded
	stager   *configstage.Stager
	engine   atomic.Pointer[policy.Engine]
	trust    *trust.Store
	eval     *match.Evaluator
	keys     *keys.Registry
	secrets  *secrets.Store
	k8sCA    *certs.Store // the k8s contexts' CAs
	awsCA    *certs.Store // the aws entries' CAs
	cache    *approval.Cache
	audit    *audit.Logger
	broker   *broker.Broker
	resolver *caller.Resolver
	agent    *sshagent.Server
	uses     keyUses   // last use of each key
	started  time.Time // when New ran: uses covers the time since

	// reloadMu serialises observing the config file with the one handler
	// that edits it (ssh-key create), so the file poller can never stage
	// and prompt for a change the daemon itself is in the middle of
	// applying as an authenticated edit. Lock order: reloadMu before
	// prompts.mu (configEdit, ssh-key create); nothing takes reloadMu while
	// holding prompts.mu.
	reloadMu sync.Mutex
	hold     editHold // guarded by reloadMu
	lastSeen string   // the hash of the config file last observed; guarded by reloadMu

	// listenMu makes reading where the agent socket is and binding it
	// one step (followAgentSocket). Lock order: listenMu before mu.
	listenMu sync.Mutex

	mu        sync.Mutex
	agentL    *net.UnixListener
	agentPath string
	running   bool

	prompts loginPrompts

	// stopping is closed when Run stops, so a nazar run handover waiting
	// for its target does not hold the control server open.
	stopping chan struct{}
	stopOnce sync.Once
}

func (o *Options) defaults() {
	if o.ConfigPath == "" {
		o.ConfigPath = layout.ConfigFile(o.Home)
	}
	if o.ControlSocket == "" {
		o.ControlSocket = layout.ControlSocket(o.Home)
	}
	if o.KnownHosts == "" {
		o.KnownHosts = filepath.Join(o.Home, ".ssh", "known_hosts")
	}
	if o.PubKeyDir == "" {
		o.PubKeyDir = layout.KeysDir(o.Home)
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.PollInterval == 0 {
		o.PollInterval = time.Second
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.UID == 0 {
		o.UID = os.Getuid()
	}
	if o.VaultDir == "" {
		o.VaultDir = layout.SystemFor(o.UID).Vault()
	}
	if o.RunDir == "" {
		o.RunDir = layout.RunDir(o.Home)
	}
	if o.AWS == nil {
		o.AWS = &aws.Client{}
	}
	if o.RunHost == nil {
		served := o.UID
		o.RunHost = func(uid int) (envpolicy.Host, error) { return defaultRunHost(served, uid) }
	}
	if o.ShimDirs == nil && runtime.GOOS == "darwin" {
		o.ShimDirs = []string{"/usr/bin"}
	}
	if o.RunExecTimeout == 0 {
		o.RunExecTimeout = 10 * time.Second
	}
	if o.RunHandoverTimeout == 0 {
		o.RunHandoverTimeout = 120 * time.Second
	}
}

// New builds a daemon and loads the last approved config. It does not
// listen yet; call Run.
func New(o Options) (*Daemon, error) {
	o.defaults()
	if o.Platform == nil || o.Vault == nil || o.AuditSink == nil || o.Home == "" {
		return nil, errors.New("daemon: Platform, Vault, AuditSink and Home are required")
	}
	d := &Daemon{o: o, traits: platform.TraitsOf(o.Platform), vault: vaultWordsOf(platform.TraitsOf(o.Platform), o.VaultDir), resolver: &caller.Resolver{P: o.Platform}, stopping: make(chan struct{})}
	d.prompts = loginPrompts{vault: o.Vault, logf: o.Logf}
	// The suppression a previous process left behind is honoured before the
	// first Reload, so a relaunch is not a fresh prompt. Vault items
	// this build can't read (an item of another build of nazar-agent: every
	// ad-hoc rebuild is a new app to the Keychain) don't stop the app: each
	// degrades on its own, failing closed, and `nazar status` names it with
	// the command that fixes it (vaulthealth.go).
	d.prompts.load(o.Now())
	// The helpers a previous process saw below their apps (THREAT-MODEL
	// 5.14), so a tab that outlived its app's restart stays the app's
	// across this one.
	d.resolver.Remember(o.Vault, o.Logf)
	d.trust = trust.OpenOrDegrade(o.Vault)
	d.audit = audit.NewLogger(o.AuditSink, audit.Formatter{Home: o.Home}, func(err error) { o.Logf("audit: %v", err) })
	d.audit.SetObserver(d.uses.record)
	d.started = o.Now()
	d.eval = &match.Evaluator{Trust: d.trust, Note: func(m string) { o.Logf("match: %s", m) }, PinWord: d.pinWord()}
	d.cache = approval.New(o.Now, o.Platform.ReleaseApproval)
	d.keys = keys.NewRegistry(o.Platform, o.Vault, o.PubKeyDir, o.Now)
	d.secrets = secrets.NewStore(o.Platform, o.Vault, o.Now)
	d.k8sCA = k8s.NewCAStore(o.Platform, o.Vault, o.Now)
	d.awsCA = aws.NewCAStore(o.Platform, o.Vault, o.Now)
	d.broker = broker.New(broker.Options{
		Platform: o.Platform, Cache: d.cache, Audit: d.audit, Engine: d.engine.Load,
		Now: o.Now, Home: o.Home, Timeout: o.GateTimeout,
	})
	d.prompts.timeout = d.broker.GateTimeout // a claim's record outlasts the prompt it opens
	knownHosts := func() string { return o.KnownHosts }
	if o.KnownHostsPath != nil {
		knownHosts = o.KnownHostsPath
	}
	d.agent = &sshagent.Server{Keys: d.keys, Broker: d.broker, Resolver: d.resolver,
		KnownHosts: knownHosts, Logf: o.Logf}
	if o.SharedSockets {
		d.agent.CheckPeer = d.requireServed
	}
	env := d.configEnv()
	// The stager gets the trust store and the platform so that an approved
	// loosening pins app: teams from the installed apps (spec 4.2). An
	// approved config it can't read is "none yet": the built-in default
	// blocks every key and config.yaml waits for the login gate.
	d.stager = configstage.OpenOrDefault(env, o.Vault, d.trust, o.Platform, d.apply)
	return d, nil
}

// configEnv is the config.Env every parse of config.yaml uses: on a
// platform without code signatures, signed: and app: team: are refused.
func (d *Daemon) configEnv() config.Env {
	return config.Env{Home: d.o.Home, NoCodeSigning: !d.traits.CodeSigning, AgentSocket: d.o.AgentSocket}
}

// pinWord is the Evaluator's PinWord: "" on macOS, whose notes keep their
// wording, the platform's PinWord elsewhere.
func (d *Daemon) pinWord() string {
	if d.traits.Mac() {
		return ""
	}
	return d.traits.PinWord
}

// apply makes c the active config: the policy engine is swapped, the
// audit formatter follows audit.args, approvals of edited or removed rules
// are dropped, and the agent socket moves if its path changed.
func (d *Daemon) apply(c *config.Config) {
	// command: matchers resolve through this config's trustedPath, on a
	// copy of the evaluator: an engine already in use keeps its own.
	ev := *d.eval
	ev.Command = (&run.Resolver{TrustedPath: c.Defaults.TrustedPath, ShimDirs: d.o.ShimDirs, UID: d.o.UID}).Locate
	eng := policy.New(c, &ev)
	eng.NoCodeSigning = !d.traits.CodeSigning
	d.engine.Store(eng)
	d.audit.SetFormatter(audit.Formatter{Args: audit.ArgsMode(c.Audit.Args), Home: d.o.Home})
	d.cache.RetainRules(policy.LiveRuleIDs(c), "config changed")
	if err := d.followAgentSocket(); err != nil {
		d.o.Logf("agent: cannot move socket to %s: %v", c.SSHAgent.Socket, err)
	}
}

// followAgentSocket binds the agent socket where the active config puts
// it, unless Run is not running or the socket is there already. Run's
// first bind and apply's move both come here, one at a time: a config
// applied while Run starts (a `config apply` on the control socket, which
// listens first) binds the socket itself, and Run binding the same path
// again would find it in use and exit.
func (d *Daemon) followAgentSocket() error {
	d.listenMu.Lock()
	defer d.listenMu.Unlock()
	d.mu.Lock()
	running, bound, at := d.running, d.agentL != nil, d.agentPath
	d.mu.Unlock()
	if !running {
		return nil // also New's first apply, before d.stager is set
	}
	if path := d.stager.Active().SSHAgent.Socket; !bound || path != at {
		return d.listenAgent(path)
	}
	return nil
}

// Run listens on the control and agent sockets and polls the config file
// until ctx is done. It returns nil once everything it started is stopped.
// An install of the old layout is moved into ~/.nazar first (layout.Migrate).
// With SharedSockets the home is not the daemon's: nothing in it is made or
// moved, and the sockets are shared ones that serve Options.UID only.
func (d *Daemon) Run(ctx context.Context) error {
	if !d.o.SharedSockets {
		if err := layout.Prepare(d.o.Home); err != nil {
			return err
		}
		for _, l := range layout.Migrate(d.o.Home) {
			d.o.Logf("layout: %s", l)
		}
	}
	d.migrateConfig()
	d.Reload()
	d.sweepRunSockets()
	cl, err := d.listen(d.o.ControlSocket)
	if err != nil {
		return err
	}
	ctrl := &control.Server{Handler: d, Resolve: d.resolver.ResolveFD, Logf: d.o.Logf, VerifyCLI: d.o.VerifyCLI, ConfigCommands: d.o.ConfigOverControl}
	if d.o.SharedSockets {
		ctrl.CheckPeer = d.requireServed
	}
	ctrlDone := make(chan struct{})
	go func() {
		defer close(ctrlDone)
		if err := ctrl.Serve(cl); err != nil {
			d.o.Logf("control: %v", err)
		}
	}()
	d.mu.Lock()
	d.running = true
	d.mu.Unlock()
	if err := d.followAgentSocket(); err != nil {
		cl.Close()
		<-ctrlDone
		return err
	}
	t := time.NewTicker(d.o.PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			d.stopOnce.Do(func() { close(d.stopping) })
			cl.Close()
			d.mu.Lock()
			d.running = false
			l := d.agentL
			d.agentL = nil
			d.mu.Unlock()
			if l != nil {
				l.Close()
			}
			<-ctrlDone
			return nil
		case <-t.C:
			d.Reload()
			d.cache.Sweep()
		}
	}
}

// listen binds one of the daemon's sockets: private to its own user, or,
// with SharedSockets, open to connect (the peer's uid is then checked on
// every connection: requireServed, servedPeer).
func (d *Daemon) listen(path string) (*net.UnixListener, error) {
	if d.o.SharedSockets {
		return unixsock.ListenShared(path)
	}
	return unixsock.Listen(path)
}

// requireServed is the peer check of a shared socket: the peer must run as
// the served user.
func (d *Daemon) requireServed(c *net.UnixConn) error {
	return unixsock.RequireUID(c, d.o.UID)
}

// servedPeer reports whether c's peer may be looked at on a run socket.
// A private socket lets nobody else in; on a shared one a peer of another
// uid is dropped before anything about it is read.
func (d *Daemon) servedPeer(c *net.UnixConn) bool {
	return !d.o.SharedSockets || d.requireServed(c) == nil
}

// listenAgent (re)binds the agent socket at path and serves it; the
// previous listener, if any, is closed. Called with listenMu held.
func (d *Daemon) listenAgent(path string) error {
	l, err := d.listen(path)
	if err != nil {
		return err
	}
	d.mu.Lock()
	old := d.agentL
	d.agentL, d.agentPath = l, path
	d.mu.Unlock()
	if old != nil {
		old.Close()
	}
	go func() {
		if err := d.agent.Serve(l); err != nil {
			d.o.Logf("agent: %v", err)
		}
	}()
	return nil
}

// AgentSocket is the path the agent listens on ("" before Run).
func (d *Daemon) AgentSocket() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.agentPath
}

// readConfig returns the file contents, or nil if it doesn't exist. A file
// over the size limit is returned truncated so Parse rejects it.
func (d *Daemon) readConfig() ([]byte, error) {
	f, err := os.Open(d.o.ConfigPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, config.MaxFileSize+1))
}

// contentHash identifies file contents for the poller; a missing file has
// its own value so that removing the file counts as a change.
func contentHash(data []byte) string {
	if data == nil {
		return control.ConfigFileMissing
	}
	return config.ContentHash(data)
}

// Reload observes the config file if it changed since the last look. A
// tightening applies at once, an invalid file keeps the last approved
// config, and a staged (loosening) change starts the login prompt in the
// background (spec 4.8), at most once per content and never while prompts
// are suppressed (see loginPrompts).
//
// While an edit's loosening waits for its `config apply` (editHold), no
// other content is prompted for: it is reported blocked once, with
// editHoldWhy. The edit's own content gets no background prompt either;
// its apply is on the way.
func (d *Daemon) Reload() {
	staged, held := d.syncConfig()
	if !staged {
		return
	}
	p, ok := d.stager.Pending()
	switch {
	case !ok:
	case held == "":
		d.autoPrompt(p.Config.Hash)
	case p.Config.Hash != held:
		d.blockStaged(p.Config.Hash, editHoldWhy)
	}
}

// syncConfig is Reload without the background prompt: it reports whether a
// change is staged and leaves asking to the caller. held is the hash of
// the edit whose apply holds the background prompt, read under the same
// lock as the observation ("" = no hold).
func (d *Daemon) syncConfig() (staged bool, held string) {
	d.reloadMu.Lock()
	defer d.reloadMu.Unlock()
	return d.observe(), d.heldLocked()
}

// observe reads and stages the file; it reports whether a change was
// staged. The caller holds reloadMu.
func (d *Daemon) observe() (staged bool) {
	data, err := d.readConfig()
	if err != nil {
		d.o.Logf("config: %v", err)
		return false
	}
	h := contentHash(data)
	if h == d.lastSeen {
		return false
	}
	d.lastSeen = h
	r := d.stager.Observe(data)
	switch {
	case r.Invalid:
		d.o.Logf("config: invalid, keeping the last approved config:\n%s", r.Problems.Error())
		d.logOp("config", audit.Error, "invalid config file; last approved config kept", nil)
	case r.Applied:
		d.prompts.forget() // the contents seen so far were changes against the old config
		d.logOp("config", audit.Allowed, "tightening change applied", nil)
	case r.Staged:
		return true
	}
	return false
}

// logOp writes an audit line for a control or config action. The CLI's
// chain (peer) says who asked; the audit formatter quotes every value.
func (d *Daemon) logOp(target string, dec audit.Decision, reason string, peer *caller.Chain) {
	e := audit.Event{Time: d.o.Now(), Decision: dec, Reason: reason, Target: target}
	if peer != nil {
		if peer.HasApp() {
			e.App = peer.App.BundleID
		}
		e.Session = peer.Session.String()
		e.Chain = broker.AuditChain(peer) // the broker's chain, deleted mark outside the name
		if pr, ok := peer.Peer(); ok {
			e.Receiver, e.Cwd = pr.Args, pr.Cwd
		}
	}
	d.audit.Log(e)
}
