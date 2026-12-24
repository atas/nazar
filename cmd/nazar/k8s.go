package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/display"
	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/k8s/kubeconfig"
	"github.com/atas/nazar/core/layout"
)

// k8s is `nazar k8s …` (k8s design 7, Milestone 12).
func (a *app) k8s(args []string) int {
	if len(args) == 0 {
		return a.usageError("k8s: expected a subcommand (ca, list, rule, forget, credential)")
	}
	switch args[0] {
	case "credential":
		return a.k8sCredential(args[1:])
	case "ca":
		return a.k8sCA(args[1:])
	case "list":
		return listCommand(a, "k8s list", control.CmdK8sList, control.KindK8sContextList, args[1:], a.printK8sList)
	case "rule":
		return a.ruleEdit(k8sTarget, args[1:])
	case "forget":
		return a.k8sForget(args[1:])
	}
	return a.usageError("k8s: unknown subcommand %q", args[0])
}

// entryArg is the one name argument of a k8s or aws command: a context's
// or an entry's.
func (a *app) entryArg(t ruleTarget, cmd string, args []string, flags func(fs *flag.FlagSet)) (string, error) {
	fs := a.flags(cmd)
	if flags != nil {
		flags(fs)
	}
	pos, err := a.parse(fs, args, 1)
	if err != nil {
		return "", err
	}
	if !t.valid(pos[0]) {
		return "", control.NewProblem(control.CodeUsage, "%s: invalid %s name %q (%s)", cmd, t.noun, pos[0], t.nameHint)
	}
	return pos[0], nil
}

// showCA is the end of `k8s ca show` and `aws ca show`: the reply ca, whose
// certificate is certPEM, is printed by print when the certificate is one.
func (a *app) showCA(cmd string, ca any, certPEM string, print func()) int {
	if !plainCertPEM(certPEM) {
		return a.errorf("%s: a malformed certificate came back", cmd)
	}
	return a.emit(ca, print)
}

// printCA and printCABroken are a CA's line in `k8s list` and `aws list`.
func (a *app) printCA(fingerprint, certFile string, whileLocked bool) {
	mark := ""
	if !whileLocked {
		mark = ", " + onlyWhenUnlockedMark
	}
	fmt.Fprintf(a.stdout, "  CA: SHA-256 %s, %s%s\n", term(fingerprint), term(certFile), mark)
}

func (a *app) printCABroken(reason, remedy string) {
	fmt.Fprintf(a.stdout, "  CA unusable: %s\n  fix: %s\n", term(reason), term(remedy))
}

func (a *app) k8sCA(args []string) int {
	if len(args) == 0 {
		return a.usageError("k8s ca: expected create or show")
	}
	switch args[0] {
	case "create":
		return a.k8sCACreate(args[1:])
	case "show":
		var microk8s bool
		name, err := a.entryArg(k8sTarget, "k8s ca show", args[1:], func(fs *flag.FlagSet) { fs.BoolVar(&microk8s, "microk8s", false, "") })
		if err != nil {
			return a.fail(err)
		}
		var ca control.K8sCA
		if err := a.call(control.CmdK8sCAShow, map[string]string{"name": name}, control.KindK8sCA, &ca); err != nil {
			return a.fail(err)
		}
		return a.showCA("k8s ca show", ca, ca.CertPEM, func() {
			if microk8s {
				fmt.Fprint(a.stdout, microk8sSteps(name, ca.CertPEM))
			} else {
				fmt.Fprint(a.stdout, ca.CertPEM)
			}
		})
	}
	return a.usageError("k8s ca: unknown subcommand %q", args[0])
}

// plainCertPEM reports whether s is a PEM certificate and nothing a
// terminal could take for a control sequence.
func plainCertPEM(s string) bool {
	return strings.HasPrefix(s, "-----BEGIN CERTIFICATE-----\n") && !strings.ContainsFunc(s, func(r rune) bool { return r != '\n' && (r < ' ' || r > '~') })
}

// microk8sCA is where microk8s keeps the cluster CA on the node.
const microk8sCA = "/var/snap/microk8s/current/certs/ca.crt"

// fingerprintCommand prints, on a microk8s node, the fingerprint nazar
// shows for the cluster CA, in the same format (fingerprints).
const fingerprintCommand = "sudo openssl x509 -in " + microk8sCA + " -noout -fingerprint -sha256"

// microk8sSteps is what makes a microk8s API server accept the context's
// certificates (k8s design 6.1): a separate client CA bundle, the cluster
// CA plus every nazar CA saved on the node (so a second context keeps the
// first), named by --client-ca-file. nazar never runs it.
func microk8sSteps(name, certPEM string) string {
	const certs = "/var/snap/microk8s/current/certs"
	return fmt.Sprintf(`On the microk8s node, as a user who can sudo (read each line before you run it):

1. Save the nazar CA:
sudo tee %[1]s/nazar-ca-%[2]s.crt >/dev/null <<'EOF'
%[3]sEOF

2. Make the client CA bundle, the cluster CA and every nazar CA saved here together:
sudo sh -c 'cat %[1]s/ca.crt %[1]s/nazar-ca-*.crt > %[1]s/client-ca.crt'

3. Point the API server at the bundle, and check the line:
sudo sed -i 's|^--client-ca-file=.*|--client-ca-file=${SNAP_DATA}/certs/client-ca.crt|' /var/snap/microk8s/current/args/kube-apiserver
grep client-ca-file /var/snap/microk8s/current/args/kube-apiserver

4. Restart the API server:
sudo snap restart microk8s.daemon-kubelite

microk8s refresh-certs rewrites ca.crt: run step 2 again after it. To stop trusting a
nazar CA, delete its nazar-ca-<context>.crt and run steps 2 and 4 again.
nazar never touches the cluster: these steps are yours to run.
`, certs, name, certPEM)
}

// fingerprints are the SHA-256 fingerprints of the certificates in
// pemData, as `openssl x509 -noout -fingerprint -sha256` (OpenSSL 3)
// prints them, so the two compare by eye.
func fingerprints(pemData []byte) []string {
	var out []string
	rest := pemData
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			continue
		}
		sum := sha256.Sum256(b.Bytes)
		hex := make([]string, len(sum))
		for i, c := range sum {
			hex[i] = fmt.Sprintf("%02X", c)
		}
		out = append(out, "sha256 Fingerprint="+strings.Join(hex, ":"))
	}
}

// maxCAFile bounds the CA file `ca create` reads at the prompt.
const maxCAFile = 1 << 20

// setupAnswer is what `k8s ca create` needs to know before it makes
// anything: the context's name, the server, the kubeconfig cluster with
// that server (nil: none) and the server's CA.
type setupAnswer struct {
	name, server string
	src          *kubeconfig.Cluster
	caPEM        []byte
}

// k8sCACreate is `nazar k8s ca create [<context> [<server>]]` (k8s
// design): one command sets a context up without the kubeconfig's
// credential. The CLI reads the context and the server and its CA, at a
// terminal with the kubeconfig's current context as defaults, without one
// from the arguments and the kubeconfig cluster entry with exactly that
// server; only contexts: and clusters: are read, never a user entry. It
// renders the kubeconfig with nazar's three entries added before
// nazar-agent's one login prompt (the CA and the config entry), and
// writes it only after the prompt said yes.
func (a *app) k8sCACreate(args []string) int {
	fs := a.flags("k8s ca create")
	onlyWhenUnlocked := onlyWhenUnlockedFlag(fs)
	pos, err := a.parseArgs(fs, args)
	if err != nil {
		return a.fail(err)
	}
	if len(pos) > 2 {
		return a.usageError("k8s ca create: expected at most a context and a server, got %d arguments", len(pos))
	}
	set, err := kubeconfig.Load(kubeconfig.Paths(a.getenv, a.home()))
	if err != nil {
		return a.errorf("%v", err)
	}
	cur, _ := set.CurrentContext()
	if !config.ValidK8sContextName(cur) {
		cur = "" // never put a name that could be more than a name in a command to copy
	}
	var ans setupAnswer
	if a.stdinTerminal != nil && a.stdinTerminal() {
		given := append(pos[:len(pos):len(pos)], "", "") // what was not given is asked for
		ans, err = a.askSetup(set, cur, given[0], given[1])
	} else {
		ans, err = setupFromArgs(set, pos)
	}
	if err != nil {
		return a.fail(err)
	}
	name := ans.name
	e, caHash, err := a.setupEntries(ans)
	if err != nil {
		return a.fail(err)
	}
	ch, err := set.Add(e)
	setUp := errors.Is(err, kubeconfig.ErrSetUp)
	if err != nil && !setUp {
		return a.errorf("%v", err)
	}
	callArgs := map[string]string{"name": name, "server": e.Server, "caSHA256": caHash, "tlsServerName": e.TLSServerName,
		"proxyURL": e.ProxyURL}
	withOnlyWhenUnlocked(callArgs, *onlyWhenUnlocked)
	var pend *kubeconfig.Pending
	if !setUp {
		// Rendered and written to a temp file before the prompt: a
		// kubeconfig nazar can't write fails before anything is made.
		if pend, err = kubeconfig.PrepareChange(ch); err != nil {
			return a.errorf("%v", err)
		}
		defer guardTemp(pend)()
		callArgs["kubeconfig"] = ch.Path
	}
	var ctx control.K8sContext
	if err := a.call(control.CmdK8sCACreate, callArgs, control.KindK8sContext, &ctx); err != nil {
		if pend != nil {
			pend.Abort()
		}
		return a.fail(err)
	}
	res := control.K8sSetup{TypeMeta: control.Meta(control.KindK8sSetup), Context: ctx, Kubeconfig: ch.Path}
	if pend != nil {
		backup, err := pend.Commit(ch.Original, time.Now())
		if err != nil {
			return a.errorf("%s is set up in nazar, but the kubeconfig could not be written: %v; run nazar k8s ca create %s %s again to add its entries",
				name, err, name, e.Server)
		}
		res.Added, res.Backup = true, backup
	}
	if err := a.checkSetupReply(ctx, name, *onlyWhenUnlocked); err != nil {
		return a.fail(err)
	}
	return a.emit(res, func() { a.printK8sSetup(res, name, cur) })
}

// setupFromArgs is the setup without a terminal: both arguments, and the
// CA of the kubeconfig cluster with exactly that server.
func setupFromArgs(set *kubeconfig.Set, pos []string) (setupAnswer, error) {
	if len(pos) != 2 {
		return setupAnswer{}, control.NewProblem(control.CodeUsage, "k8s ca create: without a terminal, give the context and the server (nazar k8s ca create <context> <server>); the server's CA is then the one of the kubeconfig cluster entry with exactly that server")
	}
	ans := setupAnswer{name: pos[0], server: pos[1]}
	src, err := set.ClusterByServer(ans.server)
	if err != nil {
		return ans, control.NewProblem(control.CodeError, "%v; run nazar k8s ca create at a terminal and give the server's CA", err)
	}
	if src == nil {
		return ans, control.NewProblem(control.CodeUsage, "k8s ca create: no cluster in the kubeconfig has the server %s exactly; run it at a terminal to give the server's CA (on microk8s: %s on the node)", display.Quote(ans.server), microk8sCA)
	}
	if src.CAErr != nil {
		return ans, control.NewProblem(control.CodeError, "%v", src.CAErr)
	}
	ans.src, ans.caPEM = src, src.CAPEM
	return ans, nil
}

// setupEntries checks the answer and turns it into the kubeconfig entries
// to add (the server normalized, the CA as its certificates only, this
// CLI as the exec command) and the hash of the CA.
func (a *app) setupEntries(ans setupAnswer) (e kubeconfig.Entries, caHash string, err error) {
	if !config.ValidK8sContextName(ans.name) {
		return e, "", control.NewProblem(control.CodeUsage, "k8s ca create: invalid context name %s (letters, digits, . _ @ -)", display.Quote(ans.name))
	}
	if ans.src != nil && ans.src.Insecure {
		return e, "", control.NewProblem(control.CodeError, "cluster %s has insecure-skip-tls-verify: nazar cannot protect a cluster whose server certificate is not checked", display.Quote(ans.src.Name))
	}
	norm, err := cluster.NormalizeServer(ans.server)
	if err != nil {
		return e, "", control.NewProblem(control.CodeUsage, "k8s ca create: %v", err)
	}
	if caHash, err = cluster.CAHash(ans.caPEM); err != nil {
		return e, "", control.NewProblem(control.CodeError, "the server's CA: %v", err)
	}
	// What was around the PEM blocks stays out of the kubeconfig.
	e = kubeconfig.Entries{Context: ans.name, Server: norm, CAPEM: certsOnly(ans.caPEM)}
	if ans.src != nil {
		e.TLSServerName, e.ProxyURL = ans.src.TLSServerName, ans.src.ProxyURL
	}
	self, err := a.selfPath()
	if err != nil || !filepath.IsAbs(self) || filepath.Clean(self) != self {
		return e, "", control.NewProblem(control.CodeError, "k8s ca create: can't tell this nazar's absolute path, which the kubeconfig must name")
	}
	e.Command = self
	return e, caHash, nil
}

// checkSetupReply refuses a reply of nazar-agent's that the steps can't be
// printed from, or a CA that is not locked as asked.
func (a *app) checkSetupReply(ctx control.K8sContext, name string, onlyWhenUnlocked bool) error {
	if ctx.CA == nil || !plainCertPEM(ctx.CA.CertPEM) || ctx.Identity == nil || !config.ValidK8sSubject(ctx.Identity.User) {
		return control.NewProblem(control.CodeError, "k8s ca create: nazar-agent's reply has no usable CA certificate or identity; nazar k8s list shows the context")
	}
	if onlyWhenUnlocked && ctx.CA.WhileLocked {
		return a.wrongAccess("the CA of "+name, "nazar k8s forget "+name)
	}
	return nil
}

// printK8sSetup is the human view of `k8s ca create`: what was made, then
// the steps that make the cluster trust the CA. cur is the kubeconfig's
// current context, the admin one those steps use.
func (a *app) printK8sSetup(res control.K8sSetup, name, cur string) {
	ctx := res.Context
	user := ctx.Identity.User
	fmt.Fprintf(a.stdout, "%s is set up: its CA is in %s (SHA-256 %s), config.yaml has k8s.contexts.%s.\n",
		name, a.traits().Chip, term(ctx.CA.Fingerprint), name)
	fmt.Fprintln(a.stdout, a.caLockedLine(ctx.CA.WhileLocked))
	if res.Added {
		fmt.Fprintf(a.stdout, "Added the context %s and the cluster and user %s to %s.\n", name, kubeconfig.EntryName(name), term(res.Kubeconfig))
	} else {
		fmt.Fprintf(a.stdout, "%s already has nazar's entries for %s.\n", term(res.Kubeconfig), name)
	}
	if res.Backup != "" {
		fmt.Fprintf(a.stdout, "The file as it was is at %s; delete it once kubectl works.\n", term(res.Backup))
	}
	fmt.Fprintf(a.stdout, "\nNext, make the cluster trust the CA.\n%s", microk8sSteps(name, ctx.CA.CertPEM))
	admin := "kubectl"
	if cur != "" && cur != name {
		admin += " --context " + cur
	}
	fmt.Fprintf(a.stdout, "\nThen give %s a role, with your current admin access:\n  %s create clusterrolebinding %s --clusterrole=cluster-admin --user=%s\n", user, admin, user, user)
	fmt.Fprintf(a.stdout, "\nThen use it (%s once per tab):\n  kubectl --context %s get pods\n", a.traits().LoginGate, name)
}

// askSetup asks for the context name, the server and the server's CA at
// the terminal, each with its default from the kubeconfig's current
// context cur (Enter takes it). Questions go to stderr, so --json output
// stays one object. The CA is shown as its fingerprints; another can be
// given as the path of a PEM file.
func (a *app) askSetup(set *kubeconfig.Set, cur, name, server string) (ans setupAnswer, err error) {
	in := bufio.NewReaderSize(a.stdin, 4096)
	w := a.stderr
	_, curCl := set.CurrentContext()
	viewCtx := cur
	if viewCtx == "" {
		viewCtx = "<context>"
	}
	fmt.Fprintf(w, "The defaults in [brackets] come from your kubeconfig; Enter takes one. These show the same:\n  kubectl config get-contexts\n  kubectl config view --minify --context %s -o jsonpath='{.clusters[0].cluster.server}'\n", viewCtx)
	if ans.name, err = askContextName(in, w, set, cur, name); err != nil {
		return ans, err
	}
	if ans.server, err = askServer(in, w, curCl, server); err != nil {
		return ans, err
	}
	// A bad answer stops here, before the CA is asked for.
	if !config.ValidK8sContextName(ans.name) {
		return ans, control.NewProblem(control.CodeUsage, "k8s ca create: invalid context name %s (letters, digits, . _ @ -)", display.Quote(ans.name))
	}
	if _, err := cluster.NormalizeServer(ans.server); err != nil {
		return ans, control.NewProblem(control.CodeUsage, "k8s ca create: %v", err)
	}
	ans.src, ans.caPEM, err = a.askServerCA(in, w, set, curCl, ans.server)
	return ans, err
}

// askContextName asks for the context's name, or says the one given.
func askContextName(in *bufio.Reader, w io.Writer, set *kubeconfig.Set, cur, name string) (string, error) {
	if name != "" {
		fmt.Fprintf(w, "Context name: %s\n", term(name))
		return name, nil
	}
	def := ""
	if cur != "" {
		// The current context is the admin one the cluster steps need:
		// nazar's gets its own name, unless it is nazar's already.
		def = cur + "-nazar"
		if set.IsNazarContext(cur) {
			def = cur
		}
		if !config.ValidK8sContextName(def) {
			def = ""
		}
	}
	return ask(in, w, "Context name", def)
}

// askServer asks for the server, or says the one given. The default is the
// current context's cluster curCl's.
func askServer(in *bufio.Reader, w io.Writer, curCl *kubeconfig.Cluster, server string) (string, error) {
	if server != "" {
		fmt.Fprintf(w, "Server: %s\n", term(server))
		return server, nil
	}
	def := ""
	if curCl != nil {
		if _, err := cluster.NormalizeServer(curCl.Server); err == nil {
			def = curCl.Server
		}
	}
	return ask(in, w, "Server", def)
}

// askServerCA asks for the server's CA: the one the kubeconfig has for the
// server, shown as its fingerprints, or the path of a PEM file. src is the
// kubeconfig cluster with that server, when there is one.
func (a *app) askServerCA(in *bufio.Reader, w io.Writer, set *kubeconfig.Set, curCl *kubeconfig.Cluster, server string) (src *kubeconfig.Cluster, caPEM []byte, err error) {
	if curCl != nil && curCl.Server == server {
		src = curCl
	} else if src, err = set.ClusterByServer(server); err != nil {
		src = nil
		fmt.Fprintf(w, "(%s: no default CA)\n", term(err.Error()))
	}
	var def []byte
	var shown []string
	if src != nil && src.CAErr == nil {
		if shown = fingerprints(src.CAPEM); len(shown) > 0 {
			def = src.CAPEM
		}
	}
	if def != nil {
		fmt.Fprintf(w, "Server CA [%s]\n  on a microk8s node this prints the same: %s\n  Enter takes it; or the path of the CA's PEM file: ", strings.Join(shown, ", "), fingerprintCommand)
	} else {
		fmt.Fprintf(w, "Server CA: the kubeconfig has none for this server.\n  on a microk8s node it is %s (its fingerprint: %s)\n  the path of a copy of it here: ", microk8sCA, fingerprintCommand)
	}
	ans, err := readAnswer(in)
	if err != nil {
		return nil, nil, err
	}
	if ans == "" {
		if def == nil {
			return nil, nil, control.NewProblem(control.CodeUsage, "k8s ca create: no server CA; copy %s from the node (for example: scp <node>:%s ./ca.crt) and give its path", microk8sCA, microk8sCA)
		}
		return src, def, nil
	}
	p := layout.Untilde(a.home(), ans)
	data, err := readBounded(p, maxCAFile)
	if err != nil {
		return nil, nil, control.NewProblem(control.CodeError, "the CA file %s: %v", display.Quote(p), err)
	}
	fps := fingerprints(data)
	if _, err := cluster.CAHash(data); err != nil || len(fps) == 0 {
		return nil, nil, control.NewProblem(control.CodeError, "the CA file %s holds no plain PEM certificate", display.Quote(p))
	}
	fmt.Fprintf(w, "  %s: %s\n", term(p), strings.Join(fps, ", "))
	return src, data, nil
}

// ask prints question with its default and reads the answer: the default
// for an empty one.
func ask(in *bufio.Reader, w io.Writer, question, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(w, "%s [%s]: ", question, term(def))
	} else {
		fmt.Fprintf(w, "%s: ", question)
	}
	ans, err := readAnswer(in)
	if err != nil {
		return "", err
	}
	if ans == "" {
		return def, nil
	}
	return ans, nil
}

// readAnswer reads one line typed at the terminal, spaces trimmed: at most
// 4 KiB, no control or escape character (a terminal's paste markers, a
// cursor key).
func readAnswer(in *bufio.Reader) (string, error) {
	line, err := in.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return "", control.NewProblem(control.CodeUsage, "k8s ca create: the answer is too long")
	case errors.Is(err, io.EOF) && len(line) == 0:
		return "", control.NewProblem(control.CodeUsage, "k8s ca create: no answer (end of input); nothing was made")
	case err != nil && !errors.Is(err, io.EOF):
		return "", control.NewProblem(control.CodeError, "k8s ca create: reading the answer: %v", err)
	}
	s := strings.TrimSpace(string(line))
	if strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f || (r >= 0x80 && r <= 0x9f) }) {
		return "", control.NewProblem(control.CodeUsage, "k8s ca create: the answer has a control character; nothing was made")
	}
	return s, nil
}

// certsOnly re-encodes the certificates of pemData, nothing else: text
// around or between the blocks (notes, other data) is dropped.
func certsOnly(pemData []byte) []byte {
	var out []byte
	rest := pemData
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.Bytes})...)
		}
	}
}

// guardTemp removes p's temp file, a whole copy of the kubeconfig, and
// exits 130 if the CLI is interrupted before the returned stop runs: the
// prompt can stay open a minute.
func guardTemp(p *kubeconfig.Pending) (stop func()) {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	end := abortOnSignal(sigs, p, func(code int) {
		os.Stderr.WriteString("\nnazar: interrupted; the kubeconfig was not changed\n")
		os.Exit(code)
	})
	return func() { signal.Stop(sigs); end() }
}

// abortOnSignal is guardTemp's watch: the first signal on sigs before stop
// aborts p and calls exit(130).
func abortOnSignal(sigs <-chan os.Signal, p *kubeconfig.Pending, exit func(int)) (stop func()) {
	done := make(chan struct{})
	var once sync.Once
	go func() {
		select {
		case <-sigs:
			select {
			case <-done: // stopped first: the file is the commit's now
				return
			default:
			}
			p.Abort()
			exit(130)
		case <-done:
		}
	}()
	return func() { once.Do(func() { close(done) }) }
}

// readBounded reads at most max bytes of the regular file at p (never a
// FIFO or a device, which could hang or take the terminal's input).
func readBounded(p string, max int64) ([]byte, error) {
	if fi, err := os.Stat(p); err != nil {
		return nil, errors.Unwrap(err)
	} else if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, errors.Unwrap(err)
	}
	defer f.Close()
	var b bytes.Buffer
	n, err := b.ReadFrom(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if n > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return b.Bytes(), nil
}

// printK8sList is the human view of `nazar k8s list`.
func (a *app) printK8sList(l control.K8sContextList) {
	if len(l.Items) == 0 {
		fmt.Fprintln(a.stdout, "No k8s contexts. nazar k8s ca create sets one up.")
	}
	for _, c := range l.Items {
		fmt.Fprintln(a.stdout, term(c.Name))
		if c.Configured {
			id := "CN=" + c.Identity.User
			for _, g := range c.Identity.Groups {
				id += ",O=" + g
			}
			fmt.Fprintf(a.stdout, "  %s for %s (ttl_cert %s)\n  cluster: %s\n", term(c.Credential), term(id), term(c.TTLCert),
				term(c.Cluster.Server))
			for _, r := range c.Rules {
				fmt.Fprintf(a.stdout, "  rule %s\n", term(r))
			}
			for _, w := range c.Warnings {
				fmt.Fprintf(a.stdout, "  warning: %s\n", term(w))
			}
		} else if !c.CABroken {
			fmt.Fprintln(a.stdout, "  not in config.yaml: "+term(c.Remedy))
		}
		switch {
		case c.CA != nil:
			a.printCA(c.CA.Fingerprint, c.CA.CertFile, c.CA.WhileLocked)
		case c.CABroken:
			a.printCABroken(c.UnusableReason, c.Remedy)
		case c.Remedy != "":
			fmt.Fprintf(a.stdout, "  no CA: %s\n", term(c.Remedy))
		}
	}
}

// k8sForget is `nazar k8s forget <context>`: nazar-agent destroys the CA
// and the config entry on its prompt; then the CLI removes the kubeconfig
// entries ca create added, while they are still exactly nazar's, and names
// what it leaves (a kubeconfig it can't read changes nothing in the
// forget).
func (a *app) k8sForget(args []string) int {
	name, err := a.entryArg(k8sTarget, "k8s forget", args, nil)
	if err != nil {
		return a.fail(err)
	}
	rm := a.prepareRemoval(name)
	callArgs := map[string]string{"name": name}
	if rm.pending != nil {
		defer guardTemp(rm.pending)()
		callArgs["kubeconfig"] = rm.change.Path
	}
	var c control.K8sContext
	if err := a.call(control.CmdK8sForget, callArgs, control.KindK8sContext, &c); err != nil {
		if rm.pending != nil {
			rm.pending.Abort()
		}
		return a.fail(err)
	}
	rm.commit()
	return a.emit(c, func() {
		fmt.Fprintf(a.stdout, "nazar forgot %s: it has no CA and no config.yaml entry now.\n", name)
		rm.print(a.stdout, name)
	})
}

// kubeRemoval is the kubeconfig side of `k8s forget`: the change that
// removes nazar's entries (nil: none, or it could not be made), written to
// a temporary file (pending) until the agent's prompt said yes; the
// entries left for the user to remove, why the kubeconfig was not changed,
// and where the file as it was is kept.
type kubeRemoval struct {
	change  *kubeconfig.Change
	pending *kubeconfig.Pending
	left    []string
	err     error
	backup  string
}

// prepareRemoval reads the kubeconfig and renders it without nazar's
// entries for name. It changes nothing yet.
func (a *app) prepareRemoval(name string) *kubeRemoval {
	r := &kubeRemoval{}
	set, err := kubeconfig.Load(kubeconfig.Paths(a.getenv, a.home()))
	if err != nil {
		r.err = err
		return r
	}
	if r.change, r.left, r.err = set.Remove(name); r.change == nil {
		return r
	}
	if r.pending, err = kubeconfig.PrepareChange(r.change); err != nil {
		r.pending = nil
		r.fail(err)
	}
	return r
}

// fail gives the change up: its entries are the user's to remove.
func (r *kubeRemoval) fail(err error) {
	r.err, r.left, r.change = err, append(r.left, byHand(r.change.Removed)...), nil
}

// commit puts the prepared kubeconfig in place.
func (r *kubeRemoval) commit() {
	if r.pending == nil {
		return
	}
	backup, err := r.pending.Commit(r.change.Original, time.Now())
	if err != nil {
		r.fail(err)
		return
	}
	r.backup = backup
}

// print says what happened to the kubeconfig entries of name.
func (r *kubeRemoval) print(w io.Writer, name string) {
	if r.change != nil {
		fmt.Fprintf(w, "Removed nazar's entries for %s from %s (%s).\n", name, term(r.change.Path), strings.Join(r.change.Removed, ", "))
		if r.backup != "" {
			fmt.Fprintf(w, "The file as it was is at %s; delete it when you no longer need it.\n", term(r.backup))
		}
	}
	if r.err != nil {
		fmt.Fprintf(w, "The kubeconfig was not changed: %s\n", term(r.err.Error()))
	}
	if len(r.left) > 0 {
		fmt.Fprintf(w, "These kubeconfig entries are not exactly nazar's (or could not be removed); remove them yourself:\n")
		for _, l := range r.left {
			fmt.Fprintf(w, "  %s\n", term(l))
		}
	}
}

// byHand turns removed entries ("cluster nazar-hydra") into the kubectl
// commands that remove them.
func byHand(removed []string) []string {
	verb := map[string]string{"cluster": "delete-cluster", "user": "delete-user", "context": "delete-context"}
	var out []string
	for _, r := range removed {
		if kind, n, ok := strings.Cut(r, " "); ok {
			out = append(out, "kubectl config "+verb[kind]+" "+n)
		}
	}
	return out
}
