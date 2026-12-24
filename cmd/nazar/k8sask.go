package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"

	"github.com/atas/nazar/core/boundedio"
	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
	"github.com/atas/nazar/core/display"
	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/k8s/kubeconfig"
	"github.com/atas/nazar/core/layout"
)

// The questions `nazar k8s ca create` asks at a terminal.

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
	// A FIFO or a device is refused: it could hang or take the terminal's input.
	data, err := boundedio.ReadRegular(p, maxCAFile)
	if err != nil {
		return nil, nil, control.NewProblem(control.CodeError, "the CA file %s: %v", display.Quote(p), caFileError(err))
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

// caFileError is why the CA file could not be read, without the path the
// message has already: a file that could not be found or opened gives the
// system's reason alone.
func caFileError(err error) error {
	var pe *fs.PathError
	switch {
	case errors.Is(err, boundedio.ErrTooLarge):
		return fmt.Errorf("larger than %d bytes", maxCAFile)
	case errors.As(err, &pe) && pe.Op != "read":
		return pe.Err
	}
	return err
}
