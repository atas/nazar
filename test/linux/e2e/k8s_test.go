//go:build linux && linuxe2e

package e2e

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/k8s/k8stest"
	"github.com/atas/nazar/internal/testutil"
	"github.com/atas/nazar/loaders"
)

// setUpHydra sets the k8s context hydra up against srv: a kubeconfig that
// knows the cluster, `nazar k8s ca create` through nazar (the login gate
// allowed), the server told to trust the new CA, and a config approved that
// gives admin's certificate behind the dialog gate. It returns the
// kubeconfig's path.
func setUpHydra(w *world, srv *k8stest.Server, nazar func(args ...string) (string, int)) (kubeconfig string) {
	t := w.t
	t.Helper()
	if _, err := os.Stat(kubectlPath); err != nil {
		t.Fatalf("no kubectl at %s, and the test image has one: %v", kubectlPath, err)
	}
	kc := filepath.Join(w.home, "kubeconfig")
	seed := "apiVersion: v1\nkind: Config\nclusters:\n- name: hydra-admin\n  cluster:\n    server: " + srv.URL +
		"\n    certificate-authority-data: " + base64.StdEncoding.EncodeToString(srv.CAPEM) + "\n"
	if err := os.WriteFile(kc, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	w.q.Push(true)
	out, code := nazar("--json", "k8s", "ca", "create", "hydra", srv.URL)
	var setup struct {
		Context struct {
			CA struct {
				CertFile string `json:"certFile"`
			} `json:"ca"`
		} `json:"context"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &setup) != nil || setup.Context.CA.CertFile == "" {
		t.Fatalf("k8s ca create: exit %d\n%s", code, out)
	}
	certPEM, err := os.ReadFile(setup.Context.CA.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatalf("%s holds no PEM certificate", setup.Context.CA.CertFile)
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	srv.TrustClientCA(caCert)
	pin, err := k8stest.PinOf(cluster.Info{Server: srv.URL, CAData: srv.CAPEM})
	if err != nil {
		t.Fatal(err)
	}
	w.approveConfig("apiVersion: nazar/v1\nkind: Config\n" +
		"k8s:\n  contexts:\n    hydra:\n      credential: ca-cert\n      identity: {user: admin, groups: [system:masters]}\n" +
		"      cluster: {server: " + fmt.Sprintf("%q", pin.Server) + ", ca_sha256: " + pin.CASHA256 + "}\n" +
		"      scope: use\n      gate: dialog\n")
	return kc
}

// kubectlGetPods is the image's kubectl listing the default namespace's
// pods in the context hydra. kubectl runs the exec entry ca create added
// to the kubeconfig: the nazartest CLI, which finds this agent's socket
// through NAZAR_TEST_RUN. The agent is another user: it finds who reads
// the plugin's output from fdinfo, which CAP_SYS_PTRACE opens to it
// (design 15.3).
func kubectlGetPods(w *world, kubeconfig string) (string, int) {
	w.t.Helper()
	return w.run("", nil, kubectlPath, "--kubeconfig", kubeconfig, "--context", "hydra", "--request-timeout=30s", "get", "--raw", "/api/v1/namespaces/default/pods")
}

// TestKubectlCredential: a k8s context set up with nazar k8s ca create
// against a test API server, then the image's kubectl gets a client
// certificate through nazar's credential plugin after a dialog, and the
// server sees the context's identity.
func TestKubectlCredential(t *testing.T) {
	w := newWorld(t)
	srv := k8stest.Start(t, nil)
	kc := setUpHydra(w, srv, w.nazar)

	w.q.Push(true)
	out, code := kubectlGetPods(w, kc)
	if code != 0 || !strings.Contains(out, "web-1") || !strings.Contains(out, `"k8stest/user":"admin"`) {
		t.Fatalf("kubectl: exit %d\n%s", code, out)
	}
	seen := srv.Seen()
	if len(seen) == 0 {
		t.Fatal("the server saw no request")
	}
	last := seen[len(seen)-1]
	if !last.Verified || last.CN != "admin" || strings.Join(last.O, ",") != "system:masters" {
		t.Fatalf("the server saw %+v, want a verified certificate for admin in system:masters", last)
	}
	w.wantDialogs(1)
	w.wantLog([]string{"--decision", "approved"}, "target=k8s:hydra", "kubectl")

	wantRelayRefused(w, srv)
}

// wantRelayRefused runs the credential plugin from a shell that relays its
// output through another program: the pipe's reader is tee, not the program
// that ran nazar. The agent, another user, still sees that (fdinfo), refuses
// before any prompt and mints nothing.
func wantRelayRefused(w *world, srv *k8stest.Server) {
	t := w.t
	t.Helper()
	shown := w.dialogs()
	info, err := json.Marshal(map[string]any{
		"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential",
		"spec": map[string]any{"interactive": false, "cluster": map[string]any{
			"server": srv.URL, "certificate-authority-data": base64.StdEncoding.EncodeToString(srv.CAPEM)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	requests := len(srv.Seen())
	w.q.Push(true)
	out, code := w.run("", []string{"KUBERNETES_EXEC_INFO=" + string(info)}, "/bin/sh", "-c", filepath.Join(bin, "nazar")+" k8s credential hydra | tee /dev/null")
	if strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "clientKeyData") || !strings.Contains(out, "the plugin's output does not go straight to the program that ran it") {
		t.Fatalf("relayed through tee: exit %d\n%s", code, out)
	}
	w.wantNoPrompt("the relayed run")
	w.wantDialogs(shown)
	if n := len(srv.Seen()); n != requests {
		t.Fatalf("the server saw %d more requests", n-requests)
	}
	w.wantLog([]string{"--decision", "blocked", "--target", "k8s:hydra"}, "does not go straight")
}

// TestKubectlSurvivesUpgrade: the kubeconfig `nazar k8s ca create` writes
// names the path the user ran nazar by, the link ~/.local/bin/nazar, not
// the versioned file /proc/self/exe resolves to. An upgrade then lays out
// a new version, moves the link, removes the old folder, and `sudo nazar
// install --system` records the new hashes in root's lib folder. kubectl
// keeps working with no edit to the kubeconfig. The agent is byte-identical
// across this upgrade (the CLI is what changed), so the running agent goes
// on, and it takes the new CLI because the record names it. A copy of the
// CLI outside /usr/lib/nazar passes when it is the same bytes.
func TestKubectlSurvivesUpgrade(t *testing.T) {
	w := newWorld(t)
	binDir := filepath.Join(w.home, ".local", "bin")
	link := filepath.Join(binDir, "nazar")
	old := w.install("1.0.0")
	// The CLI as the user runs it: `nazar`, found on PATH through the link.
	viaPath := func(args ...string) (string, int) {
		t.Helper()
		return w.run("", []string{"PATH=" + binDir + ":/usr/bin:/bin:/usr/local/bin"},
			"/bin/sh", append([]string{"-c", `exec nazar "$@"`, "sh"}, args...)...)
	}

	kc := setUpHydra(w, k8stest.Start(t, nil), viaPath)
	if conf := w.read(kc); !strings.Contains(conf, link) || strings.Contains(conf, old) {
		t.Fatalf("the kubeconfig must name the link %s, never the versioned file under %s:\n%s", link, old, conf)
	}
	kubectl := func(when string) {
		t.Helper()
		w.q.Push(true)
		if out, code := kubectlGetPods(w, kc); code != 0 || !strings.Contains(out, `"k8stest/user":"admin"`) {
			t.Fatalf("kubectl %s: exit %d\n%s", when, code, out)
		}
	}
	kubectl("before the upgrade")

	// The upgrade: a new version whose CLI differs by a byte, the link
	// moved to it, the old folder gone, the record rewritten.
	w.install("1.0.1", '\n')
	if err := os.RemoveAll(old); err != nil {
		t.Fatal(err)
	}
	if out, code := viaPath("ssh-key", "list"); code != 0 {
		t.Fatalf("the upgraded nazar: exit %d\n%s", code, out)
	}
	kubectl("after the upgrade")
	w.wantDialogs(2)
}

// install lays one version out under the home as a package does (the CLI
// with extra appended, the agent, the loaders and the record), moves the
// user's link ~/.local/bin/nazar to it, and installs it for the machine:
// root's lib folder gets the programs, the loaders and the record. It
// returns the version's folder.
func (w *world) install(version string, extra ...byte) string {
	t := w.t
	t.Helper()
	dir := filepath.Join(w.home, ".local", "lib", "nazar", version)
	link := filepath.Join(w.home, ".local", "bin", "nazar")
	for _, d := range []string{dir, filepath.Dir(link)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	testutil.CopyFile(t, filepath.Join(bin, "nazar"), filepath.Join(dir, "nazar"), extra...)
	testutil.CopyFile(t, filepath.Join(bin, "nazar-agent"), filepath.Join(dir, "nazar-agent"))
	if err := loaders.Install(filepath.Join(dir, "loaders")); err != nil {
		t.Fatal(err)
	}
	if err := writeRecord(dir, filepath.Join(dir, "nazar"), filepath.Join(dir, "nazar-agent")); err != nil {
		t.Fatal(err)
	}
	os.Remove(link)
	if err := os.Symlink(filepath.Join(dir, "nazar"), link); err != nil {
		t.Fatal(err)
	}
	sudo(t, worldPath, "lib", w.name, dir)
	return dir
}
