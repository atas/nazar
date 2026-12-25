package k8stest

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"strconv"
	"strings"
	"testing"
)

// ExecEntry is a kubeconfig with one cluster, one user whose credential is
// an exec plugin, and one context, the current one. All three are called
// Name.
type ExecEntry struct {
	Name   string
	Server string
	CAPEM  []byte // the cluster's certificate-authority-data
	// Command and Args are the plugin kubectl runs, and Env the variables
	// it adds to the plugin's environment, each as NAME=value.
	Command            string
	Args               []string
	Env                []string
	ProvideClusterInfo bool
}

// Kubeconfig is e as a kubeconfig file's text. The plugin never asks at a
// terminal (interactiveMode: Never).
func Kubeconfig(e ExecEntry) string {
	name := strconv.Quote(e.Name) // a YAML double-quoted scalar, as the others below
	args := make([]string, len(e.Args))
	for i, a := range e.Args {
		args[i] = strconv.Quote(a)
	}
	env := ""
	for i, kv := range e.Env {
		if i == 0 {
			env = "      env:\n"
		}
		k, v, _ := strings.Cut(kv, "=")
		env += "      - {name: " + strconv.Quote(k) + ", value: " + strconv.Quote(v) + "}\n"
	}
	return "apiVersion: v1\nkind: Config\n" +
		"clusters:\n- name: " + name + "\n  cluster:\n    server: " + strconv.Quote(e.Server) + "\n" +
		"    certificate-authority-data: " + base64.StdEncoding.EncodeToString(e.CAPEM) + "\n" +
		"users:\n- name: " + name + "\n  user:\n    exec:\n      apiVersion: client.authentication.k8s.io/v1\n" +
		"      command: " + strconv.Quote(e.Command) + "\n      args: [" + strings.Join(args, ", ") + "]\n" +
		"      provideClusterInfo: " + strconv.FormatBool(e.ProvideClusterInfo) + "\n      interactiveMode: Never\n" + env +
		"contexts:\n- name: " + name + "\n  context: {cluster: " + name + ", user: " + name + "}\n" +
		"current-context: " + name + "\n"
}

// SeedKubeconfig is a kubeconfig that knows the server as the cluster
// hydra-admin and nothing else: what `nazar k8s ca create <context>
// <server>` takes the server's CA from.
func (s *Server) SeedKubeconfig() string {
	return "apiVersion: v1\nkind: Config\nclusters:\n- name: hydra-admin\n  cluster:\n    server: " + s.URL +
		"\n    certificate-authority-data: " + base64.StdEncoding.EncodeToString(s.CAPEM) + "\n"
}

// ExecInfo is the KUBERNETES_EXEC_INFO kubectl sends a plugin for the
// server.
func (s *Server) ExecInfo(t testing.TB) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential",
		"spec": map[string]any{"interactive": false,
			"cluster": map[string]any{"server": s.URL, "certificate-authority-data": s.CAPEM}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// CreatedCA is the CA certificate `nazar --json k8s ca create` made:
// jsonOut is the command's answer, which names the file the certificate
// is in.
func CreatedCA(t testing.TB, jsonOut string) *x509.Certificate {
	t.Helper()
	var setup struct {
		Context struct {
			CA struct {
				CertFile string `json:"certFile"`
			} `json:"ca"`
		} `json:"context"`
	}
	if err := json.Unmarshal([]byte(jsonOut), &setup); err != nil || setup.Context.CA.CertFile == "" {
		t.Fatalf("k8s ca create answered without a certificate file: %v\n%s", err, jsonOut)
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
	return caCert
}
