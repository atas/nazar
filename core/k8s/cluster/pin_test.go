package cluster_test

import (
	"strings"
	"testing"

	"github.com/atas/nazar/core/k8s/cluster"
	"github.com/atas/nazar/core/k8s/k8stest"
	"github.com/atas/nazar/internal/testutil"
)

// A pin recorded from a cluster (k8stest.PinOf, in an external test
// package since k8stest imports this one) matches that cluster alone.

func TestPinOfAndMatch(t *testing.T) {
	ca := testutil.CertPEM(t, "ca", nil, true)
	other := testutil.CertPEM(t, "other", nil, true)
	info := cluster.Info{Server: "https://Hydra.example:16443/", CAData: ca, TLSServerName: "hydra", ProxyURL: "socks5://localhost:1080"}
	pin, err := k8stest.PinOf(info)
	if err != nil {
		t.Fatal(err)
	}
	if pin.Server != "https://hydra.example:16443" || len(pin.CASHA256) != 64 || pin.TLSServerName != "hydra" || pin.ProxyURL != "socks5://localhost:1080" {
		t.Fatalf("%+v", pin)
	}
	if err := pin.Match(info); err != nil {
		t.Fatalf("the request it was recorded from must match: %v", err)
	}
	for name, got := range map[string]cluster.Info{
		"server":          {Server: "https://10.0.0.9:16443", CAData: ca, TLSServerName: "hydra", ProxyURL: "socks5://localhost:1080"},
		"port":            {Server: "https://hydra.example:6443", CAData: ca, TLSServerName: "hydra", ProxyURL: "socks5://localhost:1080"},
		"path":            {Server: "https://hydra.example:16443/x", CAData: ca, TLSServerName: "hydra", ProxyURL: "socks5://localhost:1080"},
		"ca":              {Server: info.Server, CAData: other, TLSServerName: "hydra", ProxyURL: "socks5://localhost:1080"},
		"ca bundle":       {Server: info.Server, CAData: append(append([]byte{}, ca...), other...), TLSServerName: "hydra", ProxyURL: "socks5://localhost:1080"},
		"no ca":           {Server: info.Server, TLSServerName: "hydra", ProxyURL: "socks5://localhost:1080"},
		"tls server name": {Server: info.Server, CAData: ca, ProxyURL: "socks5://localhost:1080"},
		"proxy":           {Server: info.Server, CAData: ca, TLSServerName: "hydra"},
		"insecure":        {Server: info.Server, CAData: ca, TLSServerName: "hydra", ProxyURL: "socks5://localhost:1080", Insecure: true},
		"bad server":      {Server: "http://hydra.example:16443", CAData: ca, TLSServerName: "hydra", ProxyURL: "socks5://localhost:1080"},
	} {
		if err := pin.Match(got); err == nil {
			t.Errorf("%s: a different cluster matched", name)
		}
	}
	if _, err := k8stest.PinOf(cluster.Info{Server: info.Server, CAData: ca, Insecure: true}); err == nil {
		t.Error("an insecure cluster must not be recorded")
	}
	if _, err := k8stest.PinOf(cluster.Info{Server: info.Server}); err == nil {
		t.Error("a cluster without a CA must not be recorded")
	}
}

// The values a mismatch names come from KUBERNETES_EXEC_INFO, which any
// kubeconfig writer controls: they are quoted and cut, never raw.
func TestMismatchTextIsQuotedAndShort(t *testing.T) {
	ca := testutil.CertPEM(t, "ca", nil, true)
	pin, err := k8stest.PinOf(cluster.Info{Server: "https://hydra.example:16443", CAData: ca})
	if err != nil {
		t.Fatal(err)
	}
	hostile := "https://evil.example/\x1b[2J‮" + strings.Repeat("a", 600)
	err = pin.Match(cluster.Info{Server: hostile, CAData: ca})
	if err == nil {
		t.Fatal("matched")
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\x1b‮") || len(msg) > 700 {
		t.Fatalf("raw or unbounded: %q (%d bytes)", msg, len(msg))
	}
	if !strings.Contains(msg, "https://hydra.example:16443") {
		t.Fatalf("the expected server must be named: %q", msg)
	}
}
