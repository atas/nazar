package k8stest

import (
	"errors"

	"github.com/atas/nazar/core/k8s/cluster"
)

// PinOf is the pin a test records for a cluster: refused when TLS is not
// checked or there is no CA to pin (k8s design 5.2 step 5).
func PinOf(i cluster.Info) (cluster.Pin, error) {
	if i.Insecure {
		return cluster.Pin{}, errors.New("insecure-skip-tls-verify is set: nazar cannot protect a cluster whose server certificate is not checked; add certificate-authority-data")
	}
	server, err := cluster.NormalizeServer(i.Server)
	if err != nil {
		return cluster.Pin{}, err
	}
	if len(i.CAData) == 0 {
		return cluster.Pin{}, errors.New("the cluster has no certificate-authority-data: nazar pins the cluster's CA; add it to the kubeconfig")
	}
	ca, err := cluster.CAHash(i.CAData)
	if err != nil {
		return cluster.Pin{}, err
	}
	return cluster.Pin{Server: server, CASHA256: ca, TLSServerName: i.TLSServerName, ProxyURL: i.ProxyURL}, nil
}
