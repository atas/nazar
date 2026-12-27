//go:build darwin && cgo

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/atas/nazar/core/codesign"
	"github.com/atas/nazar/core/unixsock"
	"github.com/atas/nazar/internal/testutil"
)

// signedBundle makes <dir>/Nazar.app with a real, ad-hoc-signed executable
// (a copy of /usr/bin/true, never a real identity) and a minimal
// Info.plist, so codesign.DesignatedRequirement succeeds on it. It returns
// the bundle path.
func signedBundle(t *testing.T, dir string) string {
	t.Helper()
	app := filepath.Join(dir, "Nazar.app")
	testutil.CopyFile(t, "/usr/bin/true", filepath.Join(app, "Contents", "MacOS", appExeName))
	testutil.SignBundle(t, app, "dev.nazar.test", appExeName)
	return app
}

// checkAgentPeer must actually run codesign.CheckPeer. With the designated
// requirement of a VALIDLY signed bundle and a live peer token, the only
// thing that can refuse this test binary — which is not that bundle — is
// CheckPeer. A checkAgentPeer that skipped or ignored CheckPeer would accept
// us (guards against a `return codesign.CheckPeer(...)` → `return nil`
// regression).
func TestCheckAgentPeerReachesCheckPeer(t *testing.T) {
	bundle := signedBundle(t, t.TempDir())
	req, err := codesign.DesignatedRequirement(bundle)
	if err != nil {
		t.Fatal(err)
	}

	err = unixsock.WithFD(testutil.SelfConn(t), func(fd int) error { return checkAgentPeer(fd, req) })
	if err == nil {
		t.Fatal("checkAgentPeer accepted this test binary against a signed bundle's requirement: CheckPeer was not reached")
	}
	// The refusal must come from CheckPeer (peer does not satisfy the
	// requirement), not from an earlier token failure.
	if !strings.Contains(err.Error(), "does not satisfy") {
		t.Fatalf("checkAgentPeer refused before reaching CheckPeer: %v", err)
	}
}
