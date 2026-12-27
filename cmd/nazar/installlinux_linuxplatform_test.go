//go:build linux && linuxplatform

package main

// install --system's getent seam as main sets it, against the test image.
// It runs only there (container.Check): getent reads the machine's user
// database, and the image is the one machine whose accounts the test knows.
// Nothing is written.

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/atas/nazar/internal/linuxtest/container"
)

func TestGetentReadsTheUserDatabase(t *testing.T) {
	if err := container.Check(); err != nil {
		t.Fatal(err)
	}
	a := &app{getent: runGetent}
	// The image's nazar user was made with the flags install uses: it is a
	// system account, so install would take it as it is.
	nazar, found, err := a.passwd(agentUser)
	if err != nil || !found {
		t.Fatalf("the nazar user: %v %v", found, err)
	}
	if why := systemAccount(nazar); why != "" {
		t.Fatalf("the image's nazar user (%+v) is refused: %s", nazar, why)
	}
	// The test user, by uid, as SUDO_UID names a person. It is a person.
	me, found, err := a.passwd(strconv.Itoa(os.Getuid()))
	if err != nil || !found || me.uid != os.Getuid() || me.name != "nazartest" || !filepath.IsAbs(me.home) {
		t.Fatalf("the test user: %+v %v %v", me, found, err)
	}
	if why := systemAccount(me); why == "" {
		t.Fatalf("a person's account (%+v) would be taken for the agent's", me)
	}
	// No entry is not an error.
	if _, found, err := a.passwd("no-such-user-here"); found || err != nil {
		t.Fatalf("a missing user: %v %v", found, err)
	}
	if _, found, err := a.groupMembers("no-such-group-here"); found || err != nil {
		t.Fatalf("a missing group: %v %v", found, err)
	}
	if _, found, err := a.groupMembers(agentUser); !found || err != nil {
		t.Fatalf("the nazar group: %v %v", found, err)
	}
}
