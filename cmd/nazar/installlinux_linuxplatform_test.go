//go:build linux && linuxplatform

package main

// install --system's two read-only seams as main sets them, against the
// test image. They run only there (container.Check): getent reads the
// machine's user database and the probe connects to a socket, and the image
// is the one machine whose accounts the test knows. Nothing is written,
// and nothing here runs useradd, groupadd, gpasswd, udevadm or systemctl.

import (
	"net"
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

func TestSocketAnswers(t *testing.T) {
	if err := container.Check(); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/tmp", "nzp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	// The socket is run/control.sock under the open folder, and the user's.
	if err := os.Mkdir(filepath.Join(dir, "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	old, err := openDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	sock := filepath.Join(dir, "run", "control.sock")
	if socketAnswers(old, os.Getuid()) {
		t.Fatal("a socket that is not there answers")
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if !socketAnswers(old, os.Getuid()) {
		t.Fatal("a listening socket does not answer")
	}
	// The agent stopped and left its socket file behind: nothing answers.
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if socketAnswers(old, os.Getuid()) {
		t.Fatal("a socket nobody listens on answers")
	}
}
