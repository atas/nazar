// Package container tells a test whether it runs inside nazar's Linux test
// image (test/linux), where swtpm, a private system bus and polkitd are up
// and nothing reaches the host's TPM, polkit agent or buses. Tests built
// with the linuxplatform or linuxe2e tags call Require from TestMain, so
// they fail (exit 1), never pass, anywhere else. Test-only code; nothing in
// it ships.
package container

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// The image's test user (test/linux/Dockerfile), as whom the tests run,
// and the password a test polkit agent gives PAM on an allow.
const (
	TestUser     = "nazartest"
	TestPassword = "nazar-test-password"
)

// envVar is set by the image (ENV in test/linux/Dockerfile).
const envVar = "NAZAR_LINUX_TEST_CONTAINER"

// readyPath is touched by test/linux/run.sh, as root, once swtpm's tools,
// the system bus and polkitd are up. A variable for the tests only.
var readyPath = "/run/nazar-test/ready"

// Check returns nil only inside the test container: NAZAR_LINUX_TEST_CONTAINER
// is exactly "1" and the ready file exists, is a regular file (not a link)
// and is owned by root. A variable set by hand on a real machine is not
// enough: the test user cannot make a root-owned file.
func Check() error {
	if v := os.Getenv(envVar); v != "1" {
		return fmt.Errorf("not in the nazar Linux test container (%s is %q, not \"1\"); run it with make linux-run CMD='...'", envVar, v)
	}
	fi, err := os.Lstat(readyPath)
	if err != nil {
		return fmt.Errorf("not in the nazar Linux test container: the ready file %s: %w", readyPath, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("not in the nazar Linux test container: the ready file %s is not a regular file", readyPath)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("not in the nazar Linux test container: no owner for the ready file %s", readyPath)
	}
	if st.Uid != 0 {
		return fmt.Errorf("not in the nazar Linux test container: the ready file %s is owned by uid %d, not root", readyPath, st.Uid)
	}
	return nil
}

// Require runs the tests only inside the container. Outside it, it prints
// why and returns 1, so a TestMain that does os.Exit(container.Require(m))
// fails rather than passing with nothing run.
func Require(m *testing.M) int {
	if err := Check(); err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		return 1
	}
	return m.Run()
}

// NotHere skips the test for the reason given, except inside the Linux
// test image, where no test is ever skipped: there it fails, naming what
// the container run must allow.
func NotHere(t testing.TB, reason string) {
	t.Helper()
	if os.Getenv(envVar) == "1" {
		t.Fatalf("%s; in the test image this test must run: the container must allow unprivileged user and mount namespaces (docker run --security-opt seccomp=unconfined, and --security-opt apparmor=unconfined where AppArmor confines containers)", reason)
	}
	t.Skip(reason)
}

// UserNamespaces returns the unshare program when an unprivileged user and
// mount namespace can be made here; elsewhere the test ends as NotHere says.
func UserNamespaces(t testing.TB) string {
	t.Helper()
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		NotHere(t, "no unshare")
	}
	if out, err := exec.Command(unshare, "-rm", "true").CombinedOutput(); err != nil {
		NotHere(t, fmt.Sprintf("unshare -rm is not permitted here: %v: %s", err, strings.TrimSpace(string(out))))
	}
	return unshare
}
