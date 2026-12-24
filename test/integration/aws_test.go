//go:build integration

package integration

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/internal/testd"
	"github.com/atas/nazar/internal/testutil"
)

// aws design 8, 11.3: every nazar aws command of the test build against
// nazar-testd in a temp home, in the order docs/CLI.md's AWS section gives
// them, then credential_process run the ways the SDKs run it: by sh -c with
// stdout a pipe (the Go SDK, Terraform) and by Popen with stdout=PIPE
// (botocore, the AWS CLI). nazar-testd vouches for no CLI, so every
// credential here is refused by check 0, with nothing on stdout; minting is
// the daemon tests'. Nothing here reads ~/.aws or reaches AWS.
func TestAWSCommandsAsTheDocsSay(t *testing.T) {
	a := &awsDocs{t: t, cli: nazartestCLI(t), w: newWorld(t, testd.Script{Auth: "allow"})}
	a.crt = filepath.Join(layout.KeysDir(a.w.home), "aws-ca-dev.crt")
	says(t, a.run(0, "aws", "list"), "No aws entries.")
	a.checkCACreate()
	a.checkList()
	a.checkRuleEdit()
	a.checkCredentialProcess()
	a.checkForget()
}

// awsPath is the PATH of every command here. No aws on it: ca create pins
// no program, so it needs none (aws design 6.1).
const awsPath = "PATH=/usr/bin:/bin"

// awsDocs is TestAWSCommandsAsTheDocsSay's world: the CLI and the file ca
// create exports the CA to.
type awsDocs struct {
	t        *testing.T
	w        *world
	cli, crt string
}

func (a *awsDocs) run(want int, args ...string) string {
	a.t.Helper()
	return a.w.mustNazar(want, []string{awsPath}, args...)
}

// nazar aws ca create dev: the AWS-side steps, the exported CA and a
// blocked entry with no clients.
func (a *awsDocs) checkCACreate() {
	t := a.t
	t.Helper()
	out := a.run(0, "aws", "ca", "create", "dev")
	says(t, out, "dev is set up")
	says(t, out, "aws rolesanywhere create-trust-anchor --name nazar-dev --enabled", "docs/design/aws-design.md")
	says(t, out, "aws iam create-role --role-name dev")
	says(t, out, "[profile dev]", "docs/CLI.md")
	says(t, out, "credential_process = "+a.cli+" aws credential dev")
	says(t, out, "aws sts get-caller-identity --profile dev", "docs/CLI.md")
	pemFile, err := os.ReadFile(a.crt)
	if err != nil {
		t.Fatal(err)
	}
	says(t, out, a.crt)
	c := a.w.readConfig()
	if !strings.Contains(c, "aws:\n  dev:\n") || !strings.Contains(c, "-nazar") || !strings.Contains(c, "gate: block") ||
		strings.Contains(c, "clients") || strings.Contains(c, "path:") {
		t.Errorf("config.yaml must have an aws.dev entry with identity <user>-nazar, and no clients or apps.aws:\n%s", c)
	}
	says(t, a.run(0, "aws", "ca", "show", "dev"), string(pemFile))
}

// nazar aws list, for a person and with --json.
func (a *awsDocs) checkList() {
	t := a.t
	t.Helper()
	out := a.run(0, "aws", "list")
	says(t, out, "is not connected yet: add trustAnchorArn, profileArn and roleArn")
	says(t, out, "CA: SHA-256 ")
	var list struct {
		Kind  string `json:"kind"`
		Items []struct {
			Name  string `json:"name"`
			State string `json:"state"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(a.run(0, "--json", "aws", "list")), &list); err != nil || list.Kind != "AWSEntryList" ||
		len(list.Items) != 1 || list.Items[0].Name != "dev" || list.Items[0].State != "not-connected" {
		t.Errorf("aws list --json: %v %+v", err, list)
	}
}

// A rule edit that loosens: refused and only shown without the flag,
// written and approved at once with it.
func (a *awsDocs) checkRuleEdit() {
	t := a.t
	t.Helper()
	rule := []string{"--json", "aws", "rule", "add", "dev", "--apps", "signed:Q6L2SF6YDW:com.anthropic.claude-code", "--gate", "dialog", "--scope", "session"}
	says(t, a.run(2, rule...), "this change loosens access; nothing was changed")
	if strings.Contains(a.w.readConfig(), "com.anthropic.claude-code") {
		t.Fatal("a refused rule edit wrote config.yaml")
	}
	says(t, a.run(0, append(rule, "--allow-loosen-access")...), `"aws":"dev"`)
	says(t, a.run(0, "aws", "list"), `rule 2: apps=[signed:"Q6L2SF6YDW":"com.anthropic.claude-code"]`)
}

// credential_process, as the SDKs run it: refused by check 0 here, exit 3,
// one line on stderr, nothing on stdout.
func (a *awsDocs) checkCredentialProcess() {
	t := a.t
	t.Helper()
	process := a.cli + " aws credential dev"
	sdk := exec.Command("/bin/sh", "-c", process)
	sdk.Env = a.w.env(awsPath)
	stdout, stderr, code := testutil.RunCmd(t, sdk, 60*time.Second) // the Go SDK's timeout
	if code != 3 || stdout != "" || !strings.Contains(stderr, "nazar: peer is not the nazar CLI") {
		t.Fatalf("sh -c: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	if !a.w.auditHas("decision=blocked", "target=aws:dev", "not the nazar CLI") {
		t.Errorf("no blocked aws:dev line in nazar-testd's audit:\n%s", a.w.auditDump())
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Log("no python3: the botocore-like run is not tested")
		return
	}
	const botocore = `import shlex, subprocess, sys
p = subprocess.Popen(shlex.split(sys.argv[1]), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
out, err = p.communicate()
sys.stdout.write("%d %d %s" % (p.returncode, len(out), err.decode()))
`
	pc := exec.Command(py, "-I", "-c", botocore, process)
	pc.Env = a.w.env(awsPath)
	got, errs, code := testutil.RunCmd(t, pc, 60*time.Second)
	if code != 0 || !strings.HasPrefix(got, "3 0 nazar: peer is not the nazar CLI") {
		t.Fatalf("Popen: exit %d %q %q", code, got, errs)
	}
}

// nazar aws forget dev: the CA, its file and the entry go.
func (a *awsDocs) checkForget() {
	t := a.t
	t.Helper()
	out := a.run(0, "aws", "forget", "dev")
	says(t, out, "nazar forgot dev")
	says(t, out, "disable or delete the trust anchor")
	if _, err := os.Stat(a.crt); !os.IsNotExist(err) {
		t.Errorf("forget left %s (%v)", a.crt, err)
	}
}
