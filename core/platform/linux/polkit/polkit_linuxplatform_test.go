//go:build linux && linuxplatform

// The login gate against the container's own polkitd (test/linux): a test
// polkit agent registered for this process answers the prompt from the
// answers queue, the way a person would, with the test user's password
// through PAM. Nothing here reaches the host's polkit, buses or TPM.
package polkit_test

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/linux/polkit"
	"github.com/atas/nazar/core/platform/linux/procfs"
	"github.com/atas/nazar/internal/linuxtest/answers"
	"github.com/atas/nazar/internal/linuxtest/container"
	"github.com/atas/nazar/internal/linuxtest/dbustest"
	"github.com/atas/nazar/internal/linuxtest/polkitagent"
	"github.com/atas/nazar/internal/testutil"
)

func TestMain(m *testing.M) { os.Exit(container.Require(m)) }

// subjectOf is the live process pid as polkit identifies it, named as uid's.
func subjectOf(t *testing.T, pid, uid int) polkit.Subject {
	t.Helper()
	st, err := procfs.ReadStat(pid)
	if err != nil {
		t.Fatalf("stat of pid %d: %v", pid, err)
	}
	return polkit.ProcessSubject(pid, st.StartTicks, uid)
}

// gate is an Authority for this process with the test agent answering
// for it from q.
func gate(t *testing.T) (*polkit.Authority, *polkitagent.Agent, *answers.Queue) {
	t.Helper()
	conn := dbustest.SystemBus(t)
	subject := subjectOf(t, os.Getpid(), os.Getuid())
	q := answers.NewQueue(t)
	agent := polkitagent.Register(t, conn, subject, container.TestUser, container.TestPassword, q)
	auth := polkit.New(conn, os.Getuid(), func() (polkit.Subject, error) { return subject, nil })
	return auth, agent, q
}

func prompt(timeout time.Duration) platform.Prompt {
	return platform.Prompt{
		Title:   `iTerm2 wants to use key "github"`,
		Lines:   []string{"git push origin main", "app: iTerm2 (com.googlecode.iterm2)"},
		Timeout: timeout,
	}
}

func TestAllowed(t *testing.T) {
	auth, _, q := gate(t)
	q.Push(true)
	if err := auth.Check(prompt(30 * time.Second)); err != nil {
		t.Fatalf("Check = %v, want nil", err)
	}
}

func TestCancelled(t *testing.T) {
	auth, _, q := gate(t)
	q.Push(false)
	err := auth.Check(prompt(30 * time.Second))
	if !errors.Is(err, platform.ErrDenied) {
		t.Fatalf("Check = %v, want ErrDenied", err)
	}
}

func TestTimesOut(t *testing.T) {
	auth, agent, _ := gate(t)
	start := time.Now()
	err := auth.Check(prompt(2 * time.Second))
	took := time.Since(start)
	if !errors.Is(err, platform.ErrDenied) {
		t.Fatalf("Check = %v, want ErrDenied", err)
	}
	if took > 3*time.Second {
		t.Fatalf("Check took %v, want under 3 s", took)
	}
	if took < 2*time.Second {
		t.Fatalf("Check returned after %v, before its 2 s timeout", took)
	}
	// polkit answers the cancelled check and tells the agent to close its
	// prompt on two separate paths, so the agent may see the
	// CancelAuthentication a moment after Check has returned.
	testutil.Poll(time.Second, 10*time.Millisecond, func() bool { return agent.Cancelled() == 1 })
	if n := agent.Cancelled(); n != 1 {
		t.Fatalf("the agent saw %d CancelAuthentication calls, want 1", n)
	}
}

// auth_self keeps nothing: the second check asks again.
func TestEveryCheckPrompts(t *testing.T) {
	auth, agent, q := gate(t)
	q.Push(true)
	q.Push(true)
	for i := 0; i < 2; i++ {
		if err := auth.Check(prompt(30 * time.Second)); err != nil {
			t.Fatalf("Check %d = %v, want nil", i+1, err)
		}
	}
	if n := len(agent.Messages()); n != 2 {
		t.Fatalf("the agent was asked %d times, want 2: %q", n, agent.Messages())
	}
}

// The prompt polkit hands the agent is the request itself: polkit expands
// $(nazar.prompt) in the action's message from the details Check passes.
func TestPromptShowsTheRequest(t *testing.T) {
	auth, agent, q := gate(t)
	q.Push(true)
	p := prompt(30 * time.Second)
	if err := auth.Check(p); err != nil {
		t.Fatalf("Check = %v, want nil", err)
	}
	msgs := agent.Messages()
	if len(msgs) != 1 {
		t.Fatalf("the agent was asked %d times, want 1", len(msgs))
	}
	if !strings.Contains(msgs[0], p.Title) {
		t.Errorf("message %q does not contain the title %q", msgs[0], p.Title)
	}
	if !strings.Contains(msgs[0], p.Lines[0]) {
		t.Errorf("message %q does not contain the first line %q", msgs[0], p.Lines[0])
	}
}

// A subject with no agent (a child of ours; the agent is registered for
// this process only) is an error, not an approval, and does not hang.
func TestNoAgentIsAnError(t *testing.T) {
	conn := dbustest.SystemBus(t)
	child := testutil.StartKilled(t, exec.Command("sleep", "60"))
	subject := subjectOf(t, child.Process.Pid, os.Getuid())
	start := time.Now()
	wantFailsClosed(t, checkWith(conn, subject), "no polkit authentication agent")
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("Check took %v with no agent, want a quick error", took)
	}
}

// The real polkitd approves a root subject with no agent and no answer,
// which is why Check does not ask it.
func TestRootSubjectIsRefused(t *testing.T) {
	wantFailsClosed(t, checkWith(dbustest.SystemBus(t), subjectOf(t, 1, 0)), "root subject")
}

// A process subject that names this user but is really root's process is
// not approved: the uid passes Check's guard, and polkitd must not take it.
func TestSubjectLyingAboutItsUIDIsNotApproved(t *testing.T) {
	err := checkWith(dbustest.SystemBus(t), subjectOf(t, 1, os.Getuid()))
	if err == nil {
		t.Fatal("Check = nil for pid 1 named as this user, want a refusal")
	}
	t.Logf("polkitd: %v", err)
}

// A subject that cannot be determined fails closed before polkit is asked.
func TestSubjectErrorFailsClosed(t *testing.T) {
	conn := dbustest.SystemBus(t)
	boom := errors.New("no session")
	auth := polkit.New(conn, os.Getuid(), func() (polkit.Subject, error) { return polkit.Subject{}, boom })
	err := auth.Check(prompt(5 * time.Second))
	if !errors.Is(err, boom) || !errors.Is(err, platform.ErrNotShown) {
		t.Fatalf("Check = %v, want the subject's error, as one with nothing shown", err)
	}
}
