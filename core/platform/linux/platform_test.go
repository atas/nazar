//go:build linux

package linux

// Plain Linux tests of the Platform's shape: what New refuses, which
// traits it declares and that no process it describes is ever signed.
// Nothing here needs a TPM, a bus or the test image; the whole contract
// runs in the container (conformance_linuxplatform_test.go).

import (
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/fake"
	"github.com/atas/nazar/core/platform/linux/dialog"
	"github.com/atas/nazar/core/platform/linux/procfs"
)

// stubTPM is a transport that must never be spoken to: New checks its
// arguments before it opens the TPM.
type stubTPM struct{ sent atomic.Int32 }

func (s *stubTPM) Send([]byte) ([]byte, error) {
	s.sent.Add(1)
	return nil, errors.New("stub TPM")
}

func (s *stubTPM) Close() error { return nil }

func TestNewNeedsTPMAndVault(t *testing.T) {
	if p, err := New(Options{Vault: fake.NewVault()}); err == nil || p != nil {
		t.Fatalf("New without a TPM = %v, %v; want an error", p, err)
	}
	stub := &stubTPM{}
	if p, err := New(Options{TPM: stub}); err == nil || p != nil {
		t.Fatalf("New without a vault = %v, %v; want an error", p, err)
	}
	if n := stub.sent.Load(); n != 0 {
		t.Fatalf("New without a vault sent %d commands to the TPM; want none", n)
	}
}

// With no connection to logind no lock is ever seen and the lock callbacks
// never run. New refuses that before it speaks to the TPM, and says why.
func TestNewNeedsLogind(t *testing.T) {
	stub := &stubTPM{}
	p, err := New(Options{TPM: stub, Vault: fake.NewVault()})
	if err == nil || p != nil {
		t.Fatalf("New without logind = %v, %v; want an error", p, err)
	}
	if !strings.Contains(err.Error(), "logind") {
		t.Fatalf("New without logind: %q does not name logind", err)
	}
	if n := stub.sent.Load(); n != 0 {
		t.Fatalf("New without logind sent %d commands to the TPM; want none", n)
	}
}

func TestTraits(t *testing.T) {
	var p platform.Platform = &Platform{}
	if got := platform.TraitsOf(p); got != platform.LinuxTraits {
		t.Fatalf("TraitsOf(linux platform) = %+v, want LinuxTraits", got)
	}
}

// No ProcessInfo of the Linux platform is ever Signed: Linux has no code
// signatures, and Code.Team() of a process must never match a signed: or
// app: pin (only AppInfo and AppBundle carry the hash pin).
func TestNoProcessIsSigned(t *testing.T) {
	p := &Platform{procs: procfs.New()}
	st, err := procfs.ReadStat(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	self := platform.ProcessRef{PID: os.Getpid(), Generation: procfs.Generation(st.StartTicks)}
	info, err := p.Process(self)
	if err != nil {
		t.Fatalf("Process(self): %v", err)
	}
	if info.Ref != self {
		t.Fatalf("Process(self).Ref = %v, want %v", info.Ref, self)
	}
	if info.Code.Signed || info.Code.Team() != "" {
		t.Fatalf("Process(self).Code = %+v; a Linux process is never signed", info.Code)
	}
	if len(info.Code.CDHash) == 0 {
		t.Fatal("Process(self).Code.CDHash is empty; want the hash of the running image")
	}
	byPID, err := p.Process(platform.ProcessRef{PID: os.Getpid()})
	if err != nil || byPID.Ref != self {
		t.Fatalf("Process(PID-only self) = %v, %v; want %v", byPID.Ref, err, self)
	}
}

// fakeScreen is a Screen that records what it was asked.
type fakeScreen struct {
	allow    bool
	err      error
	prompts  []platform.Prompt
	warnings []platform.Warning
}

func (f *fakeScreen) Confirm(p platform.Prompt) (bool, error) {
	f.prompts = append(f.prompts, p)
	return f.allow, f.err
}

func (f *fakeScreen) ShowWarning(w platform.Warning) { f.warnings = append(f.warnings, w) }

// With a Screen the dialog gate and the warning go to it and to nothing
// else: its answer is the answer, its error stays an error, and the
// Platform's own dialog program is not run (here it would say Allow).
func TestScreenTakesTheDialogAndTheWarning(t *testing.T) {
	// /bin/true stands in for a zenity whose Allow was pressed. No window.
	yes := dialog.Dialog{Program: "/bin/true", Kind: dialog.Zenity, Env: func() []string { return []string{"DISPLAY=:99"} }}
	prompt := platform.Prompt{Title: "t", Lines: []string{"l"}, Timeout: time.Second}
	if ok, err := (&Platform{dialog: yes}).Confirm(prompt); !ok || err != nil {
		t.Fatalf("Confirm with the stand-in dialog alone = %v, %v; want true", ok, err)
	}

	deny := &fakeScreen{}
	p := &Platform{screen: deny, dialog: yes}
	if ok, err := p.Confirm(prompt); ok || err != nil {
		t.Fatalf("Confirm with a Screen that denies = %v, %v; want false", ok, err)
	}
	if len(deny.prompts) != 1 || deny.prompts[0].Title != "t" {
		t.Fatalf("the Screen was asked %+v", deny.prompts)
	}

	broken := &fakeScreen{err: errors.New("no helper")}
	p = &Platform{screen: broken, dialog: yes}
	if ok, err := p.Confirm(prompt); ok || err == nil {
		t.Fatalf("Confirm with a Screen that fails = %v, %v; want an error", ok, err)
	}

	allow := &fakeScreen{allow: true}
	p = &Platform{screen: allow}
	if ok, err := p.Confirm(prompt); !ok || err != nil {
		t.Fatalf("Confirm with a Screen that allows = %v, %v; want true", ok, err)
	}
	p.ShowWarning(platform.Warning{ID: "w", Title: "blocked"})
	if len(allow.warnings) != 1 || allow.warnings[0].ID != "w" {
		t.Fatalf("the Screen was shown %+v", allow.warnings)
	}
}

// Without a Screen the dialog gate is the Platform's own dialog, and with
// neither it fails closed.
func TestNoScreenIsTheDialog(t *testing.T) {
	p := &Platform{dialog: dialog.Dialog{Env: func() []string { return nil }}}
	if ok, err := p.Confirm(platform.Prompt{Title: "t", Timeout: time.Second}); ok || err == nil {
		t.Fatalf("Confirm with no Screen and no dialog = %v, %v; want an error", ok, err)
	}
}
