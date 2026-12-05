package control

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atas/nazar/core/caller"
	"github.com/atas/nazar/core/platform"
)

// Design 15.6: config.read and config.write exist for an agent whose
// config file the user can't write. Only a server set up for them
// (ConfigCommands) checks their peer or takes their larger request.

func TestConfigFileConstants(t *testing.T) {
	for got, want := range map[string]string{CmdConfigRead: "config.read", CmdConfigWrite: "config.write", KindConfigFile: "ConfigFile", ConfigFileMissing: "missing"} {
		if got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	for _, c := range []string{CmdConfigRead, CmdConfigWrite} {
		if !ConfigFileCommand(c) || ValueCommand(c) {
			t.Errorf("%s: a config file command, not a value command", c)
		}
	}
	for _, c := range []string{CmdConfigEdit, CmdConfigCheck, CmdConfigApply, "", "config.read "} {
		if ConfigFileCommand(c) {
			t.Errorf("%q is not a config file command", c)
		}
	}
	if MaxConfigFileSize != 1<<20 || MaxConfigWriteRequestSize < MaxConfigFileSize*4/3 {
		t.Errorf("sizes %d %d", MaxConfigFileSize, MaxConfigWriteRequestSize)
	}
}

func TestConfigCommandsAreCheckedOnlyWhenServed(t *testing.T) {
	cliRef := platform.ProcessRef{PID: 4201, Generation: 7}
	for _, served := range []bool{false, true} {
		var verdict error
		var checks atomic.Int32
		seen := make(chan bool, 1)
		h := &stubHandler{fn: func(ctx context.Context, req Request, out Emitter) {
			seen <- PeerIsNazarCLI(ctx)
			_ = out.Emit(NewProblem(CodeError, "done"))
		}}
		ts := serveWith(t, h, func(s *Server) {
			s.ConfigCommands = served
			s.VerifyCLI = func(fd int) (platform.ProcessRef, error) {
				checks.Add(1)
				return cliRef, verdict
			}
		})
		ts.chain = &caller.Chain{Procs: []platform.ProcessInfo{{Ref: cliRef}}}
		ask := func(cmd string) bool {
			t.Helper()
			_ = client(ts.path).Do(context.Background(), NewRequest(cmd, nil), ignore)
			select {
			case v := <-seen:
				return v
			case <-time.After(3 * time.Second):
				t.Fatal("handler not called")
			}
			return false
		}
		for _, cmd := range []string{CmdConfigRead, CmdConfigWrite} {
			checks.Store(0)
			verdict = nil
			if got := ask(cmd); got != served || checks.Load() != map[bool]int32{false: 0, true: 1}[served] {
				t.Errorf("served=%v %s from the CLI: is CLI %v, checks %d", served, cmd, got, checks.Load())
			}
			verdict = errors.New("peer is not the nazar CLI")
			if ask(cmd) {
				t.Errorf("served=%v %s: a peer the check refused counts as the CLI", served, cmd)
			}
		}
	}
}

func TestConfigWriteMayBeLargerOnlyWhenServed(t *testing.T) {
	h := &stubHandler{got: make(chan Request, 1), fn: func(_ context.Context, _ Request, out Emitter) {
		out.Emit(RevokeResult{TypeMeta: Meta(KindRevokeResult)})
	}}
	var res RevokeResult
	big := strings.Repeat("A", (MaxConfigFileSize+2)/3*4)
	call := func(path, cmd, arg string) *Problem {
		return AsProblem(client(path).Call(context.Background(), NewRequest(cmd, map[string]string{"data": arg, "base": ConfigFileMissing}), KindRevokeResult, &res))
	}

	on := serveWith(t, h, func(s *Server) { s.ConfigCommands = true })
	if p := call(on.path, CmdConfigWrite, big); p != nil {
		t.Fatalf("a config.write of the largest file must be accepted: %v", p)
	}
	if req := <-h.got; req.Args["data"] != big {
		t.Fatal("argument mangled")
	}
	if p := call(on.path, CmdConfigWrite, big+strings.Repeat("A", 8192)); p == nil || p.Code != CodeUsage || !strings.Contains(p.Message, "too large") {
		t.Fatalf("a larger config.write must be refused: %v", p)
	}
	// The larger line is config.write's alone.
	if p := call(on.path, CmdConfigRead, strings.Repeat("A", 65*1024)); p == nil || !strings.Contains(p.Message, "too large (max 65536 bytes)") {
		t.Fatalf("a 65 KiB config.read must be refused: %v", p)
	}
	if p := call(on.path, CmdSecretRun, strings.Repeat("A", 129*1024)); p == nil || !strings.Contains(p.Message, "too large (max 131072 bytes)") {
		t.Fatalf("a 129 KiB secret.run must be refused: %v", p)
	}
	if p := call(on.path, CmdSecretRun, strings.Repeat("A", 100*1024)); p != nil {
		t.Fatalf("a 100 KiB secret.run must be accepted: %v", p)
	}
	<-h.got

	off := serve(t, h)
	if p := call(off.path, CmdConfigWrite, strings.Repeat("A", 65*1024)); p == nil || !strings.Contains(p.Message, "too large (max 65536 bytes)") {
		t.Fatalf("without ConfigCommands a 65 KiB config.write must be refused: %v", p)
	}
	if p := call(off.path, CmdConfigWrite, strings.Repeat("A", 129*1024)); p == nil || !strings.Contains(p.Message, "too large (max 131072 bytes)") {
		t.Fatalf("without ConfigCommands a 129 KiB config.write must be refused: %v", p)
	}
}
