// Package cfake is a NazarCallbacks table implemented in C and Go over any
// platform.Platform, platform.Vault and audit.Sink (in tests: the fake). It
// lets the whole conformance suite, and the ownership rules of the C ABI,
// run through cbridge with `go test`, without Swift. Every buffer it hands
// out is recorded; Live and BadFrees prove each one came back exactly once.
// Test-only: no shipped binary imports it.
package cfake

/*
#cgo CFLAGS: -I${SRCDIR}/../../../macos/Sources/CNazarBridge/include
#include <stdlib.h>
#include "nazar_bridge.h"
extern NazarCallbacks *cfake_table(void);
extern NazarCallbacks *cfake_bad_table(int wrong_version);
extern NazarCallbacks *cfake_noexec_table(int partial);
*/
import "C"

import (
	"encoding/json"
	"errors"
	"sync"
	"time"
	"unsafe"

	"github.com/atas/nazar/bridge/cbridge"
	"github.com/atas/nazar/bridge/cbridge/internal/wire"
	"github.com/atas/nazar/core/audit"
	"github.com/atas/nazar/core/platform"
)

var state struct {
	mu     sync.Mutex
	p      platform.Platform
	v      platform.Vault
	s      audit.Sink
	live   map[uintptr]bool
	allocs int
	bad    int
	// Corrupt, when set, makes the next output buffer of op (e.g. "process")
	// the given bytes instead of the real answer (tests of Go's decoding).
	corrupt map[string][]byte
	// cancels holds the exec watches' cancels by token.
	cancels map[uint64]func()
}

// Install routes the table to p, v and s and returns the table (a
// *NazarCallbacks for cbridge.New). It resets the allocation counters.
func Install(p platform.Platform, v platform.Vault, s audit.Sink) unsafe.Pointer {
	state.mu.Lock()
	state.p, state.v, state.s = p, v, s
	state.live = map[uintptr]bool{}
	state.allocs, state.bad = 0, 0
	state.corrupt = map[string][]byte{}
	state.cancels = map[uint64]func(){}
	state.mu.Unlock()
	return unsafe.Pointer(C.cfake_table())
}

// Corrupt makes the next successful answer of op carry raw instead.
func Corrupt(op string, raw []byte) {
	state.mu.Lock()
	state.corrupt[op] = raw
	state.mu.Unlock()
}

// Live is the number of buffers handed out and not yet freed.
func Live() int { state.mu.Lock(); defer state.mu.Unlock(); return len(state.live) }

// Allocations is the number of buffers handed out since Install.
func Allocations() int { state.mu.Lock(); defer state.mu.Unlock(); return state.allocs }

// BadFrees counts free_buf calls with a pointer that was not live.
func BadFrees() int { state.mu.Lock(); defer state.mu.Unlock(); return state.bad }

func cur() (platform.Platform, platform.Vault, audit.Sink) {
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.p, state.v, state.s
}

// takeCorrupt returns and forgets the bytes Corrupt set for op.
func takeCorrupt(op string) ([]byte, bool) {
	state.mu.Lock()
	defer state.mu.Unlock()
	raw, ok := state.corrupt[op]
	delete(state.corrupt, op)
	return raw, ok
}

func put(op string, buf *C.NzBuf, b []byte) {
	if raw, ok := takeCorrupt(op); ok {
		b = raw
	}
	state.mu.Lock()
	n := len(b)
	if n == 0 {
		n = 1
	}
	p := C.malloc(C.size_t(n))
	if len(b) > 0 {
		copy(unsafe.Slice((*byte)(p), len(b)), b)
	}
	state.live[uintptr(p)] = true
	state.allocs++
	state.mu.Unlock()
	buf.ptr = (*C.uint8_t)(p)
	buf.len = C.size_t(len(b))
}

// answer is a callback's return for one platform call that gives bytes:
// err's status, or b in out and NZ_OK.
func answer(op string, out *C.NzBuf, b []byte, err error) C.int32_t {
	if err != nil {
		return status(err)
	}
	put(op, out, b)
	return C.NZ_OK
}

// answerJSON is answer with v's JSON.
func answerJSON(op string, out *C.NzBuf, v any, err error) C.int32_t {
	js, _ := json.Marshal(v)
	return answer(op, out, js, err)
}

func clear(bs ...*C.NzBuf) {
	for _, b := range bs {
		if b != nil {
			b.ptr, b.len = nil, 0
		}
	}
}

func bytesOf(p *C.uint8_t, n C.size_t) []byte {
	if p == nil || n == 0 {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(p), C.int(n))
}

func status(err error) C.int32_t {
	switch {
	case err == nil:
		return C.NZ_OK
	case errors.Is(err, platform.ErrNotFound):
		return C.NZ_NOT_FOUND
	case errors.Is(err, platform.ErrNoProcess):
		return C.NZ_NO_PROCESS
	case errors.Is(err, platform.ErrDenied):
		return C.NZ_DENIED
	case errors.Is(err, platform.ErrAuthRequired):
		return C.NZ_AUTH_REQUIRED
	case errors.Is(err, platform.ErrAmbiguous):
		return C.NZ_AMBIGUOUS
	case errors.Is(err, platform.ErrUnreadable):
		return C.NZ_UNREADABLE
	case errors.Is(err, platform.ErrLocked):
		return C.NZ_LOCKED
	}
	return C.NZ_ERR
}

//export cfakeCreateKey
func cfakeCreateKey(purpose, auth, access C.int32_t, h, pub *C.NzBuf) C.int32_t {
	clear(h, pub)
	p, _, _ := cur()
	handle, pk, err := p.CreateKey(platform.Purpose(purpose), platform.AuthPolicy(auth), platform.Access(access))
	if err != nil {
		return status(err)
	}
	put("create_key", h, handle)
	put("create_key.pub", pub, pk)
	return C.NZ_OK
}

//export cfakeSign
func cfakeSign(hp *C.uint8_t, hn C.size_t, dp *C.uint8_t, dn C.size_t, ref C.uint64_t, out *C.NzBuf) C.int32_t {
	clear(out)
	p, _, _ := cur()
	sig, err := p.Sign(bytesOf(hp, hn), bytesOf(dp, dn), platform.ApprovalRef(ref))
	return answer("sign", out, sig, err)
}

//export cfakeKeyAgreement
func cfakeKeyAgreement(hp *C.uint8_t, hn C.size_t, pp *C.uint8_t, pn C.size_t, ref C.uint64_t, out *C.NzBuf) C.int32_t {
	clear(out)
	p, _, _ := cur()
	sec, err := p.KeyAgreement(bytesOf(hp, hn), bytesOf(pp, pn), platform.ApprovalRef(ref))
	return answer("key_agreement", out, sec, err)
}

//export cfakeDeleteKey
func cfakeDeleteKey(hp *C.uint8_t, hn C.size_t) C.int32_t {
	p, _, _ := cur()
	return status(p.DeleteKey(bytesOf(hp, hn)))
}

func prompt(jp *C.uint8_t, jn C.size_t) (platform.Prompt, bool) {
	var w wire.Prompt
	if json.Unmarshal(bytesOf(jp, jn), &w) != nil || w.Lines == nil {
		return platform.Prompt{}, false // Swift's decoder needs every field, lines included
	}
	return w.Platform(), true
}

//export cfakeAuthenticate
func cfakeAuthenticate(policy C.int32_t, jp *C.uint8_t, jn C.size_t, ref *C.uint64_t) C.int32_t {
	*ref = 0
	pr, ok := prompt(jp, jn)
	if !ok {
		return C.NZ_INVALID
	}
	p, _, _ := cur()
	r, err := p.Authenticate(platform.AuthPolicy(policy), pr)
	if err != nil {
		return status(err)
	}
	*ref = C.uint64_t(r)
	return C.NZ_OK
}

//export cfakeConfirm
func cfakeConfirm(jp *C.uint8_t, jn C.size_t, allowed *C.int32_t) C.int32_t {
	*allowed = 0
	pr, ok := prompt(jp, jn)
	if !ok {
		return C.NZ_INVALID
	}
	p, _, _ := cur()
	yes, err := p.Confirm(pr)
	var how platform.DialogDenied
	switch {
	case !yes && errors.As(err, &how):
		// How it was denied (nazar_bridge.h): only 2 to 5 cross; a way
		// outside them (1 would read as Allow) is written as 0, a plain
		// denial. The value is 0 already.
		if how.How >= platform.DialogDenyButton && how.How <= platform.DialogClosed {
			*allowed = C.int32_t(how.How)
		}
		return C.NZ_OK
	case err != nil:
		return status(err)
	case yes:
		*allowed = 1
	}
	return C.NZ_OK
}

//export cfakeReleaseApproval
func cfakeReleaseApproval(ref C.uint64_t) {
	p, _, _ := cur()
	p.ReleaseApproval(platform.ApprovalRef(ref))
}

//export cfakePeerOf
func cfakePeerOf(fd C.int32_t, pid *C.int64_t, gen *C.uint64_t) C.int32_t {
	*pid, *gen = 0, 0
	p, _, _ := cur()
	r, err := p.PeerOf(int(fd))
	if err != nil {
		return status(err)
	}
	*pid, *gen = C.int64_t(r.PID), C.uint64_t(r.Generation)
	return C.NZ_OK
}

//export cfakeProcess
func cfakeProcess(pid C.int64_t, gen C.uint64_t, out *C.NzBuf) C.int32_t {
	clear(out)
	p, _, _ := cur()
	info, err := p.Process(platform.ProcessRef{PID: int(pid), Generation: uint64(gen)})
	return answer("process", out, wireOf(info), err)
}

// wireOf is the process record's JSON, as Swift's ProcessRecord encodes.
func wireOf(info platform.ProcessInfo) []byte {
	js, _ := json.Marshal(wire.ProcessOf(info))
	return js
}

//export cfakeAppFor
func cfakeAppFor(jp *C.uint8_t, jn C.size_t, out *C.NzBuf) C.int32_t {
	clear(out)
	var ws []wire.Process
	if json.Unmarshal(bytesOf(jp, jn), &ws) != nil {
		return C.NZ_INVALID
	}
	chain := make([]platform.ProcessInfo, len(ws))
	for i, w := range ws {
		chain[i] = w.Info()
	}
	p, _, _ := cur()
	app, ok := p.AppFor(chain)
	if !ok {
		return C.NZ_NOT_FOUND
	}
	return answerJSON("app_for", out, wire.AppOf(app), nil)
}

//export cfakeApps
func cfakeApps(out *C.NzBuf) C.int32_t {
	clear(out)
	p, _, _ := cur()
	apps := p.Apps()
	ws := make([]wire.App, 0, len(apps))
	for _, a := range apps {
		ws = append(ws, wire.AppOf(a))
	}
	return answerJSON("apps", out, ws, nil)
}

//export cfakeCodeHash
func cfakeCodeHash(pp *C.uint8_t, pn C.size_t, out *C.NzBuf) C.int32_t {
	clear(out)
	p, _, _ := cur()
	h, err := p.CodeHash(string(bytesOf(pp, pn)))
	return answer("code_hash", out, h, err)
}

//export cfakeResponsibleFor
func cfakeResponsibleFor(pid C.int64_t, gen C.uint64_t, r *C.int64_t) C.int32_t {
	*r = 0
	p, _, _ := cur()
	ref, ok := p.ResponsibleFor(platform.ProcessRef{PID: int(pid), Generation: uint64(gen)})
	if !ok {
		return C.NZ_NOT_FOUND
	}
	*r = C.int64_t(ref.PID)
	return C.NZ_OK
}

//export cfakeInstalledApp
func cfakeInstalledApp(bp *C.uint8_t, bn C.size_t, out *C.NzBuf) C.int32_t {
	clear(out)
	p, _, _ := cur()
	b, err := p.InstalledApp(string(bytesOf(bp, bn)))
	return answerJSON("installed_app", out, wire.BundleOf(b), err)
}

//export cfakeWatchExit
func cfakeWatchExit(pid C.int64_t, gen C.uint64_t, token C.uint64_t) {
	p, _, _ := cur()
	t := uint64(token)
	p.OnProcessExit(platform.ProcessRef{PID: int(pid), Generation: uint64(gen)}, func() { cbridge.ProcessExited(t) })
}

//export cfakeWatchScreenLock
func cfakeWatchScreenLock(token C.uint64_t) {
	p, _, _ := cur()
	t := uint64(token)
	p.OnScreenLock(func() { cbridge.ScreenLocked(t) })
}

//export cfakeShowWarning
func cfakeShowWarning(jp *C.uint8_t, jn C.size_t) {
	var w wire.Warning
	if json.Unmarshal(bytesOf(jp, jn), &w) != nil {
		return
	}
	p, _, _ := cur()
	p.ShowWarning(w.Platform())
}

// The exec callbacks: through the platform's platform.Exec (NZ_ERR
// when it has none). Each exec reaches Go as Swift's would: the record's
// JSON through cbridge.ProcessExecd (Corrupt("exec", …) replaces one).

//export cfakeWatchExec
func cfakeWatchExec(pid C.int64_t, gen C.uint64_t, token C.uint64_t) C.int32_t {
	p, _, _ := cur()
	x, ok := p.(platform.Exec)
	if !ok {
		return C.NZ_ERR
	}
	t := uint64(token)
	cancel, err := x.OnProcessExec(platform.ProcessRef{PID: int(pid), Generation: uint64(gen)}, func(info platform.ProcessInfo) {
		js := wireOf(info)
		if raw, ok := takeCorrupt("exec"); ok {
			js = raw
		}
		cbridge.ProcessExecd(t, js)
	})
	if err != nil {
		return status(err)
	}
	state.mu.Lock()
	state.cancels[t] = cancel
	state.mu.Unlock()
	return C.NZ_OK
}

//export cfakeCancelExec
func cfakeCancelExec(token C.uint64_t) {
	state.mu.Lock()
	cancel := state.cancels[uint64(token)]
	delete(state.cancels, uint64(token))
	state.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

//export cfakeEnvironment
func cfakeEnvironment(pid C.int64_t, gen C.uint64_t, out *C.NzBuf) C.int32_t {
	clear(out)
	p, _, _ := cur()
	x, ok := p.(platform.Exec)
	if !ok || out == nil {
		return C.NZ_ERR
	}
	env, err := x.Environment(platform.ProcessRef{PID: int(pid), Generation: uint64(gen)})
	return answerJSON("environment", out, env, err)
}

//export cfakeVaultGet
func cfakeVaultGet(np *C.uint8_t, nn C.size_t, out *C.NzBuf) C.int32_t {
	clear(out)
	_, v, _ := cur()
	val, err := v.Get(string(bytesOf(np, nn)))
	return answer("vault_get", out, val, err)
}

//export cfakeVaultPut
func cfakeVaultPut(np *C.uint8_t, nn C.size_t, vp *C.uint8_t, vn C.size_t) C.int32_t {
	_, v, _ := cur()
	return status(v.Put(string(bytesOf(np, nn)), bytesOf(vp, vn)))
}

//export cfakeVaultDelete
func cfakeVaultDelete(np *C.uint8_t, nn C.size_t) C.int32_t {
	_, v, _ := cur()
	return status(v.Delete(string(bytesOf(np, nn))))
}

//export cfakeVaultList
func cfakeVaultList(pp *C.uint8_t, pn C.size_t, out *C.NzBuf) C.int32_t {
	clear(out)
	_, v, _ := cur()
	names, err := v.List(string(bytesOf(pp, pn)))
	if names == nil {
		names = []string{}
	}
	return answerJSON("vault_list", out, names, err)
}

//export cfakeWriteAudit
func cfakeWriteAudit(nanos C.int64_t, lp *C.uint8_t, ln C.size_t) C.int32_t {
	_, _, s := cur()
	return status(s.WriteAudit(time.Unix(0, int64(nanos)), string(bytesOf(lp, ln))))
}

//export cfakeFreeBuf
func cfakeFreeBuf(p *C.uint8_t) {
	if p == nil {
		return
	}
	state.mu.Lock()
	ok := state.live[uintptr(unsafe.Pointer(p))]
	if ok {
		delete(state.live, uintptr(unsafe.Pointer(p)))
	} else {
		state.bad++
	}
	state.mu.Unlock()
	if ok {
		C.free(unsafe.Pointer(p))
	}
}

// BadTable returns a copy of the table with the wrong ABI version
// (wrongVersion) or with one NULL function, and the function that frees it.
func BadTable(wrongVersion bool) (unsafe.Pointer, func()) {
	return owned(C.cfake_bad_table(flag(wrongVersion)))
}

// NoExecTable returns a copy of the table without the exec callbacks
// (partial: only environment missing), and the function that frees it.
func NoExecTable(partial bool) (unsafe.Pointer, func()) {
	return owned(C.cfake_noexec_table(flag(partial)))
}

func flag(on bool) C.int {
	if on {
		return 1
	}
	return 0
}

// owned is a table C allocated, with the function that frees it.
func owned(p *C.NazarCallbacks) (unsafe.Pointer, func()) {
	return unsafe.Pointer(p), func() { C.free(unsafe.Pointer(p)) }
}
