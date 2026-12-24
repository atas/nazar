package fake

import "github.com/atas/nazar/core/platform"

// stdoutPipe is a scripted fd 1: the write end of a pipe.
type stdoutPipe struct {
	reader platform.ProcessRef // who holds the read end
	// via: the shell between the writer and its reader that holds the
	// write end on its fd 1 too (platform.StdoutThrough); zero for none.
	via platform.ProcessRef
	// foreign: another process holds the read end too, or a copy of the
	// write end, or the reader inherited the read end.
	foreign bool
}

// SetStdout scripts fd 1 of the live process writer (platform.Pipes): the
// write end of a pipe whose read end reader holds; the zero reader makes
// it no pipe anyone reads (a file, a terminal, a socket, closed), which
// is also what an unscripted process has. Proc.StdoutToParent scripts the
// same at Launch, with the parent as reader, as client-go runs an exec
// plugin. An unknown writer is a test bug and panics.
func (f *Fake) SetStdout(writer, reader platform.ProcessRef) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.procs[writer]; !ok {
		panic("fake: SetStdout of an unknown process")
	}
	if reader.IsZero() {
		delete(f.stdout, writer)
		return
	}
	f.stdout[writer] = stdoutPipe{reader: reader}
}

// SetStdoutThrough scripts that writer's fd 1 is the write end of a pipe
// whose read end reader holds, and that via, between them, holds the same
// write end on its fd 1 (the shell dash stays as when it runs `sh -c`;
// platform.StdoutThrough). StdoutReadBy is then false, as a co-writer
// makes it, and StdoutReadByThrough with that via is true. An unknown
// process is a test bug and panics.
func (f *Fake) SetStdoutThrough(writer, via, reader platform.ProcessRef) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range []platform.ProcessRef{writer, via, reader} {
		if _, ok := f.procs[p]; !ok {
			panic("fake: SetStdoutThrough of an unknown process")
		}
	}
	f.stdout[writer] = stdoutPipe{reader: reader, via: via}
}

// SetStdoutForeign scripts that writer's fd 1 pipe is not the writer's and
// its reader's alone: another process holds a copy of the read end (a
// launcher that kept the pipe it gave kubectl) or of the write end (a
// co-writer, such as a background job a wrapper left), or the reader
// inherited the read end (kubectl's stdin, from a launcher that closed its
// own copy).
// StdoutReadBy is then false. SetStdout clears it. An unknown writer is a
// test bug and panics.
func (f *Fake) SetStdoutForeign(writer platform.ProcessRef) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.procs[writer]; !ok {
		panic("fake: SetStdoutForeign of an unknown process")
	}
	p := f.stdout[writer]
	p.foreign = true
	f.stdout[writer] = p
}

// StdoutReadBy answers from StdoutFunc when set, else from what SetStdout
// and Launch scripted: true only when both full refs are live and writer's
// fd 1 was piped to a read end reader opened itself and holds alone, with
// no shell between them holding the write end too; ErrNoProcess for a ref
// that is not live.
func (f *Fake) StdoutReadBy(writer, reader platform.ProcessRef) (bool, error) {
	return f.readBy(writer, reader)
}

// StdoutReadByThrough (platform.StdoutThrough) answers from StdoutFunc
// when set (called with writer and reader), else true only when all three
// full refs are live and SetStdoutThrough scripted exactly this via and
// reader for writer; ErrNoProcess for a ref that is not live.
func (f *Fake) StdoutReadByThrough(writer, via, reader platform.ProcessRef) (bool, error) {
	return f.readBy(writer, reader, via)
}

// readBy is both answers: with no via, the pipe must have none.
func (f *Fake) readBy(writer, reader platform.ProcessRef, via ...platform.ProcessRef) (bool, error) {
	f.mu.Lock()
	fn := f.StdoutFunc
	live := true
	for _, ref := range append([]platform.ProcessRef{writer, reader}, via...) {
		if _, ok := f.procs[ref]; !ok || ref.IsPIDOnly() {
			live = false
		}
	}
	p := f.stdout[writer]
	f.mu.Unlock()
	if fn != nil {
		return fn(writer, reader)
	}
	if !live {
		return false, platform.ErrNoProcess
	}
	want := stdoutPipe{reader: reader}
	if len(via) > 0 {
		want.via = via[0]
	}
	return p == want, nil
}

var (
	_ platform.Pipes         = (*Fake)(nil)
	_ platform.StdoutThrough = (*Fake)(nil)
)
