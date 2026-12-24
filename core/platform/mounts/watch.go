//go:build darwin || linux

package mounts

import (
	"sync"

	"golang.org/x/sys/unix"
)

// watchFD is WatchMounts over the descriptor fd, which it owns: changed
// asks poll until it has seen a change, and then stays true; stop closes
// fd, after which changed reports a change (fail closed). poll looks once,
// without waiting: seen says a change was reported, and again that the
// look must be repeated (it was interrupted, or more may be waiting).
func watchFD(fd int, poll func() (seen, again bool)) (changed func() bool, stop func()) {
	var mu sync.Mutex
	seen, closed := false, false
	changed = func() bool {
		mu.Lock()
		defer mu.Unlock()
		for again := true; again && !seen && !closed; {
			seen, again = poll()
		}
		return seen || closed
	}
	stop = func() {
		mu.Lock()
		defer mu.Unlock()
		if !closed {
			closed = true
			unix.Close(fd)
		}
	}
	return changed, stop
}
