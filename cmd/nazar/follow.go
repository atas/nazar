package main

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// commandContext is a command's context: it ends on SIGINT or SIGTERM and,
// for a --follow stream, also once the process that started the CLI exits
// (Nazar UI.app quit or was killed), so a stream with nothing to print never
// outlives its reader under launchd. The command then exits 0, printing
// nothing more. A stream started with launchd as its parent already (a
// shell that exec'd it) runs as before. Writing to a stdout whose reader is
// gone ends the CLI too (SIGPIPE), but only once there is a line to write.
func commandContext(follow bool) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	if !follow {
		return ctx, stop
	}
	ctx, cancel := context.WithCancel(ctx)
	watchParent(ctx, cancel)
	return ctx, func() { cancel(); stop() }
}

// onSignal calls act on the first signal on sigs, unless the returned stop
// ran before it: a stop that came first wins.
func onSignal(sigs <-chan os.Signal, act func()) (stop func()) {
	done := make(chan struct{})
	var once sync.Once
	go func() {
		select {
		case <-sigs:
			select {
			case <-done: // stopped first
				return
			default:
			}
			act()
		case <-done:
		}
	}()
	return func() { once.Do(func() { close(done) }) }
}

// onSignals is onSignal for the signals which, asked for here and given
// back by stop.
func onSignals(act func(), which ...os.Signal) (stop func()) {
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, which...)
	end := onSignal(sigs, act)
	return func() { signal.Stop(sigs); end() }
}
