package testd

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// WriterSink writes "<RFC3339 UTC> <line>\n" to W (the test daemon's audit
// file). Writes are serialised so concurrent events never interleave.
type WriterSink struct {
	mu sync.Mutex
	W  io.Writer
}

// WriteAudit implements Sink.
func (w *WriterSink) WriteAudit(t time.Time, line string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := fmt.Fprintf(w.W, "%s %s\n", t.UTC().Format(time.RFC3339), line)
	return err
}
