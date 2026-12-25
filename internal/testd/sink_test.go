package testd

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atas/nazar/core/audit"
)

// Compile-time: WriterSink is an audit sink.
var _ audit.Sink = (*WriterSink)(nil)

func TestWriterSinkFormat(t *testing.T) {
	var sb strings.Builder
	(&WriterSink{W: &sb}).WriteAudit(time.Date(2026, 10, 4, 0, 2, 3, 0, time.UTC), "decision=x")
	if sb.String() != "2026-10-04T00:02:03Z decision=x\n" {
		t.Fatalf("writer sink %q", sb.String())
	}
}

func TestWriterSinkUsesUTC(t *testing.T) {
	var sb strings.Builder
	at := time.Date(2026, 10, 3, 17, 2, 3, 0, time.FixedZone("MST", -7*3600))
	if err := (&WriterSink{W: &sb}).WriteAudit(at, "decision=x"); err != nil {
		t.Fatal(err)
	}
	if sb.String() != "2026-10-04T00:02:03Z decision=x\n" {
		t.Fatalf("writer sink %q", sb.String())
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriterSinkReportsWriteError(t *testing.T) {
	if err := (&WriterSink{W: errWriter{}}).WriteAudit(time.Now(), "decision=x"); err == nil {
		t.Fatal("write error swallowed")
	}
	var got error
	audit.NewLogger(&WriterSink{W: errWriter{}}, audit.Formatter{}, func(err error) { got = err }).Log(audit.Event{Decision: audit.Denied})
	if got == nil {
		t.Fatal("logger did not report the writer error")
	}
}

func TestWriterSinkConcurrent(t *testing.T) {
	var sb strings.Builder
	w := &WriterSink{W: &sb}
	const n = 64
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_ = w.WriteAudit(time.Now(), fmt.Sprintf("decision=allowed target=ssh:k%d", i))
		}(i)
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSuffix(sb.String(), "\n"), "\n")
	if len(lines) != n {
		t.Fatalf("got %d lines, want %d", len(lines), n)
	}
	for _, ln := range lines {
		_, msg, _ := strings.Cut(ln, " ")
		if _, err := audit.ParseLine(msg); err != nil {
			t.Errorf("interleaved line %q", ln)
		}
	}
}
