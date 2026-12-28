package sessionlink

// The link's rules, on real Unix sockets in a temp folder. The helper end
// is either Run with handlers or a raw connection that writes what a
// broken or hostile helper would. No window, bus or notification: the
// handlers are functions of the test.

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/ssh/knownhosts"
	"github.com/atas/nazar/core/unixsock"
	"github.com/atas/nazar/internal/testutil"
	"golang.org/x/sys/unix"
)

// short are the waits of a test server: long enough for a loaded machine
// to answer, short enough to wait out.
const (
	shortGrace = 150 * time.Millisecond
	shortHosts = 300 * time.Millisecond
)

var prompt = platform.Prompt{
	Title: `Terminal wants to use key "github"`, Lines: []string{"ssh git@github.com", "scope: session"},
	CommandLine: 1, Unknown: true, Reason: "use a key", Timeout: 100 * time.Millisecond,
}

// world is a Server on a socket of its own.
type world struct {
	t      *testing.T
	s      *Server
	path   string
	refuse atomic.Bool // Verify refuses the next connections
	seen   atomic.Int32
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t}
	w.s = NewServer(func(*net.UnixConn) error {
		w.seen.Add(1)
		if w.refuse.Load() {
			return errors.New("not the helper")
		}
		return nil
	})
	w.s.grace, w.s.hostsWait = shortGrace, shortHosts
	w.path = serve(t, w.s)
	return w
}

// serve runs s on a socket of its own until the test ends.
func serve(t *testing.T, s *Server) (path string) {
	t.Helper()
	// Not t.TempDir: a socket path has to be short.
	path = filepath.Join(testutil.ShortDir(t), "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); s.Serve(l) }()
	t.Cleanup(func() { l.Close(); s.Close(); <-done })
	return path
}

// raw is a helper end the test drives by hand.
type raw struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

// dial connects and, unless the world refuses, waits until the server has
// taken the connection as its helper.
func (w *world) dial() *raw {
	w.t.Helper()
	before, gen := w.seen.Load(), w.s.generation()
	conn := testutil.Dial(w.t, w.path)
	h := &raw{t: w.t, conn: conn, r: bufio.NewReaderSize(conn, 64<<10)}
	if !testutil.Poll(5*time.Second, time.Millisecond, func() bool {
		return w.seen.Load() > before && (w.refuse.Load() || w.s.generation() > gen)
	}) {
		w.t.Fatal("the server did not take the connection")
	}
	return h
}

// waitConnected waits until the server has a helper.
func (w *world) waitConnected() {
	w.t.Helper()
	if !testutil.Poll(5*time.Second, time.Millisecond, w.s.Connected) {
		w.t.Fatal("the helper did not connect")
	}
}

// next reads one request.
func (h *raw) next() request {
	h.t.Helper()
	h.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := h.r.ReadBytes('\n')
	if err != nil {
		h.t.Fatalf("the helper end read no request: %v", err)
	}
	var m request
	if err := json.Unmarshal(line, &m); err != nil {
		h.t.Fatalf("request %q: %v", line, err)
	}
	return m
}

func (h *raw) send(line string) {
	h.t.Helper()
	if _, err := h.conn.Write([]byte(line + "\n")); err != nil {
		h.t.Fatalf("write %q: %v", line, err)
	}
}

// closed reports whether the server has closed this connection.
func (h *raw) closed() bool {
	h.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := h.r.ReadByte()
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

type confirmed struct {
	ok  bool
	err error
}

// confirm runs Confirm aside and returns where its answer arrives.
func (w *world) confirm(p platform.Prompt) chan confirmed {
	ch := make(chan confirmed, 1)
	go func() {
		ok, err := w.s.Confirm(p)
		ch <- confirmed{ok, err}
	}()
	return ch
}

// confirmLong is confirm with a prompt that waits a minute, and the request
// h reads for it.
func (w *world) confirmLong(h *raw) (request, chan confirmed) {
	w.t.Helper()
	long := prompt
	long.Timeout = time.Minute
	ch := w.confirm(long)
	return h.next(), ch
}

// answered runs one prompt that h answers with allow, fails unless Confirm
// gives exactly that answer, and returns the prompt's id.
func (w *world) answered(h *raw, allow bool) uint64 {
	w.t.Helper()
	ch := w.confirm(prompt)
	m := h.next()
	h.send(fmt.Sprintf(`{"id":%d,"allow":%v}`, m.ID, allow))
	if c := wait(w.t, ch); c.ok != allow || c.err != nil {
		w.t.Fatalf("Confirm = %v, %v; want the helper's %v", c.ok, c.err, allow)
	}
	return m.ID
}

func wait(t *testing.T, ch chan confirmed) confirmed {
	t.Helper()
	return testutil.Recv(t, ch, 10*time.Second, "Confirm did not return")
}

// wantError: an error and not true. A (false, nil) would be logged as the
// user's refusal, which this is not.
func wantError(t *testing.T, c confirmed, what string) {
	t.Helper()
	if c.ok || c.err == nil {
		t.Fatalf("%s: Confirm = %v, %v; want false and an error", what, c.ok, c.err)
	}
	if errors.Is(c.err, platform.ErrDenied) {
		t.Fatalf("%s: Confirm = %v, which reads as the user's refusal", what, c.err)
	}
}

// With no helper the dialog gate is an error, a warning is dropped and
// known_hosts is unknown.
func TestNoHelper(t *testing.T) {
	w := newWorld(t)
	start := time.Now()
	wantError(t, wait(t, w.confirm(prompt)), "no helper")
	if took := time.Since(start); took > time.Second {
		t.Fatalf("Confirm with no helper took %v; want an answer at once", took)
	}
	w.s.ShowWarning(platform.Warning{ID: "a", Title: "blocked"})
	if data, ok := w.s.KnownHosts(); ok || data != nil {
		t.Fatalf("KnownHosts with no helper = %q, %v; want nil, false", data, ok)
	}
	if w.s.Connected() {
		t.Fatal("Connected with no helper")
	}
}

// The anchor: a helper's Allow is true, its Deny is (false, nil), its
// error is an error, and the prompt arrives whole.
func TestHelperAnswers(t *testing.T) {
	w := newWorld(t)
	h := w.dial()
	for _, tc := range []struct {
		answer string
		ok     bool
		err    bool
	}{
		{`"allow":true`, true, false},
		{`"allow":false`, false, false},
		{`"error":"no graphical session for the dialog"`, false, true},
	} {
		ch := w.confirm(prompt)
		m := h.next()
		if m.Op != opConfirm || m.Prompt == nil || m.ID == 0 {
			t.Fatalf("request = %+v", m)
		}
		if got := m.Prompt.prompt(); got.Title != prompt.Title || strings.Join(got.Lines, "|") != strings.Join(prompt.Lines, "|") ||
			got.CommandLine != 1 || !got.Unknown || got.Reason != prompt.Reason || got.Timeout != prompt.Timeout {
			t.Fatalf("the prompt arrived as %+v", got)
		}
		h.send(fmt.Sprintf(`{"id":%d,%s}`, m.ID, tc.answer))
		c := wait(t, ch)
		if c.ok != tc.ok || (c.err != nil) != tc.err {
			t.Fatalf("answer %s: Confirm = %v, %v", tc.answer, c.ok, c.err)
		}
		if tc.err && !strings.Contains(c.err.Error(), "no graphical session") {
			t.Fatalf("the helper's error was lost: %v", c.err)
		}
	}
}

// A helper that goes away with a prompt open: an error, at once, never
// Allow and never a refusal.
func TestHelperLeavesMidPrompt(t *testing.T) {
	w := newWorld(t)
	h := w.dial()
	_, ch := w.confirmLong(h)
	start := time.Now()
	h.conn.Close()
	wantError(t, wait(t, ch), "the helper left")
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("Confirm returned %v after the helper left", took)
	}
	if w.s.Connected() {
		t.Fatal("Connected after the helper left")
	}
}

// An Allow for an id that is not the open prompt's is dropped: the prompt
// gets no answer and ends as an error after its timeout and the grace.
func TestAnswerForAnotherID(t *testing.T) {
	w := newWorld(t)
	h := w.dial()
	ch := w.confirm(prompt)
	m := h.next()
	start := time.Now()
	for _, id := range []uint64{m.ID + 1, m.ID - 1, 0, 1 << 40} {
		h.send(fmt.Sprintf(`{"id":%d,"allow":true}`, id))
	}
	wantError(t, wait(t, ch), "an answer for another id")
	if took := time.Since(start); took < prompt.Timeout {
		t.Fatalf("Confirm returned after %v, before the prompt's timeout", took)
	}
	// The link still works: the stray answers closed nothing.
	w.answered(h, true)
}

// An Allow sent ahead for the id the next prompt will get is dropped too:
// it is for an id that is not open when it arrives.
func TestAnswerSentAhead(t *testing.T) {
	w := newWorld(t)
	h := w.dial()
	id := w.answered(h, false)
	// Ids count up, so the next prompt's is known: the one after the
	// known_hosts request below.
	h.send(fmt.Sprintf(`{"id":%d,"allow":true}`, id+2))
	// A request and its answer: the line above has been read by then.
	hosts := make(chan bool, 1)
	go func() { _, ok := w.s.KnownHosts(); hosts <- ok }()
	k := h.next()
	h.send(fmt.Sprintf(`{"id":%d,"data":""}`, k.ID))
	if !<-hosts {
		t.Fatal("KnownHosts was not answered")
	}
	ch := w.confirm(prompt)
	if next := h.next(); next.ID != id+2 {
		t.Fatalf("the next prompt has id %d; the test sent its answer ahead to %d", next.ID, id+2)
	}
	wantError(t, wait(t, ch), "an answer sent ahead")
}

// The first answer for an id is the answer. A second one is dropped: a
// Deny followed by an Allow stays a Deny, and the Allow does not answer
// the next prompt either.
func TestDuplicateAnswer(t *testing.T) {
	w := newWorld(t)
	h := w.dial()
	ch := w.confirm(prompt)
	m := h.next()
	h.send(fmt.Sprintf(`{"id":%d,"allow":false}`, m.ID))
	h.send(fmt.Sprintf(`{"id":%d,"allow":true}`, m.ID))
	if c := wait(t, ch); c.ok || c.err != nil {
		t.Fatalf("Confirm = %v, %v; want the first answer, a deny", c.ok, c.err)
	}
	ch = w.confirm(prompt)
	h.next()
	h.send(fmt.Sprintf(`{"id":%d,"allow":true}`, m.ID))
	wantError(t, wait(t, ch), "the old id's second answer")
}

// Only a literal true allows. Anything else in its place is an error for
// that prompt, never Allow.
func TestNonBooleanAllow(t *testing.T) {
	for _, answer := range []string{
		`"allow":"true"`, `"allow":1`, `"allow":null`, `"allow":[true]`, `"allow":{"v":true}`,
		`"allow":true,"error":"x"`, `"allow":true,"data":""`, `"data":"dHJ1ZQ=="`, `"ok":true`, ``,
	} {
		t.Run(answer, func(t *testing.T) {
			w := newWorld(t)
			h := w.dial()
			ch := w.confirm(prompt)
			m := h.next()
			sep := ","
			if answer == "" {
				sep = ""
			}
			h.send(fmt.Sprintf(`{"id":%d%s%s}`, m.ID, sep, answer))
			wantError(t, wait(t, ch), answer)
		})
	}
	// A line that is not a JSON object ends the link, and the prompt with it.
	for _, line := range []string{`true`, `{"id":"1","allow":true}`, `{"id":-1,"allow":true}`, `{"id":1.5,"allow":true}`, `not json`, `[]`} {
		t.Run(line, func(t *testing.T) {
			w := newWorld(t)
			h := w.dial()
			_, ch := w.confirmLong(h)
			h.send(line)
			wantError(t, wait(t, ch), line)
			if !h.closed() {
				t.Fatal("the connection stayed open after a line that is no answer")
			}
		})
	}
}

// A line past the cap ends the link before it is taken in: the prompt is
// an error, and an Allow at the end of the line or after it is not read.
func TestOversizedLine(t *testing.T) {
	w := newWorld(t)
	h := w.dial()
	m, ch := w.confirmLong(h)
	junk := strings.Repeat("x", 64<<10)
	go func() {
		// {"id":N,"allow":true,"pad":"xxxx…"}: valid JSON, were it read whole.
		fmt.Fprintf(h.conn, `{"id":%d,"allow":true,"pad":"`, m.ID)
		for n := 0; n <= maxLine; n += len(junk) {
			if _, err := h.conn.Write([]byte(junk)); err != nil {
				return
			}
		}
		fmt.Fprintf(h.conn, "\"}\n{\"id\":%d,\"allow\":true}\n", m.ID)
	}()
	wantError(t, wait(t, ch), "an oversized line")
	if w.s.Connected() {
		t.Fatal("the helper is still connected after an oversized line")
	}
}

// A line just under the cap is read: the cap is the reason above. The
// prompt is a long one, as there: 2 MiB through a socket under the race
// detector on a loaded machine can take longer than the short prompt
// waits, and then the answer is late, not unread.
func TestLineUnderTheCap(t *testing.T) {
	w := newWorld(t)
	h := w.dial()
	m, ch := w.confirmLong(h)
	head := fmt.Sprintf(`{"id":%d,"allow":true,"pad":"`, m.ID)
	h.send(head + strings.Repeat("x", maxLine-len(head)-3) + `"}`)
	if c := wait(t, ch); !c.ok || c.err != nil {
		t.Fatalf("Confirm with a line of the cap's length = %v, %v; want true", c.ok, c.err)
	}
}

// A new helper replaces the old one, whose connection is closed. A prompt
// open on the old one is an error, and the new helper can't answer it.
func TestReplacedHelper(t *testing.T) {
	w := newWorld(t)
	old := w.dial()
	m, ch := w.confirmLong(old)
	fresh := w.dial()
	wantError(t, wait(t, ch), "a prompt open on the replaced helper")
	if !old.closed() {
		t.Fatal("the old helper's connection stayed open")
	}
	// The old helper's late answer goes nowhere; the new one's answer for
	// the old id is for an id that is not open on it.
	old.conn.Write([]byte(fmt.Sprintf(`{"id":%d,"allow":true}`+"\n", m.ID)))
	fresh.send(fmt.Sprintf(`{"id":%d,"allow":true}`, m.ID))
	ch = w.confirm(prompt)
	n := fresh.next()
	if n.ID == m.ID {
		t.Fatal("an id was used twice")
	}
	wantError(t, wait(t, ch), "the old prompt's answer from the new helper")
	// The new helper serves.
	w.answered(fresh, true)
}

// A connection Verify refuses is closed and never used: nothing it sent is
// read, it is not the helper, and it does not push out the helper there is.
func TestUnverifiedConnection(t *testing.T) {
	w := newWorld(t)
	w.refuse.Store(true)
	bad := w.dial()
	bad.conn.Write([]byte(`{"id":1,"allow":true}` + "\n"))
	if !bad.closed() {
		t.Fatal("the refused connection stayed open")
	}
	if w.s.Connected() {
		t.Fatal("a refused connection became the helper")
	}
	wantError(t, wait(t, w.confirm(prompt)), "only a refused connection")

	w.refuse.Store(false)
	good := w.dial()
	w.refuse.Store(true)
	bad = w.dial()
	bad.conn.Write([]byte(`{"id":2,"allow":true}` + "\n"))
	if !bad.closed() {
		t.Fatal("the refused connection stayed open")
	}
	w.answered(good, false)
}

// Verify runs before a byte is read: what the peer sent first is still in
// the socket when Verify looks.
func TestVerifyComesBeforeAnyRead(t *testing.T) {
	sent := []byte(`{"id":1,"allow":true}` + "\n")
	unread := make(chan int, 1)
	s := NewServer(func(c *net.UnixConn) error {
		// Give the bytes time to arrive, then look without taking them.
		time.Sleep(50 * time.Millisecond)
		unread <- pendingBytes(t, c)
		return errors.New("refused")
	})
	conn := testutil.Dial(t, serve(t, s))
	conn.Write(sent)
	if n := testutil.Recv(t, unread, 5*time.Second, "Verify was not called"); n != len(sent) {
		t.Fatalf("%d bytes were unread when Verify ran, want all %d", n, len(sent))
	}
}

// A server with no Verify takes nobody.
func TestNoVerifyRefusesEveryone(t *testing.T) {
	s := NewServer(nil)
	conn := testutil.Dial(t, serve(t, s))
	h := &raw{t: t, conn: conn, r: bufio.NewReader(conn)}
	if !h.closed() || s.Connected() {
		t.Fatal("a server with no Verify took a helper")
	}
}

// No answer at all: an error after the prompt's timeout and the grace,
// and a prompt with no timeout is refused outright.
func TestNoAnswerInTime(t *testing.T) {
	w := newWorld(t)
	h := w.dial()
	start := time.Now()
	ch := w.confirm(prompt)
	m := h.next()
	wantError(t, wait(t, ch), "no answer")
	if took := time.Since(start); took < prompt.Timeout+shortGrace || took > prompt.Timeout+shortGrace+5*time.Second {
		t.Fatalf("Confirm took %v; want about %v", took, prompt.Timeout+shortGrace)
	}
	// The answer that comes too late is for an id no longer open.
	h.send(fmt.Sprintf(`{"id":%d,"allow":true}`, m.ID))
	none := prompt
	none.Timeout = 0
	wantError(t, wait(t, w.confirm(none)), "a prompt with no timeout")
}

// known_hosts: the helper's bytes, or unknown.
func TestKnownHostsAnswers(t *testing.T) {
	w := newWorld(t)
	h := w.dial()
	ask := func() (chan []byte, chan bool) {
		data, ok := make(chan []byte, 1), make(chan bool, 1)
		go func() { d, k := w.s.KnownHosts(); data <- d; ok <- k }()
		return data, ok
	}
	file := []byte("github.com ssh-ed25519 AAAA\n")
	for _, tc := range []struct {
		name, answer string
		want         []byte
		ok           bool
	}{
		{"the file", `"data":"` + base64.StdEncoding.EncodeToString(file) + `"`, file, true},
		{"an empty file", `"data":""`, []byte{}, true},
		{"an error", `"error":"no such file"`, nil, false},
		{"not base64", `"data":"***"`, nil, false},
		{"an allow", `"allow":true`, nil, false},
		{"data and an error", `"data":"","error":"x"`, nil, false},
	} {
		data, ok := ask()
		m := h.next()
		if m.Op != opKnownHosts {
			t.Fatalf("request = %+v", m)
		}
		h.send(fmt.Sprintf(`{"id":%d,%s}`, m.ID, tc.answer))
		if d, k := <-data, <-ok; k != tc.ok || string(d) != string(tc.want) || (k && d == nil) {
			t.Errorf("%s: KnownHosts = %q, %v; want %q, %v", tc.name, d, k, tc.want, tc.ok)
		}
	}
	// No answer: unknown after the wait, and the late answer is dropped.
	start := time.Now()
	data, ok := ask()
	m := h.next()
	if d, k := <-data, <-ok; k || d != nil {
		t.Fatalf("KnownHosts with no answer = %q, %v", d, k)
	}
	if took := time.Since(start); took < shortHosts || took > shortHosts+5*time.Second {
		t.Fatalf("KnownHosts took %v; want about %v", took, shortHosts)
	}
	h.send(fmt.Sprintf(`{"id":%d,"data":""}`, m.ID))
	if NewServer(nil).hostsWait != 2*time.Second {
		t.Fatal("the wait for known_hosts is not 2 s")
	}
}

// known_hosts data is capped at the size knownhosts reads. A file of that
// size crosses the link, in a line far longer than a prompt's answer may
// be; one byte more is unknown.
func TestKnownHostsCap(t *testing.T) {
	if testing.Short() {
		t.Skip("moves 2 x 16 MiB")
	}
	w := newWorld(t)
	w.s.hostsWait = 30 * time.Second
	h := w.dial()
	for _, extra := range []int{0, 1} {
		size := knownhosts.MaxFileSize + extra
		type res struct {
			d  []byte
			ok bool
		}
		got := make(chan res, 1)
		go func() { d, ok := w.s.KnownHosts(); got <- res{d, ok} }()
		m := h.next()
		line := fmt.Sprintf(`{"id":%d,"data":"%s"}`, m.ID, base64.StdEncoding.EncodeToString(make([]byte, size)))
		go h.conn.Write([]byte(line + "\n"))
		r := <-got
		if extra == 0 && (!r.ok || len(r.d) != size) {
			t.Fatalf("a file of the cap's size: KnownHosts = %d bytes, %v", len(r.d), r.ok)
		}
		if extra == 1 && (r.ok || r.d != nil) {
			t.Fatalf("a file past the cap: KnownHosts = %d bytes, %v; want unknown", len(r.d), r.ok)
		}
	}
}

// The long line is for a known_hosts answer only: with a prompt open and
// no known_hosts asked for, the cap is the short one (TestOversizedLine),
// and while one is asked for a prompt's answer may not ride in on a long
// line either.
func TestLongLineOnlyAnswersKnownHosts(t *testing.T) {
	w := newWorld(t)
	w.s.hostsWait = 30 * time.Second
	h := w.dial()
	m, ch := w.confirmLong(h)
	hosts := make(chan bool, 1)
	go func() { _, ok := w.s.KnownHosts(); hosts <- ok }()
	h.next()
	go fmt.Fprintf(h.conn, `{"id":%d,"allow":true,"pad":"%s"}`+"\n", m.ID, strings.Repeat("x", maxLine+1))
	wantError(t, wait(t, ch), "an allow on a line longer than the cap")
	if <-hosts {
		t.Fatal("KnownHosts was answered")
	}
}

// Run, the helper side, against the Server: the three ops through real
// handlers, in both directions.
func TestRunServesTheAgent(t *testing.T) {
	w := newWorld(t)
	var mu sync.Mutex
	var warned []platform.Warning
	var asked []platform.Prompt
	answer := func(p platform.Prompt) (bool, error) {
		mu.Lock()
		asked = append(asked, p)
		mu.Unlock()
		switch p.Title {
		case "allow":
			return true, nil
		case "deny":
			return false, nil
		case "timed out":
			return false, platform.DialogDenied{How: platform.DialogTimedOut}
		case "odd":
			return true, errors.New("allowed, with an error")
		}
		return false, errors.New("no graphical session for the dialog")
	}
	file := []byte("example.org ssh-ed25519 AAAA\n")
	hostsErr := atomic.Bool{}
	conn := testutil.Dial(t, w.path)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, conn, Handlers{
			Confirm: answer,
			Warn: func(w platform.Warning) {
				mu.Lock()
				warned = append(warned, w)
				mu.Unlock()
			},
			KnownHosts: func() ([]byte, error) {
				if hostsErr.Load() {
					return nil, os.ErrNotExist
				}
				return file, nil
			},
		})
	}()
	w.waitConnected()
	p := prompt
	p.Timeout = 5 * time.Second
	for title, want := range map[string]confirmed{"allow": {true, nil}, "deny": {false, nil}, "timed out": {false, nil}} {
		p.Title = title
		if ok, err := w.s.Confirm(p); ok != want.ok || err != nil {
			t.Errorf("%s: Confirm = %v, %v; want %v", title, ok, err, want.ok)
		}
	}
	for _, title := range []string{"broken", "odd"} {
		p.Title = title
		ok, err := w.s.Confirm(p)
		wantError(t, confirmed{ok, err}, title)
	}
	mu.Lock()
	last := asked[len(asked)-1]
	mu.Unlock()
	if last.Timeout != p.Timeout || last.CommandLine != p.CommandLine || !last.Unknown || len(last.Lines) != 2 {
		t.Errorf("the handler got %+v", last)
	}

	warning := platform.Warning{ID: "term:github", Title: "Terminal blocked", Lines: []string{"a", "b"}, CommandLine: 2, Count: 3, SuggestedRule: "nazar ssh-key rule add"}
	w.s.ShowWarning(warning)
	if !testutil.Poll(5*time.Second, time.Millisecond, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(warned) == 1
	}) {
		t.Fatal("the warning did not arrive")
	}
	if got := warned[0]; got.ID != warning.ID || got.Title != warning.Title || strings.Join(got.Lines, "|") != "a|b" ||
		got.CommandLine != 2 || got.Count != 3 || got.SuggestedRule != warning.SuggestedRule {
		t.Errorf("the warning arrived as %+v", got)
	}

	if data, ok := w.s.KnownHosts(); !ok || string(data) != string(file) {
		t.Errorf("KnownHosts = %q, %v", data, ok)
	}
	hostsErr.Store(true)
	if data, ok := w.s.KnownHosts(); ok || data != nil {
		t.Errorf("KnownHosts when the helper can't read the file = %q, %v", data, ok)
	}

	cancel()
	if err := testutil.Recv(t, done, 5*time.Second, "Run did not return when its context ended"); !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, want context.Canceled", err)
	}
}

// A login is answered once polkit's agent is there, and done gives the
// terminal back before it returns.
func TestLogin(t *testing.T) {
	w := newWorld(t)
	caller := platform.ProcessRef{PID: 321, Generation: 4567}
	if _, err := w.s.Login(caller, time.Second); err == nil || !strings.Contains(err.Error(), "nazar-terminal.service") {
		t.Fatalf("Login with no helper: %v", err)
	}
	var open, refuse atomic.Bool
	conn := testutil.Dial(t, w.path)
	ran := make(chan error, 1)
	go func() {
		ran <- Run(context.Background(), conn, Handlers{Login: func(ctx context.Context, c platform.ProcessRef) (<-chan struct{}, error) {
			if c != caller {
				t.Errorf("caller %+v, want %+v", c, caller)
			}
			if refuse.Load() {
				return nil, errors.New("it has no terminal")
			}
			open.Store(true)
			over := make(chan struct{})
			go func() {
				<-ctx.Done()
				time.Sleep(20 * time.Millisecond) // the terminal is put back
				open.Store(false)
				close(over)
			}()
			return over, nil
		}})
	}()
	w.waitConnected()
	done, err := w.s.Login(caller, 5*time.Second)
	if err != nil || !open.Load() {
		t.Fatalf("Login: %v, open %v", err, open.Load())
	}
	done()
	if open.Load() {
		t.Fatal("done returned with the terminal in use")
	}
	// It ends by itself at its timeout.
	if _, err := w.s.Login(caller, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	testutil.WaitFor(t, 5*time.Second, "the login to time out", func() bool { return !open.Load() })
	refuse.Store(true)
	if _, err := w.s.Login(caller, time.Second); err == nil || err.Error() != "it has no terminal" {
		t.Fatalf("a refused Login: %v", err)
	}
	// The link ends with a terminal in use: Run gives it back first.
	refuse.Store(false)
	if _, err := w.s.Login(caller, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	testutil.Recv(t, ran, 5*time.Second, "Run did not return")
	if open.Load() {
		t.Fatal("Run returned with the terminal in use")
	}
}

// Run with a handler missing answers with an error, so the agent's side
// fails closed; an op it does not know is an error too.
func TestRunWithoutHandlers(t *testing.T) {
	w := newWorld(t)
	conn := testutil.Dial(t, w.path)
	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), conn, Handlers{}) }()
	w.waitConnected()
	p := prompt
	p.Timeout = 5 * time.Second
	ok, err := w.s.Confirm(p)
	wantError(t, confirmed{ok, err}, "no Confirm handler")
	w.s.ShowWarning(platform.Warning{ID: "a"})
	if data, ok := w.s.KnownHosts(); ok || data != nil {
		t.Errorf("KnownHosts with no handler = %q, %v", data, ok)
	}
	// The agent's end closing ends Run.
	w.s.Close()
	if err := testutil.Recv(t, done, 5*time.Second, "Run did not return when the agent closed the link"); err == nil {
		t.Error("Run = nil after the agent closed the link")
	}
}

// Run answers a request it can't serve with an error and ends on a line
// past the cap or one that is no request.
func TestRunAgainstABrokenAgent(t *testing.T) {
	pair := func() (net.Conn, *raw, chan error) {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		done := make(chan error, 1)
		go func() { done <- Run(context.Background(), a, Handlers{}) }()
		return a, &raw{t: t, conn: b, r: bufio.NewReader(b)}, done
	}
	_, agent, done := pair()
	agent.send(`{"id":7,"op":"reboot"}`)
	agent.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := agent.r.ReadString('\n')
	if err != nil || !strings.Contains(line, `"id":7`) || !strings.Contains(line, `"error"`) {
		t.Fatalf("answer to an unknown op = %q, %v", line, err)
	}
	agent.send(`not json`)
	if err := <-done; err == nil {
		t.Fatal("Run = nil after a line that is no request")
	}

	_, agent, done = pair()
	go agent.conn.Write([]byte(strings.Repeat("x", maxLine+1) + "\n"))
	if err := testutil.Recv(t, done, 10*time.Second, "Run kept reading a line past the cap"); !errors.Is(err, errLineTooLong) {
		t.Fatalf("Run = %v, want errLineTooLong", err)
	}
}

// A prompt too large for one line is not sent: an error, not a cut text.
func TestPromptTooLargeIsAnError(t *testing.T) {
	w := newWorld(t)
	h := w.dial()
	big := prompt
	big.Lines = []string{strings.Repeat("x", maxLine)}
	wantError(t, wait(t, w.confirm(big)), "a prompt past the line cap")
	// Nothing was sent, and the link is still up.
	ch := w.confirm(prompt)
	m := h.next()
	if m.Prompt == nil || len(m.Prompt.Lines) != 2 {
		t.Fatalf("the next request is %+v", m)
	}
	h.send(fmt.Sprintf(`{"id":%d,"allow":true}`, m.ID))
	if c := wait(t, ch); !c.ok {
		t.Fatalf("Confirm after the refused prompt = %v, %v", c.ok, c.err)
	}
}

// pendingBytes is how many bytes wait unread in c's socket.
func pendingBytes(t *testing.T, c *net.UnixConn) int {
	t.Helper()
	n := -1
	buf := make([]byte, 4096)
	if err := unixsock.WithFD(c, func(fd int) error {
		n, _, _ = unix.Recvfrom(fd, buf, unix.MSG_PEEK|unix.MSG_DONTWAIT)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n < 0 {
		return 0
	}
	return n
}
