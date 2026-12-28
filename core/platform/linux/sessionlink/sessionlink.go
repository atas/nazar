// Package sessionlink is the link between nazar-agent and its session
// helper on Linux (design 15.4). The agent runs as a system user, outside
// the user's desktop session. The helper runs as the user, inside it, and
// does three things when the agent asks: it shows the Allow/Deny window of
// the dialog gate, it shows the block warning, and it hands over the text
// of ~/.ssh/known_hosts. The terminal helper, a second helper on a socket
// and a Server of its own, needs no desktop: it readies the terminal of a
// process for polkit's text agent, and hands over known_hosts too.
//
// The protocol is one JSON object per line over a Unix connection. The
// agent sends requests:
//
//	{"id":1,"op":"confirm","prompt":{"title":"…","lines":["…"],"timeout_ms":60000}}
//	{"id":2,"op":"warn","warning":{"id":"…","title":"…","lines":["…"]}}
//	{"id":3,"op":"known_hosts"}
//	{"id":4,"op":"login","login":{"pid":321,"start":4567,"timeout_ms":60000}}
//	{"id":5,"op":"login_done","login_id":4}
//
// The helper answers a confirm with {"id":1,"allow":true} or
// {"id":1,"allow":false}, a known_hosts with {"id":3,"data":"<base64>"},
// and either with {"id":1,"error":"…"}. A login is answered with an allow
// when polkit's agent is registered (it says nothing of the password, which
// polkit alone judges), and a login_done when the terminal is given back.
// A warn gets no answer.
//
// The agent's side, Server, fails closed. Confirm is true only for a
// literal "allow":true, on a line no longer than the cap, for an id that
// is open on the helper that was sent the prompt. No helper, a helper that
// goes away, an error from it, an answer that is not a boolean and no
// answer in time are all errors, never Allow and never the user's refusal.
// An answer for an id that is not open is dropped. A line that is no
// answer at all, or one past the cap, ends the link.
//
// What the link does not give: the helper runs as the user, so a program
// running as the user can drive it or press the button. The dialog gate
// stops a program that asks, not one that attacks (design 15.10). The
// helper gets prompt text and returns yes or no. It holds no key and no
// secret.
//
// The package is portable. Who may be the helper is the caller's to say,
// through Server's verify function, which gets every connection before a
// byte of it is read.
package sessionlink

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/ssh/knownhosts"
)

const (
	// maxLine caps one line of the link, either way, its newline included.
	maxLine = 2 << 20
	// maxHostsLine caps the one line that may be longer: the answer to a
	// known_hosts request, whose data is capped at knownhosts.MaxFileSize
	// before it is encoded.
	maxHostsLine = (knownhosts.MaxFileSize+2)/3*4 + 4096

	// answerGrace is how long past a prompt's timeout Confirm waits for the
	// helper's answer. The helper's window closes itself at the timeout and
	// its program is killed a moment later, so the answer is a little late.
	answerGrace = 5 * time.Second
	// hostsWait is how long KnownHosts waits for the file.
	hostsWait = 2 * time.Second
	// writeWait bounds one write to the helper. A helper that does not
	// read is dropped, so it stalls the agent once and not again.
	writeWait = 2 * time.Second
	// readyWait bounds registering polkit's text agent, doneWait giving
	// the terminal back.
	readyWait = 10 * time.Second
	doneWait  = 5 * time.Second

	opConfirm    = "confirm"
	opWarn       = "warn"
	opKnownHosts = "known_hosts"
	opLogin      = "login"
	opLoginDone  = "login_done"
)

var (
	errNoHelper    = errors.New("no session helper is connected, so the dialog can't be shown (it starts with your desktop session: nazar-session.service)")
	errNoTerminal  = errors.New("no terminal helper is connected (systemctl --user start nazar-terminal.service)")
	errHelperGone  = errors.New("nazar's helper went away before it answered")
	errNoAnswer    = errors.New("nazar's helper did not answer in time")
	errNoTimeout   = errors.New("sessionlink: the prompt has no timeout")
	errLineTooLong = errors.New("sessionlink: a line is longer than the cap")
	errBadAnswer   = errors.New("the answer of nazar's helper is neither allow, deny nor an error")
)

// request is one line from the agent to the helper.
type request struct {
	ID      uint64       `json:"id"`
	Op      string       `json:"op"`
	Prompt  *wirePrompt  `json:"prompt,omitempty"`
	Warning *wireWarning `json:"warning,omitempty"`
	Login   *wireLogin   `json:"login,omitempty"`
	LoginID uint64       `json:"login_id,omitempty"` // login_done: the id of its login
}

// wireLogin names the process whose terminal is asked in, and for how long
// at most.
type wireLogin struct {
	PID       int    `json:"pid"`
	Start     uint64 `json:"start"` // its platform.ProcessRef.Generation
	TimeoutMS int64  `json:"timeout_ms"`
}

// wirePrompt is platform.Prompt on the link.
type wirePrompt struct {
	Title       string   `json:"title"`
	Lines       []string `json:"lines"`
	CommandLine int      `json:"command_line,omitempty"`
	Unknown     bool     `json:"unknown,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	TimeoutMS   int64    `json:"timeout_ms"`
}

func newWirePrompt(p platform.Prompt) *wirePrompt {
	return &wirePrompt{Title: p.Title, Lines: p.Lines, CommandLine: p.CommandLine, Unknown: p.Unknown,
		Reason: p.Reason, TimeoutMS: p.Timeout.Milliseconds()}
}

func (w *wirePrompt) prompt() platform.Prompt {
	return platform.Prompt{Title: w.Title, Lines: w.Lines, CommandLine: w.CommandLine, Unknown: w.Unknown,
		Reason: w.Reason, Timeout: time.Duration(w.TimeoutMS) * time.Millisecond}
}

// wireWarning is platform.Warning on the link: the same fields, so each
// converts to the other.
type wireWarning struct {
	ID            string   `json:"id"`
	Title         string   `json:"title"`
	Lines         []string `json:"lines"`
	CommandLine   int      `json:"command_line,omitempty"`
	Count         int      `json:"count,omitempty"`
	SuggestedRule string   `json:"suggested_rule,omitempty"`
}

// answer is one line from the helper to the agent. Exactly one of Allow,
// Error and Data is set in an answer that counts. Allow is kept as the
// bytes that were sent: only a literal true or false is a boolean.
type answer struct {
	ID    uint64          `json:"id"`
	Allow json.RawMessage `json:"allow,omitempty"`
	Error *string         `json:"error,omitempty"`
	Data  *string         `json:"data,omitempty"`
}

// readLine reads one line, without its newline. The cap is asked for as the
// line comes in, so a line past it is refused before it is taken in whole.
// A last line with no newline is an error: the connection ended inside it.
func readLine(r *bufio.Reader, limit func() int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > limit() {
			return nil, errLineTooLong
		}
		line = append(line, chunk...)
		switch {
		case err == nil:
			return line[:len(line)-1], nil
		case !errors.Is(err, bufio.ErrBufferFull):
			return nil, err
		}
	}
}

// lineWriter writes whole lines to a connection: one writer at a time, and
// each write within writeWait.
type lineWriter struct {
	conn net.Conn
	mu   sync.Mutex
}

func (w *lineWriter) write(line []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.conn.SetWriteDeadline(time.Now().Add(writeWait))
	_, err := w.conn.Write(line)
	return err
}

// Server is the agent's side: it takes helpers on a listener and asks the
// current one. One helper at a time. Every method may be called from any
// goroutine.
type Server struct {
	verify func(*net.UnixConn) error
	// The waits; tests shorten them.
	grace     time.Duration
	hostsWait time.Duration

	mu     sync.Mutex
	helper *helper
	nextID uint64
	gen    uint64 // how many helpers were taken; tests read it
	closed bool
}

// NewServer makes a Server. verify decides who may be the helper: it gets
// every accepted connection before a byte of it is read, and a connection
// it returns an error for is closed and never used. The agent checks the
// peer's uid and the image it runs there (design 15.4). With a nil verify
// every connection is refused.
func NewServer(verify func(*net.UnixConn) error) *Server {
	return &Server{verify: verify, grace: answerGrace, hostsWait: hostsWait}
}

// helper is one verified connection and the requests open on it. An id is
// open from its request until its first answer, its timeout or the end of
// the connection. Ids are per helper: a new helper can't answer what an
// old one was asked.
type helper struct {
	out lineWriter

	mu    sync.Mutex
	open  map[uint64]*pending
	hosts int // known_hosts requests open: they allow a long line
	gone  bool
	done  chan struct{} // closed when the connection has ended
}

// pending is one open request.
type pending struct {
	op string
	ch chan answer // buffered: the reader never waits for the asker
}

// Serve accepts helpers on l until l is closed, and returns the error that
// ended it. Each connection is verified before it is read. A verified one
// becomes the helper and the one before it is closed.
func (s *Server) Serve(l net.Listener) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		uc, ok := conn.(*net.UnixConn)
		if !ok || s.verify == nil || s.verify(uc) != nil {
			conn.Close()
			continue
		}
		h := &helper{out: lineWriter{conn: conn}, open: map[uint64]*pending{}, done: make(chan struct{})}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			conn.Close()
			continue
		}
		old := s.helper
		s.helper = h
		s.gen++
		s.mu.Unlock()
		if old != nil {
			old.close()
		}
		go s.read(h)
	}
}

// Close closes the helper's connection and takes no other. Requests open on
// it fail. The listener is the caller's to close.
func (s *Server) Close() {
	s.mu.Lock()
	h := s.helper
	s.helper, s.closed = nil, true
	s.mu.Unlock()
	if h != nil {
		h.close()
	}
}

// Connected reports whether a helper is connected.
func (s *Server) Connected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.helper != nil
}

func (s *Server) generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// close ends the helper: its connection is closed and every request open
// on it sees done.
func (h *helper) close() {
	h.mu.Lock()
	if h.gone {
		h.mu.Unlock()
		return
	}
	h.gone = true
	h.open = nil
	close(h.done)
	h.mu.Unlock()
	h.out.conn.Close()
}

// drop ends h, and it is the helper no more. The Server forgets it first,
// so a caller that saw its request fail finds no helper, not a dead one.
func (s *Server) drop(h *helper) {
	s.mu.Lock()
	if s.helper == h {
		s.helper = nil
	}
	s.mu.Unlock()
	h.close()
}

// read takes the helper's answers until its connection ends or it sends a
// line that is no answer.
func (s *Server) read(h *helper) {
	defer s.drop(h)
	r := bufio.NewReaderSize(h.out.conn, 64<<10)
	for {
		line, err := readLine(r, h.lineCap)
		if err != nil {
			return
		}
		var a answer
		if err := json.Unmarshal(line, &a); err != nil {
			return
		}
		if !h.deliver(a, len(line)+1) {
			return
		}
	}
}

// lineCap is the longest line the helper may send now: the long one only
// while a known_hosts request is open.
func (h *helper) lineCap() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hosts > 0 {
		return maxHostsLine
	}
	return maxLine
}

// deliver gives an answer to the request it is for. An answer for an id
// that is not open (never asked, answered already, timed out) is dropped.
// False ends the link: a line longer than maxLine that is not the answer to
// a known_hosts request.
func (h *helper) deliver(a answer, size int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	p := h.open[a.ID]
	if size > maxLine && (p == nil || p.op != opKnownHosts) {
		return false
	}
	if p == nil {
		return true
	}
	h.forget(a.ID)
	p.ch <- a
	return true
}

// forget closes the id. mu is held.
func (h *helper) forget(id uint64) {
	if p := h.open[id]; p != nil {
		if p.op == opKnownHosts {
			h.hosts--
		}
		delete(h.open, id)
	}
}

// next is the current helper and the id of the next request to it.
func (s *Server) next() (*helper, uint64, error) {
	s.mu.Lock()
	h := s.helper
	s.nextID++
	id := s.nextID
	s.mu.Unlock()
	if h == nil {
		return nil, 0, errNoHelper
	}
	return h, id, nil
}

// encode is the request id of op as its line, with what fill adds. A line
// longer than maxLine is refused.
func encode(id uint64, op string, fill func(*request)) ([]byte, error) {
	m := request{ID: id, Op: op}
	if fill != nil {
		fill(&m)
	}
	line, err := json.Marshal(m)
	if err != nil {
		return nil, fmt.Errorf("sessionlink: %w", err)
	}
	line = append(line, '\n')
	if len(line) > maxLine {
		return nil, errLineTooLong
	}
	return line, nil
}

// openRequest opens id on the helper and returns where its answer arrives.
func (h *helper) openRequest(id uint64, op string) (*pending, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.gone {
		return nil, errHelperGone
	}
	p := &pending{op: op, ch: make(chan answer, 1)}
	h.open[id] = p
	if op == opKnownHosts {
		h.hosts++
	}
	return p, nil
}

// write sends line to h. A helper that can't be written to is no helper:
// it is dropped.
func (s *Server) write(h *helper, line []byte) error {
	if err := h.out.write(line); err != nil {
		s.drop(h)
		return errHelperGone
	}
	return nil
}

// send sends one request that has no answer to the current helper.
func (s *Server) send(op string, fill func(*request)) error {
	h, id, err := s.next()
	if err != nil {
		return err
	}
	line, err := encode(id, op, fill)
	if err != nil {
		return err
	}
	return s.write(h, line)
}

// roundTrip sends one request to the current helper, its id opened first,
// and waits for the answer, for at most d.
func (s *Server) roundTrip(op string, fill func(*request), d time.Duration) (answer, error) {
	h, id, err := s.next()
	if err != nil {
		return answer{}, err
	}
	return s.ask(h, id, op, fill, d)
}

// ask is roundTrip to the helper h, as request id.
func (s *Server) ask(h *helper, id uint64, op string, fill func(*request), d time.Duration) (answer, error) {
	line, err := encode(id, op, fill)
	if err != nil {
		return answer{}, err
	}
	p, err := h.openRequest(id, op)
	if err != nil {
		return answer{}, err
	}
	if err := s.write(h, line); err != nil {
		return answer{}, err
	}
	return h.await(id, p, d)
}

// await waits for the answer to an open request, for at most d.
func (h *helper) await(id uint64, p *pending, d time.Duration) (answer, error) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	var err error
	select {
	case a := <-p.ch:
		return a, nil
	case <-h.done:
		err = errHelperGone
	case <-timer.C:
		h.mu.Lock()
		h.forget(id)
		h.mu.Unlock()
		err = errNoAnswer
	}
	// The answer may have come in just before the end.
	select {
	case a := <-p.ch:
		return a, nil
	default:
		return answer{}, err
	}
}

// Confirm asks the helper to show the Allow/Deny window. true only for the
// helper's Allow; (false, nil) for its Deny. Everything else is an error:
// no helper, a helper that went away or was replaced before it answered,
// an error from it, an answer that is not a boolean, no answer within the
// prompt's timeout and a short grace, a prompt with no timeout or one too
// large for a line.
func (s *Server) Confirm(prompt platform.Prompt) (bool, error) {
	if prompt.Timeout <= 0 {
		return false, errNoTimeout
	}
	a, err := s.roundTrip(opConfirm, func(m *request) { m.Prompt = newWirePrompt(prompt) }, prompt.Timeout+s.grace)
	if err != nil {
		return false, err
	}
	return a.allowed()
}

// allowed is the yes or no of an answer; anything else is an error.
func (a answer) allowed() (bool, error) {
	switch {
	case a.Error != nil && a.Allow == nil && a.Data == nil:
		return false, errors.New(clip(*a.Error))
	case a.Error != nil || a.Data != nil:
		return false, errBadAnswer
	case string(a.Allow) == "true":
		return true, nil
	case string(a.Allow) == "false":
		return false, nil
	}
	return false, errBadAnswer
}

// Login asks the terminal helper to register polkit's text agent for
// caller, in caller's terminal. When it returns nil the agent is there, for
// at most timeout, and done gives the terminal back; done returns once it
// has, or a few seconds later.
func (s *Server) Login(caller platform.ProcessRef, timeout time.Duration) (done func(), err error) {
	h, id, err := s.next()
	if err != nil {
		return nil, errNoTerminal
	}
	end := func() {
		if _, next, err := s.next(); err == nil {
			s.ask(h, next, opLoginDone, func(m *request) { m.LoginID = id }, doneWait)
		}
	}
	a, err := s.ask(h, id, opLogin, func(m *request) {
		m.Login = &wireLogin{PID: caller.PID, Start: caller.Generation, TimeoutMS: timeout.Milliseconds()}
	}, min(timeout, readyWait))
	if err == nil {
		var ready bool
		if ready, err = a.allowed(); ready && err == nil {
			return end, nil
		}
	}
	end() // it may have come up after the wait
	if err == nil {
		err = errBadAnswer
	}
	return nil, err
}

// ShowWarning asks the helper to show the block warning. With no helper,
// or one that can't be written to, the warning is dropped.
func (s *Server) ShowWarning(w platform.Warning) {
	ww := wireWarning(w)
	s.send(opWarn, func(m *request) { m.Warning = &ww })
}

// KnownHosts asks the helper for the text of the user's known_hosts file.
// False when it is unknown: no helper, an error, no answer within 2 s, or
// more data than knownhosts.MaxFileSize. The caller then names a host by
// its key's fingerprint.
func (s *Server) KnownHosts() ([]byte, bool) {
	a, err := s.roundTrip(opKnownHosts, nil, s.hostsWait)
	if err != nil || a.Data == nil || a.Error != nil || a.Allow != nil {
		return nil, false
	}
	if base64.StdEncoding.DecodedLen(len(*a.Data)) > knownhosts.MaxFileSize+2 {
		return nil, false
	}
	data, err := base64.StdEncoding.DecodeString(*a.Data)
	if err != nil || len(data) > knownhosts.MaxFileSize {
		return nil, false
	}
	if data == nil {
		data = []byte{}
	}
	return data, true
}

// clip bounds a helper's error text for the log.
func clip(s string) string {
	const max = 300
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// Handlers are what the helper does for the agent. A nil one answers with
// an error (a warning is dropped).
type Handlers struct {
	// Confirm shows the Allow/Deny window (dialog.Dialog.Confirm).
	Confirm func(platform.Prompt) (bool, error)
	// Warn shows the block warning (session.Notifier.ShowWarning).
	Warn func(platform.Warning)
	// KnownHosts reads the user's known_hosts file.
	KnownHosts func() ([]byte, error)
	// Login registers polkit's text agent for caller in its terminal
	// (terminal.Open) and returns once it is there. It ends when ctx does;
	// done is closed when the terminal is given back.
	Login func(ctx context.Context, caller platform.ProcessRef) (done <-chan struct{}, err error)
}

// Run is the helper's side: it serves the agent's requests on conn until
// the connection ends or ctx does, closes conn and returns why. Each
// confirm and known_hosts runs on its own goroutine, so a window that is
// up does not hold the next request. Run does not wait for those: a window
// still up when the link ends closes at its own timeout, and its answer
// goes nowhere. An Allow is sent only for a handler's
// (true, nil). A refusal (false with no error, or one that is
// platform.ErrDenied, such as the window's own timeout) is sent as a deny.
// Any other error is sent as an error.
func Run(ctx context.Context, conn net.Conn, h Handlers) error {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	defer conn.Close()
	s := &served{h: h, out: lineWriter{conn: conn}, logins: map[uint64]*login{}}
	defer s.endLogins()
	r := bufio.NewReaderSize(conn, 64<<10)
	for {
		line, err := readLine(r, func() int { return maxLine })
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("sessionlink: %w", err)
		}
		var m request
		if err := json.Unmarshal(line, &m); err != nil {
			return fmt.Errorf("sessionlink: a line that is no request: %w", err)
		}
		switch m.Op {
		case opConfirm:
			s.confirm(m)
		case opWarn:
			s.warn(m)
		case opKnownHosts:
			s.knownHosts(m)
		case opLogin:
			s.login(m)
		case opLoginDone:
			s.loginDone(m)
		default:
			s.fail(m.ID, "unknown op "+clip(m.Op))
		}
	}
}

// served is the helper's side of one link: what it does for the agent and
// where its answers go.
type served struct {
	h   Handlers
	out lineWriter

	mu     sync.Mutex
	logins map[uint64]*login // by the id of the request
}

// login is one terminal in use: end asks for it back, and over is closed
// when it is.
type login struct {
	end  context.CancelFunc
	over chan struct{}
}

// login readies the terminal on a goroutine of its own and answers when
// polkit's agent is there.
func (s *served) login(m request) {
	if s.h.Login == nil || m.Login == nil {
		s.fail(m.ID, "this helper can't ask in a terminal")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(m.Login.TimeoutMS)*time.Millisecond)
	l := &login{end: cancel, over: make(chan struct{})}
	s.mu.Lock()
	s.logins[m.ID] = l
	s.mu.Unlock()
	go func() {
		defer func() {
			cancel()
			s.mu.Lock()
			delete(s.logins, m.ID)
			s.mu.Unlock()
			close(l.over)
		}()
		done, err := s.h.Login(ctx, platform.ProcessRef{PID: m.Login.PID, Generation: m.Login.Start})
		if err != nil {
			s.fail(m.ID, err.Error())
			return
		}
		s.reply(answer{ID: m.ID, Allow: boolJSON(true)})
		<-done
	}()
}

// loginDone ends the login the request names and answers when the terminal
// is given back.
func (s *served) loginDone(m request) {
	s.mu.Lock()
	l := s.logins[m.LoginID]
	s.mu.Unlock()
	go func() {
		if l != nil {
			l.end()
			<-l.over
		}
		s.reply(answer{ID: m.ID, Allow: boolJSON(true)})
	}()
}

// endLogins gives every terminal back when the link ends.
func (s *served) endLogins() {
	s.mu.Lock()
	open := slices.Collect(maps.Values(s.logins))
	s.mu.Unlock()
	for _, l := range open {
		l.end()
		<-l.over
	}
}

// reply sends one answer. A link that can't be written to is closed.
func (s *served) reply(a answer) {
	line, err := json.Marshal(a)
	if err != nil {
		return
	}
	if s.out.write(append(line, '\n')) != nil {
		s.out.conn.Close()
	}
}

func (s *served) fail(id uint64, text string) { s.reply(answer{ID: id, Error: &text}) }

// confirm shows the window on a goroutine of its own and sends its answer.
func (s *served) confirm(m request) {
	if s.h.Confirm == nil || m.Prompt == nil {
		s.fail(m.ID, "the session helper can't show a dialog")
		return
	}
	go func() {
		ok, err := s.h.Confirm(m.Prompt.prompt())
		switch {
		case err == nil:
			s.reply(answer{ID: m.ID, Allow: boolJSON(ok)})
		case !ok && errors.Is(err, platform.ErrDenied):
			s.reply(answer{ID: m.ID, Allow: boolJSON(false)})
		default:
			s.fail(m.ID, err.Error())
		}
	}()
}

// warn shows the block warning. It gets no answer.
func (s *served) warn(m request) {
	if s.h.Warn != nil && m.Warning != nil {
		s.h.Warn(platform.Warning(*m.Warning))
	}
}

// knownHosts reads the file on a goroutine of its own and sends it.
func (s *served) knownHosts(m request) {
	if s.h.KnownHosts == nil {
		s.fail(m.ID, "the session helper can't read known_hosts")
		return
	}
	go func() {
		data, err := s.h.KnownHosts()
		switch {
		case err != nil:
			s.fail(m.ID, err.Error())
		case len(data) > knownhosts.MaxFileSize:
			s.fail(m.ID, "known_hosts is too large")
		default:
			text := base64.StdEncoding.EncodeToString(data)
			s.reply(answer{ID: m.ID, Data: &text})
		}
	}()
}

func boolJSON(b bool) json.RawMessage {
	if b {
		return json.RawMessage("true")
	}
	return json.RawMessage("false")
}
