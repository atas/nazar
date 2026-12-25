package control

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/atas/nazar/core/unixsock"
)

const (
	dialTimeout      = 3 * time.Second
	defaultMaxObject = 4 << 20
)

// PeerVerifier checks that the process listening on the control socket is
// nazar-agent before the CLI sends anything. The CLI's own verifier adds a
// code-signature check; SameUserVerifier is the baseline every build runs.
type PeerVerifier interface {
	VerifyPeer(c *net.UnixConn) error
}

// SameUserVerifier accepts a peer running as the current user.
type SameUserVerifier struct{}

func (SameUserVerifier) VerifyPeer(c *net.UnixConn) error { return unixsock.RequireSameUser(c) }

// SelfError is a PeerVerifier's refusal that is about this CLI, not about
// the peer: Do reports Err as it is, without saying the peer is not
// nazar-agent.
type SelfError struct{ Err error }

func (e *SelfError) Error() string { return e.Err.Error() }
func (e *SelfError) Unwrap() error { return e.Err }

// VerifierFunc adapts a function to PeerVerifier.
type VerifierFunc func(c *net.UnixConn) error

func (f VerifierFunc) VerifyPeer(c *net.UnixConn) error { return f(c) }

// Client talks to the control socket.
type Client struct {
	Socket string
	// Verifier must accept the listening process before the request is
	// sent; a Client without one refuses to talk at all.
	Verifier PeerVerifier
	// MaxObject bounds one reply line (default 4 MiB).
	MaxObject int
}

// Do sends req and calls fn for every reply object except a trailing
// Problem, which is returned as a *Problem error; an error from fn stops
// the stream and is returned as is. Connection failures are a *Problem with
// code "unavailable", a peer the Verifier rejects or a malformed reply a
// *Problem with code "error". Do returns nil once ctx ends (the user left a
// --follow stream).
func (c *Client) Do(ctx context.Context, req Request, fn func(kind string, raw json.RawMessage) error) error {
	if c.Verifier == nil {
		return NewProblem(CodeError, "control: no peer verifier configured")
	}
	if fn == nil {
		fn = func(string, json.RawMessage) error { return nil }
	}
	conn, err := c.connect(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := send(conn, req); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return err
	}
	return c.readReplies(ctx, conn, fn)
}

// connect dials the socket and has the Verifier accept the process
// listening on it; a connection that is refused is closed.
func (c *Client) connect(ctx context.Context) (*net.UnixConn, error) {
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, NewProblem(CodeUnavailable, "nazar-agent isn't running (cannot connect to %s: %v); run `nazar install`", c.Socket, err)
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return nil, NewProblem(CodeError, "control: %s is not a unix socket", c.Socket)
	}
	if err := c.Verifier.VerifyPeer(uc); err != nil {
		uc.Close()
		var self *SelfError
		if errors.As(err, &self) {
			return nil, NewProblem(CodeError, "%v", self.Err)
		}
		return nil, NewProblem(CodeError, "the process listening on %s is not nazar-agent: %v", c.Socket, err)
	}
	return uc, nil
}

// send writes req as the connection's one request.
func send(conn net.Conn, req Request) error {
	req.TypeMeta = Meta(KindRequest)
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return NewProblem(CodeUnavailable, "control: sending request: %v", err)
	}
	return nil
}

// readReplies reads the reply objects until the server is done, checks
// each one's API version and kind and hands it to fn; a Problem ends the
// stream and is returned. It returns nil once ctx ends.
func (c *Client) readReplies(ctx context.Context, conn net.Conn, fn func(kind string, raw json.RawMessage) error) error {
	max := c.MaxObject
	if max <= 0 {
		max = defaultMaxObject
	}
	br := bufio.NewReaderSize(conn, 64*1024)
	for {
		raw, err := readLine(br, max)
		if err != nil {
			switch {
			case errors.Is(err, io.EOF) && len(raw) == 0:
				return nil // the server is done
			case errors.Is(err, io.EOF):
				return NewProblem(CodeError, "control: reply ended in the middle of an object")
			case errors.Is(err, errLineTooLong):
				return NewProblem(CodeError, "control: reply object exceeds %d bytes", max)
			case ctx.Err() != nil:
				return nil
			}
			return NewProblem(CodeError, "control: reading reply: %v", err)
		}
		var meta TypeMeta
		if err := json.Unmarshal(raw, &meta); err != nil {
			return NewProblem(CodeError, "control: bad reply: %v", err)
		}
		if meta.APIVersion != APIVersion {
			return NewProblem(CodeError, "control: reply has apiVersion %q; this CLI understands %s", meta.APIVersion, APIVersion)
		}
		if meta.Kind == "" {
			return NewProblem(CodeError, "control: reply object has no kind")
		}
		if meta.Kind == KindProblem {
			var p Problem
			if err := json.Unmarshal(raw, &p); err != nil {
				return NewProblem(CodeError, "control: bad problem: %v", err)
			}
			return &p
		}
		if err := fn(meta.Kind, raw); err != nil {
			return err
		}
	}
}

var errLineTooLong = errors.New("line too long")

// readLine returns the next newline-terminated line (newline included) of
// at most max bytes. At EOF it returns what was read with io.EOF; a line
// beyond max is errLineTooLong.
func readLine(br *bufio.Reader, max int) (json.RawMessage, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > max {
			return nil, errLineTooLong
		}
		if err == nil {
			return line, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

// Call sends req and decodes the one reply object, which must be of the
// given kind, into out (a pointer to that kind's struct). No object, more
// than one, or one of another kind is an error.
func (c *Client) Call(ctx context.Context, req Request, kind string, out any) error {
	got := false
	err := c.Do(ctx, req, func(k string, raw json.RawMessage) error {
		if got && k == kind {
			return NewProblem(CodeError, "control: more than one %s in reply", kind)
		}
		got = true
		return DecodeReply(kind, k, raw, out)
	})
	if err != nil {
		return err
	}
	if !got {
		return NewProblem(CodeError, "control: no %s in reply", kind)
	}
	return nil
}

// DecodeReply decodes raw, one reply object of the given kind, into out (a
// pointer to the struct of the kind want). A reply of another kind and one
// that does not decode are errors.
func DecodeReply(want, kind string, raw json.RawMessage, out any) error {
	if kind != want {
		return NewProblem(CodeError, "control: expected a %s reply, got %s", want, kind)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return NewProblem(CodeError, "control: bad %s reply: %v", want, err)
	}
	return nil
}
