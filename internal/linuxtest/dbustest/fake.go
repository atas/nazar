//go:build linux

package dbustest

import (
	"sync"
	"testing"

	"github.com/godbus/dbus/v5"
)

// Connect opens one connection to the private bus at address, closed at
// cleanup.
func Connect(t testing.TB, address string) *dbus.Conn {
	t.Helper()
	conn, err := dbus.Connect(address)
	if err != nil {
		t.Fatalf("dbustest: connect %s: %v", address, err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// SystemBus opens one connection to the container's own system bus, closed
// at cleanup.
func SystemBus(t testing.TB) *dbus.Conn {
	t.Helper()
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Fatalf("dbustest: system bus: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// OwnName makes conn the owner of name on its bus, for a fake that stands
// in for a system service. The name is released at cleanup; conn stays the
// caller's to close.
func OwnName(t testing.TB, conn *dbus.Conn, name string) {
	t.Helper()
	reply, err := conn.RequestName(name, dbus.NameFlagDoNotQueue)
	if err != nil {
		t.Fatalf("dbustest: RequestName %s: %v", name, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("dbustest: RequestName %s = %v, want primary owner", name, reply)
	}
	t.Cleanup(func() { conn.ReleaseName(name) })
}

// Staller is the switch a fake service embeds to play a service that does
// not answer: after Stall, every call of the method that calls Hold waits
// until Release.
type Staller struct {
	mu      sync.Mutex
	stall   chan struct{} // while non-nil, Hold waits for it to close
	waiting int           // the calls held at the stall
}

// Stall makes every call from now on wait, unanswered, until Release.
func (s *Staller) Stall() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stall == nil {
		s.stall = make(chan struct{})
	}
}

// Release lets the stalled calls through and answers later ones at once.
// Without a Stall it does nothing.
func (s *Staller) Release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stall != nil {
		close(s.stall)
		s.stall = nil
		s.waiting = 0
	}
}

// Waiting is how many calls have arrived and are held at the stall: a test
// uses it to know a call is in flight before it changes what comes next.
func (s *Staller) Waiting() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waiting
}

// Hold is called by the served method first: it returns at once, or after
// Release when the fake is stalled.
func (s *Staller) Hold() {
	s.mu.Lock()
	stall := s.stall
	if stall != nil {
		s.waiting++
	}
	s.mu.Unlock()
	if stall != nil {
		<-stall
	}
}
