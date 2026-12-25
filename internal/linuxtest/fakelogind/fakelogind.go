//go:build linux

// Package fakelogind stands in for systemd-logind on a private test bus
// (internal/linuxtest/dbustest): it owns org.freedesktop.login1 and serves
// the parts of the Manager, User and Session interfaces that
// core/platform/linux/session reads, with switches for what a test wants
// to happen (the screen locks, the user has no Display, the Display is a
// tty login, no graphical session at all). Test-only code; nothing in it
// ships.
package fakelogind

import (
	"fmt"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/prop"

	"github.com/atas/nazar/core/platform/linux/logind"
	"github.com/atas/nazar/internal/linuxtest/dbustest"
)

// The user's sessions. TTYSession is the console login the graphical
// session was started from (active, type tty); GraphicalSession is the
// user's display (active, type wayland); X11Session is a second graphical
// session that is not active. The fake lists them in that order: tty,
// x11, wayland, so that a reader that takes the first graphical session
// without looking at Active picks the wrong one. User.Display names
// GraphicalSession until SetNoDisplay or SetDisplay.
const (
	TTYSession       = "c1"
	GraphicalSession = "c2"
	X11Session       = "c3"
)

// sessionRef is logind's (so): a session id and its object path.
type sessionRef struct {
	ID   string
	Path dbus.ObjectPath
}

// sessionSpec is what the fake knows about one session.
type sessionSpec struct {
	id     string
	typ    string
	active bool
}

var sessions = []sessionSpec{
	{TTYSession, "tty", true},
	{X11Session, "x11", false},
	{GraphicalSession, "wayland", true},
}

// Logind is the running fake.
type Logind struct {
	t        testing.TB
	conn     *dbus.Conn
	uid      int
	user     *prop.Properties
	props    map[string]*prop.Properties // per session id
	userPath dbus.ObjectPath

	// Stall makes every Manager.GetUser from now on wait, unanswered,
	// until Release: a logind that does not answer. Release also runs at
	// cleanup.
	dbustest.Staller
}

// SessionPath is the object path logind gives session id.
func SessionPath(id string) dbus.ObjectPath {
	return dbus.ObjectPath("/org/freedesktop/login1/session/_3" + id)
}

// UserPath is the object path logind gives the user with uid.
func UserPath(uid int) dbus.ObjectPath {
	return dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/login1/user/_%d", uid))
}

// manager serves org.freedesktop.login1.Manager.
type manager struct{ l *Logind }

// GetUser is Manager.GetUser(u uid) -> o.
func (m manager) GetUser(uid uint32) (dbus.ObjectPath, *dbus.Error) {
	m.l.Hold()
	if int(uid) != m.l.uid {
		return "", dbus.NewError("org.freedesktop.login1.NoSuchUser", []any{fmt.Sprintf("No user %d known or logged in", uid)})
	}
	return m.l.userPath, nil
}

// GetSession is Manager.GetSession(s id) -> o.
func (m manager) GetSession(id string) (dbus.ObjectPath, *dbus.Error) {
	if _, ok := m.l.props[id]; !ok {
		return "", dbus.NewError("org.freedesktop.login1.NoSuchSession", []any{"No session '" + id + "' known"})
	}
	return SessionPath(id), nil
}

// Serve owns org.freedesktop.login1 on conn (a connection to a private
// bus) and serves a user with uid whose Display is GraphicalSession. The
// name is released at cleanup; conn stays the caller's to close.
func Serve(t testing.TB, conn *dbus.Conn, uid int) *Logind {
	t.Helper()
	l := &Logind{t: t, conn: conn, uid: uid, props: map[string]*prop.Properties{}, userPath: UserPath(uid)}

	if err := conn.Export(manager{l}, logind.ManagerPath, logind.ManagerIface); err != nil {
		t.Fatalf("fakelogind: export Manager: %v", err)
	}
	l.exportUser(l.exportSessions())

	dbustest.OwnName(t, conn, logind.Name)
	t.Cleanup(l.Release) // before the name is released
	return l
}

// exportSessions serves the sessions and returns their refs. Session
// properties never emit on their own: the fake emits PropertiesChanged
// itself, so a test can choose between a signal that carries the value and
// one that only invalidates it.
func (l *Logind) exportSessions() []sessionRef {
	l.t.Helper()
	refs := make([]sessionRef, 0, len(sessions))
	for _, s := range sessions {
		refs = append(refs, sessionRef{s.id, SessionPath(s.id)})
		p, err := prop.Export(l.conn, SessionPath(s.id), prop.Map{
			logind.SessionIface: {
				"Id":   {Value: s.id, Emit: prop.EmitConst},
				"Type": {Value: s.typ, Emit: prop.EmitConst},
				"User": {Value: struct {
					UID  uint32
					Path dbus.ObjectPath
				}{uint32(l.uid), l.userPath}, Emit: prop.EmitConst},
				"Active":     {Value: s.active, Emit: prop.EmitFalse},
				"LockedHint": {Value: false, Emit: prop.EmitFalse},
			},
		})
		if err != nil {
			l.t.Fatalf("fakelogind: export session %s: %v", s.id, err)
		}
		l.props[s.id] = p
	}
	return refs
}

// exportUser serves the user, whose sessions are refs. As logind: a change
// of Display emits PropertiesChanged with the value; Sessions emits nothing
// (the Manager's SessionNew and SessionRemoved say so instead, see
// EmitSessionNew). A test that wants a logind that does emit for Sessions
// uses EmitUserInvalidated.
func (l *Logind) exportUser(refs []sessionRef) {
	l.t.Helper()
	user, err := prop.Export(l.conn, l.userPath, prop.Map{
		logind.UserIface: {
			"Display":  {Value: sessionRef{GraphicalSession, SessionPath(GraphicalSession)}, Emit: prop.EmitTrue},
			"Sessions": {Value: refs, Emit: prop.EmitFalse},
		},
	})
	if err != nil {
		l.t.Fatalf("fakelogind: export user: %v", err)
	}
	l.user = user
}

// Stop makes the fake leave the bus (it gives org.freedesktop.login1 up),
// as logind does when it is stopped or restarted. A new Serve on another
// connection to the same bus is then the restarted logind: it knows the
// same sessions and, like logind, starts with every LockedHint false.
func (l *Logind) Stop() {
	l.Release()
	if _, err := l.conn.ReleaseName(logind.Name); err != nil {
		l.t.Fatalf("fakelogind: ReleaseName %s: %v", logind.Name, err)
	}
}

// EmitSessionNew emits Manager.SessionNew for session id (one of the
// constants above), as logind does when a session is created.
func (l *Logind) EmitSessionNew(id string) { l.emitManager("SessionNew", id) }

// EmitSessionRemoved emits Manager.SessionRemoved for session id (one of
// the constants above), as logind does when a session ends. The fake keeps
// serving the session: what the reader finds next is set with SetDisplay,
// SetActive and the others.
func (l *Logind) EmitSessionRemoved(id string) { l.emitManager("SessionRemoved", id) }

// emitManager emits one of the Manager's session signals, (so): the id
// and the session's object path.
func (l *Logind) emitManager(member, id string) {
	l.emit(logind.ManagerPath, logind.ManagerIface+"."+member, id, SessionPath(id))
}

// emit emits the signal member (interface.Name) on path.
func (l *Logind) emit(path dbus.ObjectPath, member string, args ...any) {
	l.t.Helper()
	if err := l.conn.Emit(path, member, args...); err != nil {
		l.t.Fatalf("fakelogind: emit %s on %s: %v", member, path, err)
	}
}

// set sets the property name of session id and emits PropertiesChanged
// with the new value, as logind does.
func (l *Logind) set(id, name string, v any) {
	l.t.Helper()
	l.props[id].SetMust(logind.SessionIface, name, v)
	l.emit(SessionPath(id), logind.PropsIface+".PropertiesChanged", logind.SessionIface, map[string]dbus.Variant{name: dbus.MakeVariant(v)}, []string{})
}

// SetLocked sets the display session's LockedHint, which emits
// PropertiesChanged with the new value, as logind does when the lock
// screen reports its state.
func (l *Logind) SetLocked(locked bool) { l.SetLockedOn(GraphicalSession, locked) }

// SetLockedOn sets the LockedHint of session id (one of the constants
// above) and emits PropertiesChanged with the new value.
func (l *Logind) SetLockedOn(id string, locked bool) { l.set(id, "LockedHint", locked) }

// SetLockedInvalidating sets the display session's LockedHint but the
// PropertiesChanged it emits only invalidates the property: the reader
// has to ask logind for the value.
func (l *Logind) SetLockedInvalidating(locked bool) {
	l.props[GraphicalSession].SetMust(logind.SessionIface, "LockedHint", locked)
	l.emit(SessionPath(GraphicalSession), logind.PropsIface+".PropertiesChanged", logind.SessionIface, map[string]dbus.Variant{}, []string{"LockedHint"})
}

// EmitLock emits the display session's Lock signal, as logind does for
// `loginctl lock-session` or on suspend.
func (l *Logind) EmitLock() { l.EmitLockOn(GraphicalSession) }

// EmitUnlock emits the display session's Unlock signal.
func (l *Logind) EmitUnlock() { l.emit(SessionPath(GraphicalSession), logind.SessionIface+".Unlock") }

// EmitLockOn emits the Lock signal of session id (one of the constants
// above): a lock of a session that is not the user's display.
func (l *Logind) EmitLockOn(id string) { l.emit(SessionPath(id), logind.SessionIface+".Lock") }

// SetDisplay points the user's Display at session id (one of the constants
// above), which emits PropertiesChanged on the user as logind does when it
// elects another display session: the tty login when no graphical session
// is left, or a new graphical session after the user logged out and in.
func (l *Logind) SetDisplay(id string) {
	l.user.SetMust(logind.UserIface, "Display", sessionRef{id, SessionPath(id)})
}

// EmitUserInvalidated emits PropertiesChanged on the user that only
// invalidates the named User properties ("IdleHint", "Sessions"), as
// logind does for a property whose value it does not send along.
func (l *Logind) EmitUserInvalidated(names ...string) {
	l.emit(l.userPath, logind.PropsIface+".PropertiesChanged", logind.UserIface, map[string]dbus.Variant{}, names)
}

// SetNoDisplay clears the user's Display, as logind reports for a user
// whose display session it has not marked (the sessions list stays).
func (l *Logind) SetNoDisplay() {
	l.user.SetMust(logind.UserIface, "Display", sessionRef{"", dbus.ObjectPath("/")})
}

// SetNoGraphicalSession makes every graphical session inactive, so the
// user has only the tty: no session to read the lock state from.
func (l *Logind) SetNoGraphicalSession() {
	for _, s := range sessions {
		if s.typ != "tty" {
			l.SetActive(s.id, false)
		}
	}
}

// SetActive sets whether session id (one of the constants above) is the
// active one on its seat and emits PropertiesChanged with the new value,
// as logind does when the user switches to it or away from it.
func (l *Logind) SetActive(id string, active bool) { l.set(id, "Active", active) }
