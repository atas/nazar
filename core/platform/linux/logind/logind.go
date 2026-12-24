//go:build linux

// Package logind is what nazar's clients of systemd-logind share: its names
// on the system bus and one property read. The login gate asks it whose
// session a polkit subject is (polkit), the lock state comes from it
// (session), and the tests' stand-in serves the same names.
package logind

import (
	"context"
	"fmt"

	"github.com/godbus/dbus/v5"
)

const (
	Name         = "org.freedesktop.login1"
	ManagerPath  = dbus.ObjectPath("/org/freedesktop/login1")
	ManagerIface = "org.freedesktop.login1.Manager"
	UserIface    = "org.freedesktop.login1.User"
	SessionIface = "org.freedesktop.login1.Session"
	PropsIface   = "org.freedesktop.DBus.Properties"
)

// Property reads one property of obj into out, within ctx.
func Property(ctx context.Context, obj dbus.BusObject, iface, name string, out any) error {
	var v dbus.Variant
	if err := obj.CallWithContext(ctx, PropsIface+".Get", 0, iface, name).Store(&v); err != nil {
		return fmt.Errorf("%s.%s: %w", iface, name, err)
	}
	if err := dbus.Store([]any{v.Value()}, out); err != nil {
		return fmt.Errorf("%s.%s: %w", iface, name, err)
	}
	return nil
}
