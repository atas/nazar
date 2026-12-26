//go:build linux

// Package fakepolkitd stands in for polkitd on a private test bus
// (internal/linuxtest/dbustest): it owns org.freedesktop.PolicyKit1 and
// answers the Authority's methods as the test says, for the answers the
// container's real polkitd cannot be made to give. Test-only code; nothing
// in it ships.
package fakepolkitd

import (
	"testing"

	"github.com/godbus/dbus/v5"

	"github.com/atas/nazar/core/platform/linux/polkit"
	"github.com/atas/nazar/internal/linuxtest/dbustest"
)

// Reply is CheckAuthorization's return value, (bba{ss}).
type Reply struct {
	IsAuthorized bool
	IsChallenge  bool
	Details      map[string]string
}

// Serve answers on conn as polkitd, with the method table given
// (CheckAuthorization, CancelCheckAuthorization). The name is released at
// cleanup; conn stays the caller's to close.
func Serve(t testing.TB, conn *dbus.Conn, methods map[string]any) {
	t.Helper()
	if err := conn.ExportMethodTable(methods, polkit.ObjectPath, polkit.Iface); err != nil {
		t.Fatalf("fakepolkitd: export the Authority: %v", err)
	}
	dbustest.OwnName(t, conn, polkit.BusName)
}
