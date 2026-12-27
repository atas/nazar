package testutil

import (
	"os/exec"
	"path/filepath"
	"testing"
)

// SignAdHoc signs path ad hoc, never with a real identity, with args as
// more of codesign's options. macOS only.
func SignAdHoc(t testing.TB, path string, args ...string) {
	t.Helper()
	args = append(append([]string{"--force"}, args...), "--sign", "-", path)
	if out, err := exec.Command("/usr/bin/codesign", args...).CombinedOutput(); err != nil {
		t.Fatalf("codesign %s: %v\n%s", path, err, out)
	}
}

// SignBundle writes the Info.plist of the bundle app, whose executable
// Contents/MacOS/<exe> is there already, with the bundle id id, and signs
// it ad hoc.
func SignBundle(t testing.TB, app, id, exe string) {
	t.Helper()
	WriteFile(t, filepath.Join(app, "Contents", "Info.plist"), `<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>`+
		`<key>CFBundleIdentifier</key><string>`+id+`</string><key>CFBundleExecutable</key><string>`+exe+`</string>`+
		`<key>CFBundlePackageType</key><string>APPL</string></dict></plist>`, 0o644)
	SignAdHoc(t, app)
}
