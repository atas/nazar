// Package launchagent is nazar-agent's LaunchAgent on macOS: the plist
// `nazar install` writes, and the watch the running agent keeps on the path
// launchd starts it by, so an upgrade that moves the agent restarts it and
// an agent whose files are gone removes its own LaunchAgent.
package launchagent

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
)

// labelRE: a LaunchAgent label is written into XML and file names.
var labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,127}$`)

// ValidLabel reports whether label can name a LaunchAgent.
func ValidLabel(label string) bool { return labelRE.MatchString(label) }

// PlistPath is the user LaunchAgent plist of label under home.
func PlistPath(home, label string) string {
	return filepath.Join(home, "Library", "LaunchAgents", label+".plist")
}

func programString(program string) []byte {
	var b bytes.Buffer
	b.WriteString("<string>")
	xml.EscapeText(&b, []byte(program))
	b.WriteString("</string>")
	return b.Bytes()
}

// Plist is the user LaunchAgent that starts program at login (spec 4, 12)
// and again whenever it exits with a status other than 0.
func Plist(label, program string) []byte {
	var l bytes.Buffer
	xml.EscapeText(&l, []byte(label))
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + l.String() + `</string>
	<key>ProgramArguments</key>
	<array>
		` + string(programString(program)) + `
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
</dict>
</plist>
`)
}

// maxPlist bounds how much of a plist Remove reads.
const maxPlist = 64 << 10

// ErrNotOurs: the plist is not there, or it starts another program.
var ErrNotOurs = errors.New("no LaunchAgent plist that starts this program")

// Remove is what `nazar uninstall` does for the agent, done by the agent
// itself: it removes label's plist under home and boots the job out of the
// user's launchd domain, which ends the calling process when it is that
// job. Only a plist that starts program is removed; any other is left
// alone: ErrNotOurs, and no launchctl call. Keys, config and Keychain
// items are never touched.
func Remove(home, label, program string, uid int, launchctl func(args ...string) error) error {
	if !ValidLabel(label) {
		return ErrNotOurs
	}
	plist := PlistPath(home, label)
	f, err := os.Open(plist)
	if err != nil {
		return ErrNotOurs
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPlist))
	f.Close()
	if err != nil || !bytes.Contains(b, programString(program)) {
		return ErrNotOurs
	}
	if err := os.Remove(plist); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return launchctl("bootout", "gui/"+strconv.Itoa(uid)+"/"+label)
}
