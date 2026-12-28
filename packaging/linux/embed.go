// Package linuxfiles holds the files `nazar install --system` puts on a
// Linux machine, embedded in the CLI. It is portable, as the install code
// that uses it is, so its tests run on every OS.
package linuxfiles

import _ "embed"

// The names the units have on the machine.
const (
	// AgentUnitName is the agent's template unit. An instance is named
	// after the uid it serves: nazar-agent@1000.service.
	AgentUnitName = "nazar-agent@.service"
	// SessionUnitName is the session helper's user unit.
	SessionUnitName = "nazar-session.service"
	// TerminalUnitName is the terminal helper's user unit.
	TerminalUnitName = "nazar-terminal.service"
)

// Policy is the polkit action. Its only owner is unix-user:nazar, the
// system user the agent runs as: polkitd takes a prompt's text only from
// an owner, so no person's program can raise a prompt that looks like
// nazar's.
//
//go:embed dev.nazar.authenticate.policy
var Policy []byte

// UdevRule gives the tss group /dev/tpmrm0.
//
//go:embed 70-nazar-tpm.rules
var UdevRule []byte

// AgentUnit is the system unit that runs nazar-agent for one user as the
// nazar system user (design 15.1).
//
//go:embed nazar-agent@.service
var AgentUnit []byte

// SessionUnit is the user unit that runs the session helper in a desktop
// session (design 15.4).
//
//go:embed nazar-session.service
var SessionUnit []byte

// TerminalUnit is the user unit that runs the terminal helper from the
// user's first login, desktop or not.
//
//go:embed nazar-terminal.service
var TerminalUnit []byte

// SessionAutostart is the XDG autostart entry that starts SessionUnit at
// login on desktops that run autostart entries and never activate
// graphical-session.target (Xfce, MATE, older Cinnamon, i3 with dex).
//
//go:embed nazar-session.desktop
var SessionAutostart []byte
