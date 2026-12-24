package config

import (
	"strings"
	"testing"
)

// With Env.AgentSocket set (the Linux system agent) the socket is where the
// agent says, and a file that names another place is refused: the agent
// would bind where a file told it to.
func TestAgentSocketFromEnv(t *testing.T) {
	const sock = "/run/nazar/1000/agent.sock"
	fixed := Env{Home: env.Home, AgentSocket: sock}

	if c := Default(fixed); c.SSHAgent.Socket != sock {
		t.Errorf("default config: socket %s, want %s", c.SSHAgent.Socket, sock)
	}
	for _, src := range []string{
		hdr,
		hdr + "ssh_agent:\n  keys: {}\n",
		hdr + "ssh_agent:\n  socket: " + sock + "\n",
		hdr + "ssh_agent:\n  socket: /run/nazar/1000/./x/../agent.sock\n",
	} {
		c, probs := Parse([]byte(src), fixed)
		if probs.HasErrors() {
			t.Errorf("%q: %s", src, probs.Error())
			continue
		}
		if c.SSHAgent.Socket != sock {
			t.Errorf("%q: socket %s, want %s", src, c.SSHAgent.Socket, sock)
		}
	}
	for _, other := range []string{"/tmp/a.sock", "~/.nazar/run/agent.sock", "/run/nazar/1001/agent.sock", "/run/nazar/1000/agent.sock2"} {
		c, probs := Parse([]byte(hdr+"ssh_agent:\n  socket: "+other+"\n"), fixed)
		if c != nil || !probs.HasErrors() {
			t.Errorf("socket %s was accepted", other)
			continue
		}
		msg := probs.Error()
		if !strings.Contains(msg, "ssh_agent.socket") || !strings.Contains(msg, "can't be set on Linux") || !strings.Contains(msg, sock) {
			t.Errorf("socket %s: %s", other, msg)
		}
	}
}

// With no AgentSocket nothing changes: the default is under the home and
// the file may choose.
func TestAgentSocketUnsetKeepsTheFilesChoice(t *testing.T) {
	c, _ := mustParse(t, hdr)
	if want := env.Home + "/.nazar/run/agent.sock"; c.SSHAgent.Socket != want {
		t.Errorf("default socket %s, want %s", c.SSHAgent.Socket, want)
	}
	c, _ = mustParse(t, hdr+"ssh_agent:\n  socket: /tmp/a.sock\n")
	if c.SSHAgent.Socket != "/tmp/a.sock" {
		t.Errorf("socket %s", c.SSHAgent.Socket)
	}
}
