package linuxfiles

import (
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// unitKeys parses a unit file into "Section.Key=value" lines, in order.
// Comments and empty lines are dropped.
func unitKeys(t *testing.T, data []byte) []string {
	t.Helper()
	var out []string
	section := ""
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = line[1 : len(line)-1]
		case strings.HasSuffix(line, "\\"):
			t.Fatalf("a continued line: %q", line)
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok || section == "" {
				t.Fatalf("not a key: %q", line)
			}
			out = append(out, section+"."+strings.TrimSpace(k)+"="+strings.TrimSpace(v))
		}
	}
	return out
}

// The agent's unit has exactly these keys and no other. nazar run compares
// a program's mount namespace and root with the agent's, and watches the
// agent's mountinfo, so any option that gives the service a mount namespace
// of its own (ProtectSystem, ProtectHome, PrivateTmp, PrivateDevices,
// ReadOnlyPaths, ReadWritePaths, InaccessiblePaths, BindPaths,
// TemporaryFileSystem, RootDirectory) would break every run. StateDirectory
// would give /var/lib/nazar/<uid> to nazar:nazar at every start and take the
// user's group off it. A second capability would be more privilege than the
// agent needs. A new key is added here only with that in mind.
//
// The hardening keys are the ones systemd makes from a system call filter
// alone (seccomp), with no namespace: the agent holds CAP_SYS_PTRACE, and
// with these a bug in it can't call ptrace or process_vm_writev (it reads
// with process_vm_readv, which stays allowed: TestAgentNeverCallsPtrace),
// run a 32-bit system call the filter was not written for, or make a
// namespace.
func TestAgentUnitHasExactlyItsKeys(t *testing.T) {
	want := []string{
		"Unit.Description=nazar agent for uid %i (SSH keys, secrets and credentials in the TPM)",
		"Unit.After=dbus.socket",
		"Service.ExecStart=/usr/lib/nazar/nazar-agent %i",
		"Service.User=nazar",
		"Service.Group=nazar",
		"Service.SupplementaryGroups=tss",
		"Service.AmbientCapabilities=CAP_SYS_PTRACE",
		"Service.CapabilityBoundingSet=CAP_SYS_PTRACE",
		"Service.NoNewPrivileges=yes",
		"Service.LimitCORE=0",
		"Service.SystemCallFilter=~ptrace process_vm_writev",
		"Service.SystemCallArchitectures=native",
		"Service.RestrictNamespaces=yes",
		"Service.LockPersonality=yes",
		"Service.RestrictSUIDSGID=yes",
		"Service.RestrictRealtime=yes",
		"Service.UMask=0027",
		"Service.RuntimeDirectory=nazar/%i",
		"Service.RuntimeDirectoryMode=0711",
		"Service.Restart=on-failure",
		"Service.RestartSec=2",
		"Install.WantedBy=multi-user.target",
	}
	got := unitKeys(t, AgentUnit)
	if !slices.Equal(got, want) {
		t.Fatalf("the agent's unit:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Named one by one as well, so the reason is in the failure.
	for _, key := range []string{"ProtectSystem", "ProtectHome", "PrivateTmp", "PrivateDevices", "PrivateMounts", "ReadOnlyPaths", "ReadWritePaths",
		"InaccessiblePaths", "BindPaths", "BindReadOnlyPaths", "TemporaryFileSystem", "RootDirectory", "RootImage", "MountAPIVFS", "StateDirectory",
		"ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "ProtectControlGroups", "ProtectProc", "ProtectClock", "ProtectHostname",
		"PrivateUsers", "PrivateNetwork", "PrivateIPC", "PrivatePIDs", "DynamicUser"} {
		if strings.Contains(string(AgentUnit), "\n"+key+"=") {
			t.Errorf("the agent's unit sets %s: nazar run compares mount namespaces, and StateDirectory would re-own the state folder", key)
		}
	}
	if n := strings.Count(string(AgentUnit), "CAP_"); n != 2 || strings.Count(string(AgentUnit), "CAP_SYS_PTRACE") != 2 {
		t.Errorf("the agent's unit names a capability %d times; want CAP_SYS_PTRACE twice and no other", n)
	}
	if strings.Contains(string(AgentUnit), "User=root") {
		t.Error("the agent's unit runs as root")
	}
}

// The unit's filter kills the agent at a ptrace or process_vm_writev call,
// so no source of the agent, the CLI or the core may make one: neither
// through a wrapper nor by number, and no child is started traced. Reading
// (process_vm_readv) is what the agent does and what the filter leaves.
func TestAgentNeverCallsPtrace(t *testing.T) {
	filter := ""
	for _, k := range unitKeys(t, AgentUnit) {
		if v, ok := strings.CutPrefix(k, "Service.SystemCallFilter="); ok {
			filter = v
		}
	}
	if filter != "~ptrace process_vm_writev" {
		t.Fatalf("SystemCallFilter=%q: a deny-list of ptrace and process_vm_writev, and nothing the agent calls", filter)
	}
	if strings.Contains(filter, "readv") || strings.Contains(filter, "@") {
		t.Fatalf("SystemCallFilter=%q denies process_vm_readv or a whole group", filter)
	}
	// Whole words: CAP_SYS_PTRACE and capSysPtrace name the capability.
	banned := regexp.MustCompile(`\b(Ptrace\w*|ProcessVMWritev|SYS_PTRACE|SYS_PROCESS_VM_WRITEV)\b`)
	for _, root := range []string{"../../core", "../../cmd", "../../bridge", "../../internal"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for n, line := range strings.Split(string(data), "\n") {
				code, _, _ := strings.Cut(line, "//")
				if b := banned.FindString(code); b != "" {
					t.Errorf("%s:%d names %s: the agent's unit kills a process that calls ptrace or process_vm_writev", path, n+1, b)
				}
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}

func TestSessionUnit(t *testing.T) {
	want := []string{
		"Unit.Description=nazar session helper (dialogs and notifications in your session)",
		"Unit.PartOf=graphical-session.target",
		"Unit.After=graphical-session.target",
		"Unit.ConditionUser=!root", // it exits 1 for root, and would be started again without end
		"Service.ExecStart=/usr/lib/nazar/nazar-agent session",
		"Service.Restart=on-failure",
		"Service.RestartSec=2",
		"Service.RestartPreventExitStatus=203", // after an uninstall the program is gone
		"Install.WantedBy=graphical-session.target",
	}
	if got := unitKeys(t, SessionUnit); !slices.Equal(got, want) {
		t.Fatalf("the helper's unit:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// The agent's sockets are gone while it restarts. A condition on one
	// fails then, and systemd does not start such a unit again: the
	// session would have no helper until the next login.
	if strings.Contains(string(SessionUnit), "/run/nazar") {
		t.Error("the helper's unit has a condition on the agent's run folder")
	}
}

// The terminal helper is wanted by default.target, which the user's first
// login reaches, over ssh too. Nothing in its unit is a desktop's.
func TestTerminalUnit(t *testing.T) {
	want := []string{
		"Unit.Description=nazar terminal helper (asks for your password where there is no desktop)",
		"Unit.ConditionUser=!root",
		"Service.ExecStart=/usr/lib/nazar/nazar-agent terminal",
		"Service.Restart=on-failure",
		"Service.RestartSec=2",
		"Service.RestartPreventExitStatus=203", // after an uninstall the program is gone
		"Service.LimitCORE=0",
		"Install.WantedBy=default.target",
	}
	if got := unitKeys(t, TerminalUnit); !slices.Equal(got, want) {
		t.Fatalf("the terminal helper's unit:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The autostart entry names systemctl by its absolute path, never a PATH
// lookup, and starts the helper's unit, so the helper runs as it does where
// the target starts it.
func TestSessionAutostart(t *testing.T) {
	const want = `[Desktop Entry]
Type=Application
Name=nazar session helper
Comment=Starts nazar-session.service at login where the desktop does not start graphical-session.target
Exec=/usr/bin/systemctl --user start nazar-session.service
Terminal=false
`
	if string(SessionAutostart) != want {
		t.Fatalf("autostart entry:\n%s\nwant:\n%s", SessionAutostart, want)
	}
}

// The action as shipped has one owner, the nazar system user. An owner may
// pass the prompt's text to polkit, so a person among the owners could raise
// a password prompt that says whatever their program wants (THREAT-MODEL
// 7.12). Nothing fills in or adds an owner at install: this is the file
// that goes on the machine.
func TestPolicyOwnerIsNazarAlone(t *testing.T) {
	var doc struct {
		Actions []struct {
			ID          string `xml:"id,attr"`
			Annotations []struct {
				Key   string `xml:"key,attr"`
				Value string `xml:",chardata"`
			} `xml:"annotate"`
		} `xml:"action"`
	}
	if err := xml.Unmarshal(Policy, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Actions) != 1 || doc.Actions[0].ID != "dev.nazar.authenticate" {
		t.Fatalf("actions: %+v", doc.Actions)
	}
	var owners []string
	for _, an := range doc.Actions[0].Annotations {
		if an.Key != "org.freedesktop.policykit.owner" {
			t.Errorf("an annotation nazar does not set: %s", an.Key)
			continue
		}
		owners = append(owners, strings.Fields(an.Value)...)
	}
	if !slices.Equal(owners, []string{"unix-user:nazar"}) {
		t.Fatalf("the action's owners are %q, want unix-user:nazar alone", owners)
	}
	if n := strings.Count(string(Policy), "unix-"); n != 1 {
		t.Errorf("the policy names %d identities, want one", n)
	}
	if strings.Contains(string(Policy), "@") {
		t.Error("a placeholder is left in the policy")
	}
}

// What is embedded is what the folder holds.
func TestEmbeddedFilesAreTheFiles(t *testing.T) {
	for name, got := range map[string][]byte{
		"dev.nazar.authenticate.policy": Policy,
		"70-nazar-tpm.rules":            UdevRule,
		AgentUnitName:                   AgentUnit,
		SessionUnitName:                 SessionUnit,
		TerminalUnitName:                TerminalUnit,
		"nazar-session.desktop":         SessionAutostart,
	} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != string(got) || len(got) == 0 {
			t.Errorf("%s: the embedded bytes differ from the file", name)
		}
	}
	if string(UdevRule) != "KERNEL==\"tpmrm[0-9]*\", SUBSYSTEM==\"tpmrm\", GROUP=\"tss\", MODE=\"0660\"\n" {
		t.Errorf("udev rule: %s", UdevRule)
	}
}
