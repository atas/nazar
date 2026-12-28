//go:build linux && nazartest

package main

// The nazartest build's outside things, for the end-to-end test
// (test/linux/e2e). Both modes take the served user's home from
// NAZAR_TEST_HOME. The agent takes the three folders of the system layout,
// a software TPM, the bus a fake logind is on and the polkit subject (a
// process of the test user) from NAZAR_TEST_* variables, and stops when
// its stdin closes: the test runs as another user and can't signal it. The
// helper takes the folders, the dialog program and the session bus from
// them. polkit is still the system bus's: the test image's polkitd, with
// the test polkit agent answering for the subject.
//
// The start checks are the release build's: this agent too refuses root,
// the served user and a start without CAP_SYS_PTRACE, and the install
// record must be root's. Nothing here is in the release build
// (seams_release.go), and this binary is not the agent an install records,
// so it gains nothing against a real one.

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/godbus/dbus/v5"
	"github.com/google/go-tpm/tpm2/transport/linuxudstpm"

	"github.com/atas/nazar/core/aws"
	"github.com/atas/nazar/core/layout"
	"github.com/atas/nazar/core/platform/linux/desktop"
	"github.com/atas/nazar/core/platform/linux/dialog"
	"github.com/atas/nazar/core/platform/linux/polkit"
	"github.com/atas/nazar/core/platform/linux/procfs"
)

const (
	envHome    = "NAZAR_TEST_HOME"        // the served user's home, in place of the user database's
	envState   = "NAZAR_TEST_STATE"       // the state folder, in place of /var/lib/nazar/<uid>
	envRun     = "NAZAR_TEST_RUN"         // the run folder, in place of /run/nazar/<uid>
	envLib     = "NAZAR_TEST_LIB"         // the lib folder, in place of /usr/lib/nazar
	envSwtpm   = "NAZAR_TEST_SWTPM"       // the swtpm command socket
	envLogind  = "NAZAR_TEST_LOGIND_BUS"  // the bus address logind is on
	envSubject = "NAZAR_TEST_POLKIT_PID"  // the polkit subject: a process of the served user, or subjectLogind
	envApps    = "NAZAR_TEST_APPS"        // one more data dir for desktop entries
	envSession = "NAZAR_TEST_SESSION_BUS" // helper: the bus the notification server is on
	envDialog  = "NAZAR_TEST_DIALOG"      // helper: the dialog program, run as zenity
	// The Roles Anywhere endpoint and the PEM file of the roots that sign
	// its certificate (core/aws/awstest), both or neither: without them
	// the daemon's AWS client is AWS itself, as in the release build.
	envAWSEndpoint = "NAZAR_TEST_AWS_ENDPOINT"
	envAWSRoots    = "NAZAR_TEST_AWS_ROOTS"

	// subjectLogind as envSubject: the user's session as logind has it, as
	// in the release build.
	subjectLogind = "logind"
)

func init() {
	real := systemFor
	systemFor = func(uid int) layout.System {
		sys := layout.System{State: os.Getenv(envState), Run: os.Getenv(envRun), Lib: os.Getenv(envLib)}
		if sys.State == "" || sys.Run == "" || sys.Lib == "" {
			return real(uid)
		}
		return sys
	}
	stdinStops = true
	// Each test has a home of its own: the string the agent words paths
	// with, and where the helper finds .ssh/known_hosts.
	passwd := lookupHome
	lookupHome = func(uid int) (string, error) {
		if h := os.Getenv(envHome); h != "" {
			return h, nil
		}
		return passwd(uid)
	}
}

func openAgentParts(sys layout.System, uid int) (parts, error) {
	sock := os.Getenv(envSwtpm)
	if sock == "" {
		return parts{}, errors.New(envSwtpm + " is not set (nazartest build)")
	}
	tr, err := linuxudstpm.Open(sock)
	if err != nil {
		return parts{}, fmt.Errorf("can't open the swtpm at %s: %v", sock, err)
	}
	p := parts{TPM: tr}
	fail := func(err error) (parts, error) {
		p.closeBuses()
		tr.Close()
		return parts{}, err
	}
	logindBus := os.Getenv(envLogind)
	if logindBus == "" {
		return fail(errors.New(envLogind + " is not set (nazartest build)"))
	}
	if p.Logind, err = dbus.Connect(logindBus); err != nil {
		return fail(fmt.Errorf("can't reach the logind bus %s: %v", logindBus, err))
	}
	if p.Polkit, err = dbus.ConnectSystemBus(); err != nil {
		return fail(fmt.Errorf("can't reach the system bus, where polkit is: %v", err))
	}
	if v := os.Getenv(envSubject); v != subjectLogind {
		pid, err := strconv.Atoi(v)
		if err != nil || pid <= 0 {
			return fail(errors.New(envSubject + " is not a pid (nazartest build)"))
		}
		st, err := procfs.ReadStat(pid)
		if err != nil {
			return fail(fmt.Errorf("reading the polkit subject's start time: %v", err))
		}
		subject := polkit.ProcessSubject(pid, st.StartTicks, uid)
		p.Subject = func() (polkit.Subject, error) { return subject, nil }
	}
	if apps := os.Getenv(envApps); apps != "" {
		// The test's desktop entries are in a folder of its own: it can't
		// write the system's. The release build reads only the system's
		// (desktop.DefaultDataDirs).
		p.DataDirs = append([]string{filepath.Clean(apps)}, desktop.DefaultDataDirs()...)
	}
	if endpoint, roots := os.Getenv(envAWSEndpoint), os.Getenv(envAWSRoots); endpoint != "" || roots != "" {
		if endpoint == "" || roots == "" {
			return fail(errors.New(envAWSEndpoint + " and " + envAWSRoots + " go together (nazartest build)"))
		}
		pemBytes, err := os.ReadFile(roots)
		if err != nil {
			return fail(fmt.Errorf("can't read the AWS test roots: %v", err))
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return fail(fmt.Errorf("%s holds no certificate", roots))
		}
		p.AWS = &aws.Client{Endpoint: endpoint, RootCAs: pool}
	}
	return p, nil
}

// openHelperParts: the test's stand-in for zenity, and the private bus its
// notification server is on.
func openHelperParts() helperParts {
	p := helperParts{Dialog: func() dialog.Dialog {
		program := os.Getenv(envDialog)
		if program == "" {
			return dialog.Dialog{} // no dialog program: every Confirm is an error
		}
		return dialog.Dialog{Program: program, Kind: dialog.Zenity, Env: os.Environ}
	}}
	if bus := os.Getenv(envSession); bus != "" {
		conn, err := dbus.Connect(bus)
		if err != nil {
			logger.Printf("can't reach the session bus %s: %v", bus, err)
			return p
		}
		p.Notify = conn
	}
	return p
}
