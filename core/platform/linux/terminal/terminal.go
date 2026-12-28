//go:build linux

// Package terminal asks for the user's password in the terminal a process
// runs in, for a user with no desktop session: a server, reached over ssh.
//
// The asking is polkit's own. pkttyagent, polkit's text agent, is
// registered for the process and shows the prompt, reads the password and
// has PAM judge it; polkitd gives nazar-agent the answer. This package only
// connects pkttyagent to the terminal. pkttyagent wants a terminal of its
// own, and this one belongs to the shell in it, so it gets a pseudo-terminal
// and what is shown and typed is carried between the two, as script(1)
// does. The password passes through this process, which runs as the user,
// as it does through any program they type it to (THREAT-MODEL 7.18).
package terminal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/platform"
	"github.com/atas/nazar/core/platform/linux/procfs"
)

const (
	pkttyagent = "/usr/bin/pkttyagent"
	// readyWait bounds registering pkttyagent with polkit.
	readyWait = 10 * time.Second
	// lookEvery is how often an open prompt looks whether its caller is
	// still in the foreground, with no other ssh reading the keys.
	lookEvery = 100 * time.Millisecond
)

var (
	errNoTerminal = errors.New("the program that asked has no terminal")
	errBackground = errors.New("the program that asked runs in the background of its terminal")
	errReading    = errors.New("another program is reading the keys typed in its terminal")
	errElsewhere  = errors.New("the program that asked runs in a container or another sandbox")
	errOthers     = errors.New("the terminal belongs to another user (after su or sudo): log in to this account directly")
)

// Prompter asks in terminals, in one at a time.
type Prompter struct {
	turn chan struct{} // holds one token while no terminal is in use
}

// New makes a Prompter.
func New() *Prompter {
	p := &Prompter{turn: make(chan struct{}, 1)}
	p.turn <- struct{}{}
	return p
}

// Login registers pkttyagent for caller in caller's terminal and returns
// once polkit knows it. It ends when ctx does, at Ctrl-C, when caller exits
// or leaves the foreground, when another ssh reads the keys, or when
// pkttyagent ends. done is closed when it
// has ended and the terminal is as it was. Another prompt in a terminal is
// waited for.
func (p *Prompter) Login(ctx context.Context, caller platform.ProcessRef) (done <-chan struct{}, err error) {
	select {
	case <-p.turn:
	case <-ctx.Done():
		return nil, errors.New("another password prompt is open")
	}
	release := func() { p.turn <- struct{}{} }
	s, err := open(caller)
	if err != nil {
		release()
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	over := make(chan struct{})
	ready := make(chan error, 1)
	go func() {
		defer close(over)
		defer release()
		defer cancel()
		s.run(ctx, caller, ready)
	}()
	select {
	case err = <-ready:
	case <-time.After(readyWait):
		err = errors.New("polkit's text agent did not start in time")
	}
	if err != nil {
		cancel()
		<-over
		return nil, err
	}
	return over, nil
}

// session is one use of a terminal.
type session struct {
	tty    *os.File
	pidfd  *os.File // the caller: readable when it has exited
	before *unix.Termios
}

// open opens caller's terminal, and refuses one nobody could answer in.
func open(caller platform.ProcessRef) (*session, error) {
	fd, err := unix.PidfdOpen(caller.PID, 0)
	if err != nil {
		return nil, platform.ErrNoProcess
	}
	// Non-blocking, so that the runtime polls it.
	unix.SetNonblock(fd, true)
	s := &session{pidfd: os.NewFile(uintptr(fd), "pidfd")}
	// Read with the pidfd open: a match says the pidfd is caller's too.
	dev, err := controlling(caller)
	if err == nil {
		s.tty, err = openDevice(dev)
	}
	if err == nil {
		err = control(s.tty, func(fd int) (err error) {
			s.before, err = unix.IoctlGetTermios(fd, unix.TCGETS)
			return err
		})
	}
	if err == nil && s.before.Lflag&unix.ICANON == 0 {
		// A full-screen program, or an ssh login that sends each key to the
		// other machine: it would take part of the password.
		err = errReading
	}
	if err == nil && (sendsKeysOn(caller.PID, s.tty.Name()) || anotherSSH(caller.PID, s.tty.Name())) {
		err = errReading
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (s *session) close() {
	s.pidfd.Close()
	if s.tty != nil {
		s.tty.Close()
	}
}

// sendsKeysOn reports whether pid is an ssh that is past its own login and
// sends the keys typed in tty to the other machine. nazar asks there for
// nobody: the request is a forwarded agent's, from an ssh too old to say so
// (before 8.9). An ssh closes what it inherits above fd 2 when it starts,
// and holds copies of its terminal there once its session is open. Other
// programs may hold such a copy and read nothing.
func sendsKeysOn(pid int, tty string) bool {
	if ssh, err := isSSH(pid); err == nil && !ssh {
		return false
	}
	dir := procfs.Path(pid, "fd")
	fds, err := os.ReadDir(dir)
	if err != nil {
		return true
	}
	for _, fd := range fds {
		if n, err := strconv.Atoi(fd.Name()); err != nil || n <= 2 {
			continue
		}
		if to, err := os.Readlink(filepath.Join(dir, fd.Name())); err == nil && isTerminal(to, tty) {
			return true
		}
	}
	return false
}

// anotherSSH reports whether an ssh besides pid, in the same foreground job,
// has tty as its standard input: a in `ssh a cmd | ssh b cmd`. It reads the
// keys once it is logged in and sends them to the other machine, so b's
// password would go to a. Whether its session is open yet makes no
// difference, so that the answer is the same every time. An ssh that pid
// runs under (ProxyJump, ProxyCommand) waits for pid and reads nothing.
func anotherSSH(pid int, tty string) bool {
	job, err := unix.Getpgid(pid)
	if err != nil {
		return true
	}
	pids, err := procfs.PIDs()
	if err != nil {
		return true
	}
	for _, other := range pids {
		if pgrp, err := unix.Getpgid(other); err != nil || pgrp != job || other == pid {
			continue
		}
		if ssh, err := isSSH(other); err != nil || !ssh {
			continue
		}
		if readsTerminal(other, tty) && !runsUnder(pid, other) {
			return true
		}
	}
	return false
}

// readsTerminal reports whether pid's standard input is tty. That of
// another user's process (sudo ssh) can't be read, and counts as tty. This
// user's can't either while the process exits.
func readsTerminal(pid int, tty string) bool {
	to, err := os.Readlink(procfs.Path(pid, "fd/0"))
	if errors.Is(err, fs.ErrPermission) {
		st, err := procfs.ReadStat(pid)
		return err == nil && st.EUID != os.Getuid()
	}
	return err == nil && isTerminal(to, tty)
}

// runsUnder reports whether ancestor is a parent of pid, or a parent's
// parent.
func runsUnder(pid, ancestor int) bool {
	for pid > 1 {
		st, err := procfs.ReadStat(pid)
		if err != nil {
			return false
		}
		if pid = st.PPID; pid == ancestor {
			return true
		}
	}
	return false
}

func isSSH(pid int) (bool, error) {
	comm, err := os.ReadFile(procfs.Path(pid, "comm"))
	return string(comm) == "ssh\n", err
}

// isTerminal reports whether link, a descriptor's in /proc, is tty, the
// terminal of the process that holds it.
func isTerminal(link, tty string) bool { return link == tty || link == "/dev/tty" }

// controlling is the device number of the terminal caller runs in, in the
// foreground: in the background the shell reads the same keys, and part of
// the password would be a command. A job a script starts with & is in the
// foreground for the kernel, as the script is, and the script goes on under
// it: procfs.StartedInBackground knows it.
func controlling(caller platform.ProcessRef) (uint64, error) {
	data, err := os.ReadFile(procfs.Path(caller.PID, "stat"))
	if err != nil {
		return 0, platform.ErrNoProcess
	}
	f, err := procfs.StatFields(data)
	if err != nil || len(f) < 20 {
		return 0, errors.New("malformed /proc stat")
	}
	// pgrp(5), tty_nr(7), tpgid(8), starttime(22); field n is f[n-3].
	pgrp, tty, foreground := string(f[2]), string(f[4]), string(f[5])
	if string(f[19]) != strconv.FormatUint(procfs.StartTicks(caller), 10) {
		return 0, platform.ErrNoProcess
	}
	dev, err := strconv.ParseInt(tty, 10, 32)
	switch {
	case err != nil:
		return 0, fmt.Errorf("malformed /proc stat: %w", err)
	case dev == 0:
		return 0, errNoTerminal
	case pgrp != foreground:
		return 0, errBackground
	}
	switch background, err := procfs.StartedInBackground(caller.PID); {
	case err != nil:
		return 0, err
	case background:
		return 0, errBackground
	}
	// The same number is another terminal in a container's /dev/pts.
	theirs, err := os.Readlink(procfs.Path(caller.PID, "ns/mnt"))
	if err != nil {
		return 0, fmt.Errorf("can't tell where the program that asked runs: %w", err)
	}
	if ours, err := os.Readlink("/proc/self/ns/mnt"); err != nil || ours != theirs {
		return 0, errElsewhere
	}
	return uint64(uint32(dev)), nil
}

// openDevice opens the terminal with device number dev, never as this
// process's own.
func openDevice(dev uint64) (*os.File, error) {
	path, err := devicePath(dev)
	if err != nil {
		return nil, err
	}
	tty, err := os.OpenFile(path, os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrPermission) {
		return nil, errOthers
	}
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	err = control(tty, func(fd int) error { return unix.Fstat(fd, &st) })
	if err == nil && (st.Mode&unix.S_IFMT != unix.S_IFCHR || unix.Major(uint64(st.Rdev)) != unix.Major(dev) || unix.Minor(uint64(st.Rdev)) != unix.Minor(dev)) {
		err = fmt.Errorf("%s is not the terminal of the program that asked", path)
	}
	if err != nil {
		tty.Close()
		return nil, err
	}
	return tty, nil
}

// devicePath is /dev/pts/N for a pseudo-terminal, and what the kernel calls
// the device for any other (the console, a serial line).
func devicePath(dev uint64) (string, error) {
	major, minor := unix.Major(dev), unix.Minor(dev)
	// The pseudo-terminals' majors, 256 terminals each.
	if major >= 136 && major <= 143 {
		return fmt.Sprintf("/dev/pts/%d", (major-136)<<8|minor), nil
	}
	data, err := os.ReadFile(fmt.Sprintf("/sys/dev/char/%d:%d/uevent", major, minor))
	if err != nil {
		return "", errNoTerminal
	}
	for _, line := range strings.Split(string(data), "\n") {
		if name, ok := strings.CutPrefix(line, "DEVNAME="); ok && filepath.IsLocal(name) {
			return filepath.Join("/dev", name), nil
		}
	}
	return "", errNoTerminal
}

// run runs pkttyagent on a pseudo-terminal joined to the terminal until ctx
// ends, Ctrl-C is typed, the caller exits or leaves the foreground, another
// ssh reads the keys, or pkttyagent exits, then puts the terminal back. ready gets nil once polkit
// knows the agent, or why it never will.
func (s *session) run(ctx context.Context, caller platform.ProcessRef, ready chan<- error) {
	defer s.close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	master, slave, err := openPTY()
	if err != nil {
		ready <- err
		return
	}
	defer master.Close()
	cmd := exec.Command(pkttyagent, "--notify-fd", "3", "--process", fmt.Sprintf("%d,%d", caller.PID, procfs.StartTicks(caller)))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=" + os.Getenv("LANG")}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	registered, notify, err := os.Pipe()
	if err != nil {
		slave.Close()
		ready <- err
		return
	}
	defer registered.Close()
	cmd.ExtraFiles = []*os.File{notify}
	err = cmd.Start()
	slave.Close()
	notify.Close()
	if err != nil {
		ready <- fmt.Errorf("polkit's text agent: %w", err)
		return
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()

	// What is typed goes to pkttyagent alone. What was typed before the
	// prompt, or is left over after it, goes nowhere (TCSETSF): it is no
	// password, and no command. Nor does a key send its signal (ISIG): at
	// Ctrl-C a shell would take the terminal back with the prompt's settings
	// still on it, and keep them (typing). At Ctrl-Z it would read the same
	// keys.
	quiet := *s.before
	quiet.Lflag &^= unix.ECHO | unix.ICANON | unix.ISIG
	quiet.Cc[unix.VMIN], quiet.Cc[unix.VTIME] = 1, 0
	if err = s.set(&quiet); err != nil {
		cancel()
	}

	shown, typed := make(chan struct{}), make(chan syscall.Signal, 1)
	go func() { io.Copy(s.tty, master); close(shown) }()
	go func() { typed <- s.typing(master); cancel() }() // ends early when the terminal goes away
	go func() { s.waitCaller(); cancel() }()
	go func() { stillAlone(ctx, caller, s.tty.Name()); cancel() }()
	go func() {
		// pkttyagent closes the pipe when it is registered, and so does its
		// end. After the latter polkit finds no agent and refuses.
		io.Copy(io.Discard, registered)
		select {
		case <-exited:
			ready <- errors.New("polkit's text agent did not start")
		default:
			ready <- err
		}
	}()

	select {
	case <-ctx.Done():
	case <-exited:
	}
	// The terminal first, and at once: when the caller has exited, the shell
	// is already taking it back.
	s.tty.SetReadDeadline(time.Now())
	master.SetWriteDeadline(time.Now())
	sig := <-typed
	s.restore(&quiet)
	if sig != 0 {
		signalJob(caller, sig)
	}
	cmd.Process.Kill()
	<-exited
	// The last of what it showed. The write is bounded too: a terminal
	// stopped with Ctrl-S takes none.
	soon := time.Now().Add(time.Second)
	master.SetReadDeadline(soon)
	s.tty.SetWriteDeadline(soon)
	<-shown
}

// typing passes what is typed on to pkttyagent until either side fails. At
// Ctrl-C or Ctrl-\ (the keys the terminal had for them) it stops, passes on
// nothing more, and returns the signal the key stands for.
func (s *session) typing(to io.Writer) syscall.Signal {
	buf := make([]byte, 1024)
	for {
		n, err := s.tty.Read(buf)
		for _, key := range buf[:n] {
			switch {
			case key == 0 || s.before.Lflag&unix.ISIG == 0: // 0 is no key
			case key == s.before.Cc[unix.VINTR]:
				return unix.SIGINT
			case key == s.before.Cc[unix.VQUIT]:
				return unix.SIGQUIT
			}
		}
		if err != nil {
			return 0
		}
		if _, err := to.Write(buf[:n]); err != nil {
			return 0
		}
	}
}

// signalJob sends sig to caller's process group, as the terminal does for a
// key, while that is still the terminal's foreground.
func signalJob(caller platform.ProcessRef, sig syscall.Signal) {
	if _, err := controlling(caller); err != nil {
		return
	}
	// 0 and 1 would be this process's own group, and every process.
	if pgrp, err := unix.Getpgid(caller.PID); err == nil && pgrp > 1 {
		unix.Kill(-pgrp, sig)
	}
}

// waitCaller returns when the caller has exited, or the session is closed.
func (s *session) waitCaller() {
	c, err := s.pidfd.SyscallConn()
	if err != nil {
		return
	}
	c.Read(func(fd uintptr) bool {
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(p, 0)
		return err != nil || n > 0
	})
}

// stillAlone returns when caller is no longer in the foreground of its
// terminal tty (its parent exited, and the shell took the terminal back),
// when another ssh has come to read the keys, or when ctx ends.
func stillAlone(ctx context.Context, caller platform.ProcessRef, tty string) {
	t := time.NewTicker(lookEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := controlling(caller); err != nil || anotherSSH(caller.PID, tty) {
				return
			}
		}
	}
}

// set gives the terminal the settings t and drops what was typed and not
// read.
func (s *session) set(t *unix.Termios) error {
	return control(s.tty, func(fd int) error { return unix.IoctlSetTermios(fd, unix.TCSETSF, t) })
}

// restore gives the terminal the settings it had, unless they are no longer
// quiet, the prompt's: then a shell has set its own.
// That shell may have kept the prompt's (timeout ended ssh), and would give
// them to its next command. They are not put right then: sudo or `read -s`
// asking for a password looks the same, and would get echo on.
func (s *session) restore(quiet *unix.Termios) {
	control(s.tty, func(fd int) error {
		now, err := unix.IoctlGetTermios(fd, unix.TCGETS)
		if err != nil || *now != *quiet {
			return err
		}
		return unix.IoctlSetTermios(fd, unix.TCSETSF, s.before)
	})
}

// openPTY opens a pseudo-terminal that neither echoes nor changes what
// passes through.
func openPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	var n int
	err = control(master, func(fd int) (err error) {
		if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
			return err
		}
		n, err = unix.IoctlGetInt(fd, unix.TIOCGPTN)
		return err
	})
	if err == nil {
		slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	}
	if err == nil {
		err = control(slave, func(fd int) error {
			t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
			if err != nil {
				return err
			}
			t.Lflag &^= unix.ECHO
			t.Oflag &^= unix.OPOST
			return unix.IoctlSetTermios(fd, unix.TCSETS, t)
		})
	}
	if err != nil {
		master.Close()
		if slave != nil {
			slave.Close()
		}
		return nil, nil, err
	}
	return master, slave, nil
}

// control runs fn on f's descriptor and leaves f non-blocking, which
// (*os.File).Fd may not.
func control(f *os.File, fn func(fd int) error) error {
	c, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := c.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}
