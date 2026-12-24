package daemon

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"

	"github.com/atas/nazar/core/config"
	"github.com/atas/nazar/core/control"
)

// pathAdvice warns, once per file, about each path: matcher of c whose
// file, or a folder above it, the served user can write (spec 4.2): any program
// of theirs can put its own code there and get the rule's access. Under
// /opt/homebrew that is every path. A warning, not an error: the user
// chose the rule, and it is still narrower than unknown.
func (d *Daemon) pathAdvice(c *config.Config) []control.ConfigProblem {
	if c == nil {
		return nil
	}
	var out []control.ConfigProblem
	seen := map[string]bool{}
	for _, u := range c.PathMatchers() {
		if seen[u.Path] {
			continue
		}
		seen[u.Path] = true
		if !d.userWritable(u.Path) {
			continue
		}
		shown := u.Path
		if q := strconv.QuoteToASCII(u.Path); q != `"`+u.Path+`"` {
			shown = q
		}
		out = append(out, control.ConfigProblem{Severity: string(config.SevWarning), Path: u.Where,
			Message: "path:" + shown + " is writable by your user; any program of yours can replace it and get this rule's access"})
	}
	return out
}

// userWritable reports whether the served user can change what path p
// runs: write or own (and so chmod) the file or any folder above it, along
// p as written and along its resolved path. A file that does not exist yet
// is as writable as the folder it would be made in.
func (d *Daemon) userWritable(p string) bool {
	paths := []string{p}
	if r, err := filepath.EvalSymlinks(p); err == nil && r != p {
		paths = append(paths, r)
	}
	for _, q := range paths {
		for x := q; ; x = filepath.Dir(x) {
			if d.canChange(x) {
				return true
			}
			if x == filepath.Dir(x) {
				break
			}
		}
	}
	return false
}

// canChange reports whether the served user (Options.UID) can write p or
// owns it. When that is the agent's own user, access(2) answers. For
// another user it is read from p's owner, group and mode (writableBy), and
// a path the agent may not look at counts as writable: the warning then
// shows for a file nazar can't vouch for.
func (d *Daemon) canChange(p string) bool {
	var st unix.Stat_t
	if d.o.UID == os.Geteuid() {
		if unix.Access(p, unix.W_OK) == nil {
			return true
		}
		return unix.Stat(p, &st) == nil && int(st.Uid) == d.o.UID
	}
	if err := unix.Stat(p, &st); err != nil {
		return errors.Is(err, fs.ErrPermission)
	}
	return writableBy(d.o.UID, d.inGroup, st.Uid, st.Gid, uint32(st.Mode))
}

// writableBy is canChange's rule for a user the agent is not: the owner
// can write or chmod, anyone can when others may write, and a member of
// the group can when the group may.
func writableBy(uid int, inGroup func(gid uint32) bool, owner, group, mode uint32) bool {
	return int(owner) == uid || mode&0o002 != 0 || mode&0o020 != 0 && inGroup(group)
}

// inGroup reports whether the served user is in the group gid, from the
// user database. When that can't be read the answer is yes, so the warning
// shows.
func (d *Daemon) inGroup(gid uint32) bool {
	u, err := user.LookupId(strconv.Itoa(d.o.UID))
	if err != nil {
		return true
	}
	ids, err := u.GroupIds()
	if err != nil {
		return true
	}
	want := strconv.FormatUint(uint64(gid), 10)
	return u.Gid == want || slices.Contains(ids, want)
}
