package kubeconfig

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/atas/nazar/core/atomicfile"
	"github.com/atas/nazar/core/k8s/cluster"
)

// Pending is an edited kubeconfig waiting in its temp file (k8s design
// 8): prepared before nazar-agent's prompt, so an unwritable kubeconfig
// fails before anything is approved; committed only after it.
type Pending struct {
	named     string // the path the user named (KUBECONFIG, ~/.kube/config)
	target    string // that path, symlinks resolved
	tmp       string
	mode      os.FileMode
	tightened bool
	create    bool // a new file: linked into place, never over one
}

// PrepareChange prepares ch: Prepare for a file that exists, prepareNew for
// one that does not.
func PrepareChange(ch *Change) (*Pending, error) {
	if ch.New {
		return prepareNew(ch.Path, ch.Data)
	}
	return Prepare(ch.Path, ch.Data)
}

// prepareNew writes data to a temp file beside target, a kubeconfig that
// does not exist yet (its directory is made 0700 if missing): Commit links
// it into place, and fails if anything is at target by then.
func prepareNew(target string, data []byte) (*Pending, error) {
	if !filepath.IsAbs(target) {
		return nil, fmt.Errorf("%s is not an absolute path", cluster.Display(target))
	}
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s appeared while nazar read the kubeconfig (or is a link to nothing); run the command again", cluster.Display(target))
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return nil, fmt.Errorf("%s can't be created: %v", cluster.Display(target), errors.Unwrap(err))
	}
	tmp, err := tempBeside(target, data)
	if err != nil {
		return nil, fmt.Errorf("%s can't be created: %v", cluster.Display(target), errors.Unwrap(err))
	}
	return &Pending{named: target, target: target, tmp: tmp, mode: 0o600, create: true}, nil
}

// staleAfter is how old a temp file must be before Prepare takes it for one
// a crashed run left: a younger one may belong to a run still waiting on
// its prompt.
const staleAfter = time.Minute

// Tightened reports whether Commit made the kubeconfig 0600 because it was
// open to the group or others.
func (p *Pending) Tightened() bool { return p.tightened }

// TempPath is the temp file's path.
func (p *Pending) TempPath() string { return p.tmp }

// Prepare writes data to a temp file (tempBeside) in the directory of
// target's real file (a symlink is followed, so the rename stays on one
// file system and the link is kept).
func Prepare(target string, data []byte) (*Pending, error) {
	real, err := filepath.EvalSymlinks(target)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(real)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", cluster.Display(real))
	}
	tmp, err := tempBeside(real, data)
	if err != nil {
		return nil, fmt.Errorf("%s can't be rewritten: %v", cluster.Display(real), errors.Unwrap(err))
	}
	return &Pending{named: target, target: real, tmp: tmp, mode: fi.Mode().Perm()}, nil
}

// removeStale removes dir's entries named prefix* that a crashed run left:
// links whatever their age (os.Remove never follows one), regular files
// once older than staleAfter. Nothing is read.
func removeStale(dir, prefix string, now time.Time) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		fi, err := e.Info() // lstat: a link is described, not followed
		if err != nil {
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || (fi.Mode().IsRegular() && now.Sub(fi.ModTime()) > staleAfter) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// tempBeside writes data to .<base>.nazar-tmp.<random> beside path and
// returns its name. The file is created with O_EXCL and mode 0600: it is a
// full kubeconfig, other users' credentials included. A temp file a crashed
// run left (older than a minute) is removed first, never read or followed;
// a link there is never nazar's and is removed whatever its age.
func tempBeside(path string, data []byte) (string, error) {
	dir, prefix := filepath.Dir(path), "."+filepath.Base(path)+".nazar-tmp."
	removeStale(dir, prefix, time.Now())
	f, err := atomicfile.Create(dir, prefix, 0o600)
	if err != nil {
		return "", err
	}
	return f.Name(), fill(f, data)
}

// writeNew creates path with O_EXCL and mode 0600 (never through an
// existing file or link), writes data and syncs it.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return fill(f, data)
}

// fill writes data to the new file f, syncs and closes it; on an error the
// file is removed.
func fill(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// Commit replaces the kubeconfig with the temp file, after writing the
// original, byte for byte, to <file>.nazar-backup-<UTC time> beside the
// path the user named (O_EXCL, 0600; a name taken gets -1, -2, …): the one
// backup. A new file (PrepareChange) is linked into place instead, with no
// backup, and only while nothing is there.
// It holds client-go's lock (<named>.lock, O_EXCL) while it checks and
// replaces, and fails if another program holds it. original is what the
// rewrite was made from; a file that changed since is left alone. The new
// file gets the original's mode, or 0600 if the original was open to the
// group or others (Tightened). On any failure the temp file is removed and
// the kubeconfig is as it was.
func (p *Pending) Commit(original []byte, now time.Time) (string, error) {
	// After the rename the temp path no longer exists, so this removes it
	// only where it is left over.
	defer p.Abort()
	unlock, err := p.lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	if p.create {
		return "", p.commitNew()
	}
	cur, err := readFile(p.target)
	if err != nil || !bytes.Equal(cur, original) {
		return "", fmt.Errorf("%s changed after nazar read it; run the command again", cluster.Display(p.target))
	}
	backup, err := p.writeBackup(original, now)
	if err != nil {
		return "", err
	}
	if err := p.replace(); err != nil {
		_ = os.Remove(backup)
		return "", err
	}
	return backup, nil
}

// lock takes client-go's lock of the named path and returns what releases it.
func (p *Pending) lock() (unlock func(), err error) {
	lock := p.named + ".lock"
	lf, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("%s is locked by another program (%s exists); run the command again once it is done", cluster.Display(p.named), cluster.Display(lock))
		}
		return nil, fmt.Errorf("the lock of %s can't be taken: %v", cluster.Display(p.named), errors.Unwrap(err))
	}
	lf.Close()
	return func() { os.Remove(lock) }, nil
}

// commitNew links the temp file into place. link(2) never replaces: a file
// put there meanwhile is left alone.
func (p *Pending) commitNew() error {
	if err := os.Link(p.tmp, p.target); err != nil {
		return fmt.Errorf("%s could not be created (%v); run the command again", cluster.Display(p.target), errors.Unwrap(err))
	}
	syncDir(filepath.Dir(p.target))
	return nil
}

// writeBackup writes original to the first free backup name and returns it.
func (p *Pending) writeBackup(original []byte, now time.Time) (string, error) {
	stamp := filepath.Join(filepath.Dir(p.named), filepath.Base(p.named)+".nazar-backup-"+now.UTC().Format("20060102T150405Z"))
	for i := 0; i < 10; i++ {
		name := stamp
		if i > 0 {
			name = fmt.Sprintf("%s-%d", stamp, i)
		}
		switch err := writeNew(name, original); {
		case err == nil:
			return name, nil
		case !errors.Is(err, os.ErrExist):
			return "", fmt.Errorf("the backup of %s can't be written: %v", cluster.Display(p.target), err)
		}
	}
	return "", fmt.Errorf("no free backup name beside %s", cluster.Display(p.target))
}

// replace gives the temp file its mode and renames it over the target.
func (p *Pending) replace() error {
	mode := p.mode
	if mode&0o077 != 0 {
		mode, p.tightened = 0o600, true
	}
	if err := os.Chmod(p.tmp, mode); err != nil {
		return err
	}
	if err := os.Rename(p.tmp, p.target); err != nil {
		return err
	}
	syncDir(filepath.Dir(p.target))
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}

// Abort removes the temp file.
func (p *Pending) Abort() { _ = os.Remove(p.tmp) }
