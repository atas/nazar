package peertrust

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/atas/nazar/core/hexsum"
)

const (
	hashA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hashB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestFile(t *testing.T) {
	if got, want := File("/usr/lib/nazar"), "/usr/lib/nazar/install.json"; got != want {
		t.Fatalf("File = %q, want %q", got, want)
	}
	if got := System(); got.Path != "/usr/lib/nazar" || got.Owner != 0 {
		t.Fatalf("System = %+v, want /usr/lib/nazar owned by root", got)
	}
}

// own is a folder of this test's user, with that user as the required
// owner: what root and /usr/lib/nazar are in production.
func own(t *testing.T) Dir {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return Dir{Path: dir, Owner: os.Getuid()}
}

func goodRecord() Record {
	return Record{CLI: Binary{Path: "/usr/lib/nazar/nazar", SHA256: hashA}, Agent: Binary{Path: "/usr/lib/nazar/nazar-agent", SHA256: hashB}, AgentUID: 995}
}

// Write puts the record in the folder, 0644 whatever the umask, and Read
// gives it back; a second Write replaces it and leaves no temporary file
// behind.
func TestRecordRoundTrip(t *testing.T) {
	d := own(t)
	r := goodRecord()
	old := syscall.Umask(0o077)
	err := Write(d.Path, r)
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(File(d.Path))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("record mode %v, want 0644", fi.Mode().Perm())
	}
	got, err := Read(d)
	if err != nil {
		t.Fatal(err)
	}
	if got != r {
		t.Fatalf("Read = %+v, want %+v", got, r)
	}
	r2 := Record{CLI: Binary{Path: "/opt/nazar/bin/nazar", SHA256: hashB}, Agent: Binary{Path: "/opt/nazar/bin/nazar-agent", SHA256: hashA}, AgentUID: 120}
	if err := Write(d.Path, r2); err != nil {
		t.Fatal(err)
	}
	if got, err := Read(d); err != nil || got != r2 {
		t.Fatalf("after the second Write: %+v, %v", got, err)
	}
	entries, err := os.ReadDir(d.Path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "install.json" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("the folder holds %v, want install.json alone", names)
	}
	// Write makes no folder: install does.
	if err := Write(filepath.Join(d.Path, "absent"), r); err == nil {
		t.Fatal("Write made a folder")
	}
}

// Without a record, Read is ErrNotInstalled: with no folder at all, and
// with the folder but no file.
func TestReadMissing(t *testing.T) {
	d := own(t)
	if _, err := Read(Dir{Path: filepath.Join(d.Path, "absent"), Owner: d.Owner}); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("no folder: %v, want ErrNotInstalled", err)
	}
	if _, err := Read(d); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("no file: %v, want ErrNotInstalled", err)
	}
}

// A record that is not two SHA-256 hashes and a uid is an error that names
// the file, never a record that could pass a check; and Write refuses to
// make one.
func TestDamagedRecord(t *testing.T) {
	for name, body := range map[string]string{
		"not json":     "{",
		"empty":        "{}",
		"short hash":   `{"cli":{"path":"/a","sha256":"abc"},"agent":{"path":"/b","sha256":"` + hashB + `"},"agentUID":995}`,
		"upper hex":    `{"cli":{"path":"/a","sha256":"` + strings.ToUpper(hashA) + `"},"agent":{"path":"/b","sha256":"` + hashB + `"},"agentUID":995}`,
		"not hex":      `{"cli":{"path":"/a","sha256":"` + hashA + `"},"agent":{"path":"/b","sha256":"` + strings.Repeat("zz", 32) + `"},"agentUID":995}`,
		"negative uid": `{"cli":{"path":"/a","sha256":"` + hashA + `"},"agent":{"path":"/b","sha256":"` + hashB + `"},"agentUID":-1}`,
		"uid a string": `{"cli":{"path":"/a","sha256":"` + hashA + `"},"agent":{"path":"/b","sha256":"` + hashB + `"},"agentUID":"995"}`,
	} {
		t.Run(name, func(t *testing.T) {
			d := own(t)
			if err := os.WriteFile(File(d.Path), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			r, err := Read(d)
			if err == nil || errors.Is(err, ErrNotInstalled) {
				t.Fatalf("Read = %+v, %v; want an error that is not ErrNotInstalled", r, err)
			}
			if r != (Record{}) {
				t.Fatalf("a damaged record came back as %+v", r)
			}
			if !strings.Contains(err.Error(), File(d.Path)) {
				t.Fatalf("error %q does not name the file", err)
			}
		})
	}
	d := own(t)
	if err := Write(d.Path, Record{CLI: Binary{SHA256: "abc"}, Agent: Binary{SHA256: hashB}}); err == nil {
		t.Fatal("Write accepted a record that is not a hash")
	}
	if err := Write(d.Path, Record{CLI: Binary{SHA256: hashA}, Agent: Binary{SHA256: hashB}, AgentUID: -1}); err == nil {
		t.Fatal("Write accepted a negative uid")
	}
}

// The record is never read through a link: the check would be about some
// other file.
func TestReadRefusesLink(t *testing.T) {
	d := own(t)
	if err := Write(d.Path, goodRecord()); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(d.Path, "elsewhere.json")
	if err := os.Rename(File(d.Path), real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, File(d.Path)); err != nil {
		t.Fatal(err)
	}
	if r, err := Read(d); err == nil || errors.Is(err, ErrNotInstalled) {
		t.Fatalf("Read through a link = %+v, %v", r, err)
	}
	// The folder through a link.
	d2 := own(t)
	if err := Write(d2.Path, goodRecord()); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "lib")
	if err := os.Symlink(d2.Path, link); err != nil {
		t.Fatal(err)
	}
	if r, err := Read(Dir{Path: link, Owner: d2.Owner}); err == nil || errors.Is(err, ErrNotInstalled) {
		t.Fatalf("Read in a folder that is a link = %+v, %v", r, err)
	}
}

// The record counts only when the required owner owns the file and its
// folder and nobody else can write either. Without these checks a program
// running as the user could write the record that says which programs to
// trust.
func TestReadRefusesAnotherOwnerOrWritable(t *testing.T) {
	t.Run("another owner", func(t *testing.T) {
		d := own(t)
		if err := Write(d.Path, goodRecord()); err != nil {
			t.Fatal(err)
		}
		r, err := Read(Dir{Path: d.Path, Owner: os.Getuid() + 1})
		if err == nil || errors.Is(err, ErrNotInstalled) || r != (Record{}) || !strings.Contains(err.Error(), "owned by uid") {
			t.Fatalf("Read = %+v, %v; want a refusal naming the owner", r, err)
		}
	})
	for _, mode := range []os.FileMode{0o664, 0o646, 0o666} {
		t.Run("file "+mode.String(), func(t *testing.T) {
			d := own(t)
			if err := Write(d.Path, goodRecord()); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(File(d.Path), mode); err != nil {
				t.Fatal(err)
			}
			r, err := Read(d)
			if err == nil || errors.Is(err, ErrNotInstalled) || r != (Record{}) || !strings.Contains(err.Error(), "writable by others") {
				t.Fatalf("Read = %+v, %v; want a refusal", r, err)
			}
		})
	}
	for _, mode := range []os.FileMode{0o775, 0o757, 0o1777} {
		t.Run("folder "+mode.String(), func(t *testing.T) {
			d := own(t)
			if err := Write(d.Path, goodRecord()); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(d.Path, mode); err != nil {
				t.Fatal(err)
			}
			r, err := Read(d)
			if err == nil || errors.Is(err, ErrNotInstalled) || r != (Record{}) || !strings.Contains(err.Error(), "writable by others") {
				t.Fatalf("Read = %+v, %v; want a refusal", r, err)
			}
		})
	}
	t.Run("not a regular file", func(t *testing.T) {
		d := own(t)
		if err := os.Mkdir(File(d.Path), 0o755); err != nil {
			t.Fatal(err)
		}
		if r, err := Read(d); err == nil || errors.Is(err, ErrNotInstalled) {
			t.Fatalf("Read of a folder = %+v, %v", r, err)
		}
		if err := os.Remove(File(d.Path)); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(File(d.Path), 0o644); err != nil {
			t.Fatal(err)
		}
		if r, err := Read(d); err == nil || errors.Is(err, ErrNotInstalled) {
			t.Fatalf("Read of a fifo = %+v, %v", r, err)
		}
	})
}

// HashFile is the lower-case hex SHA-256 of the file's bytes, and an error
// for a missing file or a folder.
func TestHashFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "abc")
	if err := os.WriteFile(path, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := HashFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"; got != want {
		t.Fatalf("HashFile = %q, want %q", got, want)
	}
	if !hexsum.Valid(got) {
		t.Fatalf("HashFile gave %q, which Read would refuse", got)
	}
	if h, err := HashFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatalf("HashFile(missing) = %q, nil", h)
	}
	if h, err := HashFile(dir); err == nil {
		t.Fatalf("HashFile(folder) = %q, nil", h)
	}
}
