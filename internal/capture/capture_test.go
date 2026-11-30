package capture

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/dbabi/sandbox-trace/internal/event"
)

func TestSaveLoad(t *testing.T) {
	c := &Capture{
		Meta:    Meta{Version: Version, Arch: "arm64", Command: []string{"runc", "run", "x"}, RootTid: 5, StartNS: 1, EndNS: 9, Skipped: 2, TrackedFull: 2, BIOFull: 1, CgroupsFull: 3, IRQCheckOff: "x", StillRunning: true, Build: "v0.0.0-20261130190606-2f7e54d1a2b3+dirty", BPFSHA256: "ab12", LostRecords: []LostRecord{{Tid: 5, Type: event.Wakeup, First: 3, Last: 4}}, ToolPid: 2},
		Cgroups: map[uint64]string{7: "/sandbox-trace-1"},
		Events:  []event.Event{{TS: 2, Type: event.Exec, Tid: 5, Filename: "/usr/sbin/runc"}},
		Mem:     []MemSample{{TS: 3, Cgid: 7, Bytes: 4096}},
	}
	p := filepath.Join(t.TempDir(), "c.json.gz")
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, c) {
		t.Errorf("round trip mismatch:\n got %+v\nwant %+v", got, c)
	}
}

func TestLoadRejectsOtherVersion(t *testing.T) {
	c := &Capture{Meta: Meta{Version: 99}}
	p := filepath.Join(t.TempDir(), "c.json.gz")
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Error("want version error")
	}
}

// TestSaveMode: a capture holds the command line, so Save makes the file
// 0600, also when it replaces an existing 0644 file.
func TestSaveMode(t *testing.T) {
	dir := t.TempDir()
	fresh, old := filepath.Join(dir, "new.json.gz"), filepath.Join(dir, "old.json.gz")
	if err := os.WriteFile(old, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(old, 0o644); err != nil { // whatever the umask
		t.Fatal(err)
	}
	c := &Capture{Meta: Meta{Version: Version}}
	for _, p := range []string{fresh, old} {
		if err := c.Save(p); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want 0600", filepath.Base(p), fi.Mode())
		}
	}
	// Save leaves the mode of a device alone: without root, a chmod of
	// /dev/null fails. As root it would work, for every user: skip that.
	if os.Geteuid() != 0 {
		if err := c.Save(os.DevNull); err != nil {
			t.Errorf("save to %s: %v", os.DevNull, err)
		}
	}
}

// TestCreateChmodFails: where a file can be opened for writing but its
// mode cannot be changed, as one that another user owns, CheckWritable
// fails, so run stops before it traces, and Create fails before it
// empties the file. A file that group and others cannot read needs no
// chmod, and neither does a new one.
func TestCreateChmodFails(t *testing.T) {
	refused := errors.New("chmod refused")
	chmod = func(*os.File, os.FileMode) error { return refused }
	defer func() { chmod = (*os.File).Chmod }()
	dir := t.TempDir()
	old := []byte("old bytes\n")
	open, private := filepath.Join(dir, "open.json"), filepath.Join(dir, "private.json")
	for p, mode := range map[string]os.FileMode{open: 0o644, private: 0o600} {
		if err := os.WriteFile(p, old, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // whatever the umask
			t.Fatal(err)
		}
	}
	if err := CheckWritable(open); !errors.Is(err, refused) {
		t.Errorf("CheckWritable of a 0644 file: %v, want the chmod error", err)
	}
	if f, err := Create(open); !errors.Is(err, refused) {
		t.Errorf("Create of a 0644 file: %v, want the chmod error", err)
		f.Close()
	}
	if b, err := os.ReadFile(open); err != nil || !bytes.Equal(b, old) {
		t.Errorf("the 0644 file changed: %q, %v", b, err)
	}
	for _, p := range []string{private, filepath.Join(dir, "new.json")} {
		if err := CheckWritable(p); err != nil {
			t.Errorf("CheckWritable of %s: %v", filepath.Base(p), err)
		}
		f, err := Create(p)
		if err != nil {
			t.Errorf("Create of %s: %v", filepath.Base(p), err)
			continue
		}
		f.Close()
		if b, err := os.ReadFile(p); err != nil || len(b) != 0 {
			t.Errorf("%s after Create: %q, %v, want it empty", filepath.Base(p), b, err)
		}
	}
}

// TestCheckWritable: the check removes a file it had to create, keeps
// what an existing file holds while it gives it mode 0600 as Create
// would, and leaves /dev/null as it is.
func TestCheckWritable(t *testing.T) {
	dir := t.TempDir()
	fresh, old := filepath.Join(dir, "new.json"), filepath.Join(dir, "old.json")
	oldBytes := []byte("old bytes\n")
	if err := os.WriteFile(old, oldBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(old, 0o644); err != nil { // whatever the umask
		t.Fatal(err)
	}
	for _, p := range []string{fresh, old, os.DevNull} {
		if err := CheckWritable(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, err := os.Stat(fresh); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the check left %s behind (%v)", filepath.Base(fresh), err)
	}
	if b, err := os.ReadFile(old); err != nil || !bytes.Equal(b, oldBytes) {
		t.Errorf("%s changed: %q, %v", filepath.Base(old), b, err)
	}
	fi, err := os.Stat(old)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("%s: mode %v, want 0600", filepath.Base(old), fi.Mode())
	}
}

// TestRedact: a redacted capture keeps argv[0] and none of the arguments,
// in the saved file too. The capture is synthetic: in a real one the
// arguments also occur elsewhere, as in a cgroup path.
func TestRedact(t *testing.T) {
	const marker = "REDACT-ME-7f3a"
	c := &Capture{Meta: Meta{Version: Version, Command: []string{"/bin/true", "--token=" + marker, marker}}}
	c.Redact()
	p := filepath.Join(t.TempDir(), "c.json.gz")
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(marker)) {
		t.Errorf("the saved capture holds %s:\n%s", marker, b)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/bin/true", "<redacted>", "<redacted>"}; !slices.Equal(got.Meta.Command, want) {
		t.Errorf("command %q, want %q", got.Meta.Command, want)
	}
}
