package capture

import (
	"bytes"
	"compress/gzip"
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
