package capture

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/dbabi/sandbox-trace/internal/event"
)

func TestSaveLoad(t *testing.T) {
	c := &Capture{
		Meta:    Meta{Version: Version, Arch: "arm64", Command: []string{"runc", "run", "x"}, RootTid: 5, StartNS: 1, EndNS: 9, Skipped: 2, TrackedFull: 2, BIOFull: 1, CgroupsFull: 3, IRQCheckOff: "x", StillRunning: true, LostRecords: []LostRecord{{Tid: 5, Type: event.Wakeup, First: 3, Last: 4}}, ToolPid: 2},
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
