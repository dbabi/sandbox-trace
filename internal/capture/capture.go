// Package capture holds everything recorded during one traced run, and
// saves and loads it so a run can be re-analyzed offline.
package capture

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/dbabi/sandbox-trace/internal/event"
)

// Meta describes the run.
type Meta struct {
	Version  int      `json:"version"`
	Arch     string   `json:"arch"`   // GOARCH of the traced machine (syscall numbering)
	Kernel   string   `json:"kernel"` // uname -r
	Command  []string `json:"command"`
	RootTid  uint32   `json:"root_tid"`
	StartNS  uint64   `json:"start_ns"`  // CLOCK_MONOTONIC when the command was released
	EndNS    uint64   `json:"end_ns"`    // CLOCK_MONOTONIC when wait() returned, or StartNS + -duration if that came first
	ExitCode int      `json:"exit_code"` // 128 + the signal number if a signal killed the command
	Lost     uint64   `json:"lost"`      // records the kernel dropped
	Skipped  uint64   `json:"skipped"`   // records that did not decode
	// TrackedFull, BIOFull and CgroupsFull count inserts that failed
	// because a BPF map was full: tasks not traced (nor what they forked),
	// block requests not recorded, and cgroups not sampled.
	TrackedFull uint64            `json:"tracked_full"`
	BIOFull     uint64            `json:"bio_inflight_full"`
	CgroupsFull uint64            `json:"cgroups_seen_full"`
	Attached    []string          `json:"attached"`
	Missing     map[string]string `json:"missing,omitempty"`
	IRQCheckOff string            `json:"irq_check_off,omitempty"` // see probe.Probe
	DNSPort     uint16            `json:"dns_port"`
	// LaunchCgroup is the cgroup sandbox-trace started the command in; it
	// holds the runtime's host-side processes.
	LaunchCgroup uint64 `json:"launch_cgroup"`
	// StillRunning means tracing stopped at the -duration before the
	// command exited, so ExitCode means nothing.
	StillRunning bool `json:"still_running,omitempty"`
	// LostRecords says which thread each dropped record was about, and
	// when. Empty if the probe did not say.
	LostRecords []LostRecord `json:"lost_records,omitempty"`
	// ToolPid is the pid of sandbox-trace itself: a wakeup that one of its
	// threads makes outside irq context is the release. 0 in older
	// captures, which match the tracer by its task name.
	ToolPid uint32 `json:"tool_pid,omitempty"`
}

// LostRecord is one type of record that the kernel dropped for one thread.
type LostRecord struct {
	// Tid is the thread the records were about: the wakee of a wakeup, the
	// child of a fork, the issuer of a block request, else the task that
	// was running.
	Tid  uint32     `json:"tid"`
	Type event.Type `json:"type"`
	// First is the earliest time the dropped records cover: the first
	// drop, or the start of a dropped fault or block request. Last is the
	// last drop.
	First uint64 `json:"first"`
	Last  uint64 `json:"last"`
}

// MemSample is one reading of a cgroup's memory.current.
type MemSample struct {
	TS    uint64 `json:"ts"`
	Cgid  uint64 `json:"cg"`
	Bytes uint64 `json:"b"`
}

// Capture is one traced run.
type Capture struct {
	Meta    Meta              `json:"meta"`
	Cgroups map[uint64]string `json:"cgroups"` // cgroup id -> path under /sys/fs/cgroup
	Events  []event.Event     `json:"events"`
	Mem     []MemSample       `json:"mem"`
}

// Version is the current file format version.
const Version = 1

// Save writes c gzip-compressed JSON.
func (c *Capture) Save(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(f)
	if err := json.NewEncoder(zw).Encode(c); err != nil {
		f.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Load reads a file written by Save.
func Load(path string) (*Capture, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

// Read decodes a capture from a gzip stream.
func Read(r io.Reader) (*Capture, error) {
	zr, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	var c Capture
	if err := json.NewDecoder(zr).Decode(&c); err != nil {
		return nil, err
	}
	if c.Meta.Version != Version {
		return nil, fmt.Errorf("capture version %d, want %d", c.Meta.Version, Version)
	}
	return &c, nil
}
