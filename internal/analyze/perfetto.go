package analyze

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"

	"github.com/dbabi/sandbox-trace/internal/syscalls"
)

// critPID is the made-up process that holds the critical-path track. Linux
// pids stay below PID_MAX_LIMIT (1<<22), so no traced task has it.
const critPID = 1 << 22

var stateNames = [...]string{Unknown: "Unknown", Running: "Running", Runnable: "Runnable", Blocked: "Blocked", Dead: "Dead"}

// usec is a time in ns, written in µs with three decimals. The trace format
// counts µs, and many critical-path segments are shorter than 1 µs.
type usec uint64

func (n usec) MarshalJSON() ([]byte, error) {
	return fmt.Appendf(nil, "%d.%03d", n/1000, n%1000), nil
}

// traceEvent is one record of the Chrome trace-event format: a complete
// slice ("X") or metadata about a process or thread ("M").
type traceEvent struct {
	Ph   string    `json:"ph"`
	Name string    `json:"name"`
	Pid  uint32    `json:"pid"`
	Tid  uint32    `json:"tid"`
	TS   usec      `json:"ts"`
	Dur  usec      `json:"dur,omitempty"`
	Args traceArgs `json:"args"`
}

type traceArgs struct {
	Name      string `json:"name,omitempty"`
	SortIndex int    `json:"sort_index,omitempty"`
	Tid       uint32 `json:"tid,omitempty"`
	Comm      string `json:"comm,omitempty"`
	Syscall   string `json:"syscall,omitempty"`   // open when the wait began
	Waker     string `json:"waker,omitempty"`     // "irq" or the waker's comm
	WakerTid  uint32 `json:"waker_tid,omitempty"` // only for a traced waker
}

// WritePerfetto writes the run as Chrome trace-event JSON for
// ui.perfetto.dev: one track per traced thread with its states, and one
// track for the critical path. Times are µs since the release of the
// command, and every slice is clipped to the run window. r must come from
// Analyze: a Report decoded from JSON has no thread histories.
func (r *Report) WritePerfetto(w io.Writer) error {
	start, end := r.start, r.start+r.WallNS
	complete := func(name string, pid, tid uint32, s, e uint64, a traceArgs) traceEvent {
		return traceEvent{Ph: "X", Name: name, Pid: pid, Tid: tid, TS: usec(s - start), Dur: usec(e - s), Args: a}
	}
	meta := func(name string, pid, tid uint32, a traceArgs) traceEvent {
		return traceEvent{Ph: "M", Name: name, Pid: pid, Tid: tid, Args: a}
	}
	evs := []traceEvent{
		meta("process_name", critPID, critPID, traceArgs{Name: "critical path"}),
		meta("process_sort_index", critPID, critPID, traceArgs{SortIndex: -1}), // list it first
		meta("thread_name", critPID, critPID, traceArgs{Name: "critical path"}),
	}
	for _, s := range r.Critical {
		evs = append(evs, complete(s.name(), critPID, critPID, s.Start, s.End, traceArgs{Tid: s.Tid, Comm: s.Comm, Waker: s.Waker}))
	}
	for _, t := range r.m.threads {
		if t.tid == t.tgid {
			evs = append(evs, meta("process_name", t.tgid, t.tid, traceArgs{Name: t.commAt(end)}))
		}
		evs = append(evs, meta("thread_name", t.tgid, t.tid, traceArgs{Name: t.commAt(end)}))
		for i := range t.iv {
			iv := &t.iv[i]
			s, e, ok := clip(iv.start, iv.end, start, end)
			if !ok {
				continue
			}
			var a traceArgs
			if iv.state == Blocked {
				if x := spanAt(t.sys, iv.start); x != nil {
					a.Syscall = syscalls.Name(r.Arch, int64(x.v))
				}
				a.Waker = wakerName(iv)
				if iv.waker != nil {
					a.WakerTid = iv.waker.tid
				}
			}
			// One slice per name the thread had, so that each slice has the
			// comm of its whole length. comms[0] is the first name seen,
			// not a rename.
			for j, c := range t.comms {
				if j > 0 && s < c.ts && c.ts < e {
					a.Comm = t.commAt(c.ts - 1)
					evs = append(evs, complete(stateNames[iv.state], t.tgid, t.tid, s, c.ts, a))
					s = c.ts
				}
			}
			a.Comm = t.commAt(e - 1)
			evs = append(evs, complete(stateNames[iv.state], t.tgid, t.tid, s, e, a))
		}
	}
	bw := bufio.NewWriter(w)
	bw.WriteString(`{"traceEvents":[`)
	for i, e := range evs {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if i > 0 {
			bw.WriteByte(',')
		}
		bw.WriteByte('\n')
		bw.Write(b)
	}
	bw.WriteString("\n]}\n")
	return bw.Flush()
}
