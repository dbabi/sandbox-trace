package analyze

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"reflect"
	"sort"
	"testing"

	"github.com/dbabi/sandbox-trace/internal/capture"
	"github.com/dbabi/sandbox-trace/internal/event"
)

// traceRec is one decoded record of a Perfetto export. s and e are its
// slice in ns since the release.
type traceRec struct {
	Ph   string         `json:"ph"`
	Name string         `json:"name"`
	Pid  uint32         `json:"pid"`
	Tid  uint32         `json:"tid"`
	TS   json.Number    `json:"ts"`
	Dur  json.Number    `json:"dur"`
	Args map[string]any `json:"args"`
	s, e uint64
}

type track struct{ pid, tid uint32 }

// usToNS converts a trace time in µs to ns, exactly.
func usToNS(t *testing.T, n json.Number) uint64 {
	t.Helper()
	r, ok := new(big.Rat).SetString(string(n))
	if ok {
		r.Mul(r, big.NewRat(1000, 1))
	}
	if !ok || !r.IsInt() || r.Sign() < 0 {
		t.Fatalf("time %q µs is not a whole number of ns", n)
	}
	return r.Num().Uint64()
}

// checkPerfetto exports r and checks the result: it is JSON with a
// traceEvents array, every thread and track is named, each thread slice has
// the comm the thread had over its whole length, the slices on one track
// do not overlap and lie inside the run window, and the critical-path
// track has one slice per segment and tiles the window to the nanosecond.
// It returns the slices of each track in time order, and the thread names.
func checkPerfetto(t *testing.T, r *Report) (map[track][]traceRec, map[track]string) {
	t.Helper()
	var buf bytes.Buffer
	if err := r.WritePerfetto(&buf); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&buf)
	dec.UseNumber()
	var tr struct {
		TraceEvents []traceRec `json:"traceEvents"`
	}
	if err := dec.Decode(&tr); err != nil || tr.TraceEvents == nil {
		t.Fatalf("not JSON with a traceEvents array: %v", err)
	}
	procs, threads := map[uint32]string{}, map[track]string{}
	tracks := map[track][]traceRec{}
	for _, x := range tr.TraceEvents {
		k := track{x.Pid, x.Tid}
		switch {
		case x.Ph == "M" && x.Name == "process_name":
			procs[x.Pid], _ = x.Args["name"].(string)
		case x.Ph == "M" && x.Name == "thread_name":
			threads[k], _ = x.Args["name"].(string)
		case x.Ph == "X":
			x.s = usToNS(t, x.TS)
			x.e = x.s + usToNS(t, x.Dur)
			if x.e <= x.s || x.e > r.WallNS {
				t.Errorf("slice %+v is not inside the run window [0, %d) ns", x, r.WallNS)
			}
			tracks[k] = append(tracks[k], x)
		}
	}
	for _, th := range r.m.threads {
		k := track{th.tgid, th.tid}
		if threads[k] == "" {
			t.Errorf("thread %d has no named track", th.tid)
		}
		for _, x := range tracks[k] {
			s, e := r.start+x.s, r.start+x.e
			if s < th.born || th.dead != 0 && e > th.dead {
				continue // a slice of another record of this tid
			}
			if first, last := th.commAt(s), th.commAt(e-1); x.Args["comm"] != first || first != last {
				t.Errorf("thread %d: slice %+v, but the thread is %q at its start and %q at its end", th.tid, x, first, last)
			}
		}
	}
	for k, ss := range tracks {
		if procs[k.pid] == "" || threads[k] == "" {
			t.Errorf("track %v: process name %q, thread name %q", k, procs[k.pid], threads[k])
		}
		sort.Slice(ss, func(i, j int) bool { return ss[i].s < ss[j].s })
		for i := 1; i < len(ss); i++ {
			if ss[i].s < ss[i-1].e {
				t.Errorf("track %v: %+v overlaps %+v", k, ss[i-1], ss[i])
			}
		}
	}
	crit := tracks[track{critPID, critPID}]
	if len(crit) != len(r.Critical) {
		t.Fatalf("%d critical-path slices, want one per segment (%d)", len(crit), len(r.Critical))
	}
	var cur uint64
	for i, x := range crit {
		seg := r.Critical[i]
		if x.s != cur || x.e-x.s != seg.End-seg.Start || x.Name != seg.name() {
			t.Fatalf("critical-path slice %d %+v does not continue at %d ns as %+v", i, x, cur, seg)
		}
		cur = x.e
	}
	if cur != r.WallNS {
		t.Fatalf("critical-path slices cover %d ns, wall is %d", cur, r.WallNS)
	}
	return tracks, threads
}

func TestPerfettoExport(t *testing.T) {
	t.Run("runc-true", func(t *testing.T) {
		c, err := capture.Load("testdata/runc-true.json.gz")
		if err != nil {
			t.Fatal(err)
		}
		checkPerfetto(t, Analyze(c))
	})
	t.Run("asleep before start", func(t *testing.T) {
		// The root's first sched record is its release wakeup, so the model
		// has it blocked from timestamp 0, long before the start.
		const t0 = 597_944_913_236 // runc-10's start_ns
		b := newTB()
		b.release(t0+8_458, 1_250)
		b.sysIn(t0+10_000, root, nrClockNs) // first record with the root's comm: not a rename
		b.sw(t0+10_001, root, 0, 1)
		b.wakeIRQ(t0+60_000, root)
		b.sw(t0+60_250, 0, root, 0)
		b.sysOut(t0+60_300, root)
		b.fork(t0+61_000, root, 101, 101)
		b.wake(t0+61_000, root, 101)
		b.sysIn(t0+62_000, root, nrWait4)
		b.sw(t0+62_000, root, 101, 1) // root waits for the child
		b.comm[101] = "true"
		b.exec(t0+70_000, 101, "/bin/true", 4026532000)
		b.wake(t0+90_000, 101, root)
		b.sw(t0+90_500, 101, root, event.TaskDead)
		b.sysOut(t0+90_600, root)
		b.sw(t0+95_000, root, 0, event.TaskDead)
		tracks, names := checkPerfetto(t, Analyze(b.capture(t0, t0+96_000)))

		str := func(k track) []string {
			var out []string
			for _, x := range tracks[k] {
				out = append(out, fmt.Sprintf("%s %d-%d %v", x.Name, x.s, x.e, x.Args))
			}
			return out
		}
		want := []string{
			"Blocked 0-8458 map[comm:runc waker:sandbox-trace]", // the tool is not traced: no waker_tid
			"Runnable 8458-9708 map[comm:runc]",
			"Running 9708-10001 map[comm:runc]",
			"Blocked 10001-60000 map[comm:runc syscall:clock_nanosleep waker:irq]",
			"Runnable 60000-60250 map[comm:runc]",
			"Running 60250-62000 map[comm:runc]",
			"Blocked 62000-90000 map[comm:runc syscall:wait4 waker:true waker_tid:101]",
			"Runnable 90000-90500 map[comm:runc]",
			"Running 90500-95000 map[comm:runc]",
		}
		if got := str(track{root, root}); !reflect.DeepEqual(got, want) {
			t.Errorf("root track:\n got %q\nwant %q", got, want)
		}
		// The child is renamed by its exec: the track has the last name,
		// each slice the name it had, so the exec splits a Running slice.
		want = []string{"Runnable 61000-62000 map[comm:runc]", "Running 62000-70000 map[comm:runc]", "Running 70000-90500 map[comm:true]"}
		if got := str(track{101, 101}); !reflect.DeepEqual(got, want) || names[track{101, 101}] != "true" {
			t.Errorf("child track %q: got %q, want %q", names[track{101, 101}], got, want)
		}
		crit := map[string]string{}
		for _, x := range tracks[track{critPID, critPID}] {
			crit[x.Name] = fmt.Sprint(x.Args)
		}
		for name, args := range map[string]string{
			"sandbox-trace: release":   "map[comm:runc tid:100]",
			"blocked: clock_nanosleep": "map[comm:runc tid:100 waker:irq]",
			"sandbox-trace: reap":      "map[]",
		} {
			if crit[name] != args {
				t.Errorf("critical-path slice %q: args %s, want %s", name, crit[name], args)
			}
		}
	})
	t.Run("reused tid", func(t *testing.T) {
		// Process 101 exits, and a new process 101 execs true: two thread
		// records share one track.
		b := newTB()
		b.release(0, 0)
		for _, t0 := range []uint64{10, 60} {
			b.fork(t0, root, 101, 101)
			b.wake(t0, root, 101)
			b.sysIn(t0+10, root, nrWait4)
			b.sw(t0+10, root, 101, 1)
			if t0 == 60 {
				b.comm[101] = "true"
				b.exec(t0+10, 101, "/bin/true", 4026531836)
			}
			b.wake(t0+29, 101, root)
			b.sw(t0+30, 101, root, event.TaskDead)
			b.sysOut(t0+31, root)
		}
		b.sw(100, root, 0, event.TaskDead)
		tracks, _ := checkPerfetto(t, Analyze(b.capture(0, 105)))
		var got []string
		for _, x := range tracks[track{101, 101}] {
			got = append(got, fmt.Sprintf("%s %d-%d %v", x.Name, x.s, x.e, x.Args))
		}
		want := []string{"Runnable 10-20 map[comm:runc]", "Running 20-40 map[comm:runc]", "Runnable 60-70 map[comm:runc]", "Running 70-90 map[comm:true]"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("track of tid 101:\n got %q\nwant %q", got, want)
		}
	})
}
