package analyze

import (
	"sort"

	"github.com/dbabi/sandbox-trace/internal/event"
	"github.com/dbabi/sandbox-trace/internal/syscalls"
)

// Kind is the top-level category of a critical-path segment.
type Kind string

// Segment kinds. Together they partition the traced wall time.
const (
	KindUser    Kind = "cpu: user"      // on CPU, not in a syscall or fault
	KindSyscall Kind = "cpu: syscall"   // on CPU inside a syscall
	KindFault   Kind = "page fault"     // in handle_mm_fault, on CPU or blocked
	KindRunq    Kind = "run-queue wait" // runnable, not running
	KindIO      Kind = "block I/O wait" // blocked while own block request in flight
	KindDNS     Kind = "DNS wait"       // blocked with a DNS query outstanding
	KindBlocked Kind = "blocked"        // blocked, woken by an untracked task/irq
	KindTool    Kind = "sandbox-trace"  // release, launch shim and reap of the command by this tool
	KindUnknown Kind = "unknown"        // no data (gap in the trace)
)

// Segment is one piece of the critical path: during [Start, End) the
// command's completion was waiting on thread Tid doing Kind/Detail.
type Segment struct {
	Start  uint64 `json:"start"`
	End    uint64 `json:"end"`
	Tid    uint32 `json:"tid"`
	Comm   string `json:"comm"`
	Cgid   uint64 `json:"cgroup"`
	Kind   Kind   `json:"kind"`
	Detail string `json:"detail,omitempty"`
	// Waker names who ended a blocked wait outside the traced tree
	// ("irq", a kernel thread, another process).
	Waker string `json:"waker,omitempty"`

	t *thread // the record of Tid: a reused tid has more than one
}

// toolComm is this tool's task name; it wakes the command to start it.
const toolComm = "sandbox-trace"

// maxDepth bounds waker recursion; deeper chains are attributed to the
// blocked reason. Each level is a wait nested inside another wait.
const maxDepth = 1000

type walker struct {
	m    *model
	arch string
	out  []Segment
}

func (w *walker) emit(t *thread, s, e uint64, k Kind, detail, waker string) {
	if s < w.m.execIn && k != KindTool && k != KindUnknown {
		// Before the root's first execve, the shim runs: this tool's time.
		x := min(e, w.m.execIn)
		w.emit(t, s, x, KindTool, "shim", "")
		s = x
	}
	if e <= s {
		return
	}
	seg := Segment{Start: s, End: e, Kind: k, Detail: detail, Waker: waker}
	if t != nil {
		seg.Tid, seg.Comm, seg.Cgid, seg.t = t.tid, t.commAt(e-1), t.cgAt(e-1), t
	}
	if n := len(w.out); n > 0 {
		l := &w.out[n-1]
		if l.End == s && l.t == seg.t && l.Kind == k && l.Detail == detail && l.Waker == waker && l.Comm == seg.Comm && l.Cgid == seg.Cgid {
			l.End = e
			return
		}
	}
	w.out = append(w.out, seg)
}

// attribute explains [from, to) of thread t: what was the work that t
// was doing, or waiting on, during that time. Blocked time is explained by
// the thread that ended the wait, recursively; time before a thread was
// born is explained by its parent.
func (w *walker) attribute(t *thread, from, to uint64, depth int) {
	if to <= from {
		return
	}
	if t == nil {
		w.emit(nil, from, to, KindUnknown, "", "")
		return
	}
	if t.born > from && t.parent != nil && depth < maxDepth {
		b := min(t.born, to)
		w.attribute(t.parent, from, b, depth+1)
		from = b
	}
	cursor := from
	i := sort.Search(len(t.iv), func(i int) bool { return t.iv[i].end > from })
	for ; i < len(t.iv) && t.iv[i].start < to && cursor < to; i++ {
		iv := &t.iv[i]
		s, e := max(iv.start, cursor), min(iv.end, to)
		if e <= s {
			continue
		}
		if s > cursor {
			w.emit(t, cursor, s, KindUnknown, "", "")
		}
		switch iv.state {
		case Running:
			w.running(t, s, e)
		case Runnable:
			w.emit(t, s, e, KindRunq, "", "")
		case Blocked:
			if wk := iv.waker; wk != nil && wk != t && depth < maxDepth {
				w.attribute(wk, s, e, depth+1)
			} else if w.byTool(iv) {
				w.emit(t, s, e, KindTool, "release", "")
			} else if t == w.m.root && iv.start >= w.m.execIn && iv.start < w.m.execDone && !iv.wakerIRQ && iv.wakerPid == t.tgid {
				// The shim's execve waits for the shim's own Go threads,
				// which are not traced, to exit.
				w.emit(t, s, e, KindTool, "shim", "")
			} else if iv.wakerLost || hits(t.waitLost, s, e) || hits(t.proc.dnsLost, s, e) {
				// A dropped record hides who ended the wait or what it was.
				w.emit(t, s, e, KindUnknown, "", "")
			} else {
				k, d := w.blockedReason(t, iv, s, e)
				dnsFrom := s
				// A query sent during the wait and still outstanding when it
				// ends makes the wait DNS wait from that query on.
				if q := spanAt(t.proc.dns, iv.end); q != nil && q.start > iv.start && k != KindDNS {
					dnsFrom = min(max(q.start, s), e)
					w.emit(t, s, dnsFrom, k, d, wakerName(iv))
					k, d = KindDNS, w.syscallAt(t, iv.start)
				}
				w.emit(t, dnsFrom, e, k, d, wakerName(iv))
			}
		default:
			w.emit(t, s, e, KindUnknown, "", "")
		}
		cursor = e
	}
	if cursor < to {
		w.emit(t, cursor, to, KindUnknown, "", "")
	}
}

// byTool reports whether this tool ended the wait: a wakeup from one of
// its threads, outside irq context (an irq can interrupt a tracer thread).
// Captures without the tool's pid match it by task name.
func (w *walker) byTool(iv *interval) bool {
	switch {
	case iv.wakerIRQ:
		return false
	case w.m.toolPid != 0:
		return iv.wakerPid == w.m.toolPid
	default:
		return iv.wakerComm == toolComm
	}
}

func wakerName(iv *interval) string {
	switch {
	case iv.wakerIRQ:
		return "irq"
	case iv.wakerComm != "":
		return iv.wakerComm
	default:
		return ""
	}
}

// running splits an on-CPU stretch into user time, syscalls and faults.
// A fault inside a syscall (copy to/from user) counts as a fault. Time
// that dropped records leave in doubt is unknown.
func (w *walker) running(t *thread, s, e uint64) {
	pts := []uint64{s, e}
	add := func(ss []span) {
		i := sort.Search(len(ss), func(i int) bool { return ss[i].end > s })
		for ; i < len(ss) && ss[i].start < e; i++ {
			if ss[i].start > s {
				pts = append(pts, ss[i].start)
			}
			if ss[i].end < e {
				pts = append(pts, ss[i].end)
			}
		}
	}
	add(t.sys)
	add(t.faults)
	add(t.cpuLost)
	sort.Slice(pts, func(i, j int) bool { return pts[i] < pts[j] })
	for j := 0; j+1 < len(pts); j++ {
		a, b := pts[j], pts[j+1]
		if b <= a {
			continue
		}
		if spanAt(t.cpuLost, a) != nil {
			w.emit(t, a, b, KindUnknown, "", "")
		} else if spanAt(t.faults, a) != nil {
			w.emit(t, a, b, KindFault, "on-cpu", "")
		} else if sc := spanAt(t.sys, a); sc != nil {
			w.emit(t, a, b, KindSyscall, syscalls.Name(w.arch, int64(sc.v)), "")
		} else {
			w.emit(t, a, b, KindUser, "", "")
		}
	}
}

// syscallAt names the syscall t was in at ts, "" if none.
func (w *walker) syscallAt(t *thread, ts uint64) string {
	if x := spanAt(t.sys, ts); x != nil {
		return syscalls.Name(w.arch, int64(x.v))
	}
	return ""
}

// blockedReason names a wait nobody in the traced tree ended. The wait is
// classified by what the thread was doing when it went to sleep.
func (w *walker) blockedReason(t *thread, iv *interval, s, e uint64) (Kind, string) {
	at := iv.start
	sc := w.syscallAt(t, at)
	switch {
	case spanAt(t.proc.dns, at) != nil:
		return KindDNS, sc
	case spanAt(t.faults, at) != nil:
		if overlaps(t.bios, t.bioReach, s, e) {
			return KindFault, "blocked on I/O"
		}
		return KindFault, "blocked"
	case overlaps(t.bios, t.bioReach, s, e):
		return KindIO, sc
	case sc != "":
		return KindBlocked, sc
	default:
		return KindBlocked, ""
	}
}

// criticalPath partitions [start, end) of the run. The root process is
// followed until its last thread is gone; the rest is this tool reaping it.
func criticalPath(m *model, arch string, start, end uint64) []Segment {
	w := &walker{m: m, arch: arch}
	lead := m.root
	rootEnd := end
	last := lead
	if gone := groupDeath(m, lead.proc); gone != 0 && gone < end {
		rootEnd = gone
		last = lastToDie(m, lead.proc)
	}
	leadEnd := rootEnd
	if lead.dead != 0 && lead.dead < rootEnd {
		leadEnd = lead.dead
	}
	w.attribute(lead, start, leadEnd, 0)
	// Leader gone but other threads of the process still exiting.
	w.attribute(last, leadEnd, rootEnd, 0)
	w.emit(nil, rootEnd, end, KindTool, "reap", "")
	return w.out
}

// groupDeath is when the last thread of process p died, 0 if one is
// still alive at the end of the capture.
func groupDeath(m *model, p *process) uint64 {
	var last uint64
	for _, t := range m.threads {
		if t.proc != p {
			continue
		}
		if t.dead == 0 {
			return 0
		}
		last = max(last, t.dead)
	}
	return last
}

func lastToDie(m *model, p *process) *thread {
	var lt *thread
	var last uint64
	for _, t := range m.threads {
		if t.proc == p && t.dead >= last {
			lt, last = t, t.dead
		}
	}
	return lt
}

// isMajor reports whether a fault result says the page came from storage.
func isMajor(v uint64) bool { return v&event.VMFaultMajor != 0 }
