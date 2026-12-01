// Package analyze turns a capture into a report: per-thread state
// timelines, a critical path that partitions the command's wall time, and
// per-sandbox (cgroup) resource sums and timelines.
package analyze

import (
	"sort"

	"github.com/dbabi/sandbox-trace/internal/capture"
	"github.com/dbabi/sandbox-trace/internal/event"
	"github.com/dbabi/sandbox-trace/internal/syscalls"
)

// State of a thread over an interval.
type State uint8

// Thread states.
const (
	Unknown  State = iota
	Running        // on a CPU
	Runnable       // waiting in a run queue
	Blocked        // sleeping until something wakes it
	Dead
)

type interval struct {
	start, end uint64
	state      State
	// For Blocked: who ended the wait. waker nil means no tracked or
	// identifiable waker (irq context, lost event, or unknown).
	waker     *thread
	wakerIRQ  bool
	wakerPid  uint32 // the waker's process (tgid)
	wakerComm string
	wakerLost bool // the waker is a task whose fork record was dropped
	prevState uint64
}

type span struct {
	start, end uint64
	v          uint64
}

type change struct {
	ts uint64
	s  string
	id uint64
}

type thread struct {
	tid, tgid  uint32
	proc       *process
	parent     *thread
	born       uint64 // fork time; 0 if it existed before tracing
	dead       uint64 // final context switch; 0 if alive at the end
	pidns      uint64
	iv         []interval
	sys        []span // v = syscall nr
	faults     []span // v = vm_fault_t
	bios       []span // v = bytes
	bioReach   []uint64
	dns        []span // DNS windows its queries opened, to the answer that closed them
	dnsQueries int
	comms      []change
	cgs        []change
	// Time that dropped records leave in doubt: on-CPU time whose split
	// into user, syscall and fault is unknown, and own waits whose cause
	// is unknown.
	cpuLost, waitLost []span
	wakeLost          *span // when wakeups of this thread were dropped

	cur       State
	since     uint64
	blockPrev uint64 // sched prev_state of the current Blocked stretch
	sysOpen   bool
	sysDoubt  *span // dropped syscall records, until the next syscall record
	// A waking came while it ran. If its next switch-out is a sleep and no
	// waking comes before the switch-in, that waking ended the sleep.
	wokeRunning bool
}

// process is one thread group. A tgid that comes back after its process
// died gets a new one.
type process struct {
	// dns is when any of its threads had a DNS query outstanding.
	// Runtimes like Go send on one thread and wait on another.
	dns []span
	// dnsLost is when a dropped DNS record leaves its DNS state unknown.
	dnsLost  []span
	dnsDoubt *span // dropped DNS records, until the process's next DNS record

	// DNS pairing: a query from any thread opens the window, and an answer
	// read by any thread can close it. The records have no DNS id, so
	// queries are counted.
	dnsOut  int     // queries not answered yet
	dnsFrom uint64  // when the open window started
	dnsBy   *thread // whose query opened it
	dnsAns  uint64  // the last answer, if no query came after it
}

// query counts a DNS query that thread t sent at ts.
func (p *process) query(t *thread, ts uint64) {
	if p.dnsOut > 0 && p.dnsAns != 0 {
		// The answers stopped with queries left: those were retransmits
		// of answered ones.
		p.closeDNS(p.dnsAns)
	}
	if p.dnsOut == 0 {
		p.dnsFrom, p.dnsBy = ts, t
	}
	p.dnsOut++
	p.dnsAns = 0
}

// answer pairs a DNS answer read at ts with an outstanding query.
func (p *process) answer(ts uint64) {
	if p.dnsOut == 0 {
		return
	}
	p.dnsOut--
	p.dnsAns = ts
	if p.dnsOut == 0 {
		p.closeDNS(ts)
	}
}

// closeDNS ends the open window at ts. Its time counts for the thread
// whose query opened it.
func (p *process) closeDNS(ts uint64) {
	p.dnsBy.dns = append(p.dnsBy.dns, span{start: p.dnsFrom, end: ts})
	p.dnsOut, p.dnsAns = 0, 0
}

// widen adds span w to *d, or starts it.
func widen(d *span, w span) *span {
	if d == nil {
		return &w
	}
	d.start, d.end = min(d.start, w.start), max(d.end, w.end)
	return d
}

// model is the reconstructed per-thread history of a capture.
type model struct {
	// threads holds every thread, in the order they appeared. A tid that
	// comes back after its thread died gets a new record.
	threads []*thread
	tids    map[uint32]*thread // the current record of each tid
	root    *thread
	execs   []execInfo
	end     uint64 // last timestamp in the capture or the run's end
	// The root's first execve, where the shim execs the command: its entry
	// and its exec event (0 if not seen).
	execIn, execDone uint64
	toolPid          uint32 // capture.Meta.ToolPid
}

type execInfo struct {
	ts       uint64
	t        *thread
	filename string
	pidns    uint64
	cgid     uint64
}

// add starts a record for tid in process p (a new process if p is nil).
// It replaces the tid's earlier record: the kernel reuses a tid only after
// its thread is gone.
func (m *model) add(tid, tgid uint32, p *process) *thread {
	if p == nil {
		p = &process{}
	}
	t := &thread{tid: tid, tgid: tgid, proc: p}
	m.threads = append(m.threads, t)
	m.tids[tid] = t
	return t
}

func (t *thread) setComm(ts uint64, s string) {
	if s == "" {
		return
	}
	if n := len(t.comms); n == 0 || t.comms[n-1].s != s {
		t.comms = append(t.comms, change{ts: ts, s: s})
	}
}

func (t *thread) setCg(ts, id uint64) {
	if id == 0 {
		return
	}
	if n := len(t.cgs); n == 0 || t.cgs[n-1].id != id {
		t.cgs = append(t.cgs, change{ts: ts, id: id})
	}
}

// commAt returns the thread's name at ts (its first name if ts is earlier).
func (t *thread) commAt(ts uint64) string {
	c := at(t.comms, ts)
	if c == nil {
		return "?"
	}
	return c.s
}

func (t *thread) cgAt(ts uint64) uint64 {
	c := at(t.cgs, ts)
	if c == nil {
		return 0
	}
	return c.id
}

func at(cs []change, ts uint64) *change {
	if len(cs) == 0 {
		return nil
	}
	i := sort.Search(len(cs), func(i int) bool { return cs[i].ts > ts })
	if i == 0 {
		return &cs[0]
	}
	return &cs[i-1]
}

func (t *thread) close(end uint64, iv interval) {
	iv.start, iv.end = t.since, end
	if iv.end > iv.start {
		t.iv = append(t.iv, iv)
	}
}

// finish closes the thread's last state and open syscall at ts.
func (t *thread) finish(ts uint64) {
	switch t.cur {
	case Running, Runnable, Blocked:
		t.close(ts, interval{state: t.cur, prevState: t.blockPrev})
	}
	t.closeSyscall(ts)
}

// build replays the events in time order through a per-thread state
// machine. Only threads that are the root or were forked by a tracked
// thread get a history; switches and wakeups of other tasks are ignored.
func build(c *capture.Capture) *model {
	evs := make([]event.Event, len(c.Events))
	copy(evs, c.Events)
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].TS < evs[j].TS })

	m := &model{tids: map[uint32]*thread{}, toolPid: c.Meta.ToolPid}
	m.root = m.add(c.Meta.RootTid, c.Meta.RootTid, nil)
	known := func(tid uint32) *thread { return m.tids[tid] }

	// Records the kernel dropped, in time order. Each one puts the time
	// whose cause depends on it in doubt.
	drops := append([]capture.LostRecord(nil), c.Meta.LostRecords...)
	sort.Slice(drops, func(i, j int) bool { return drops[i].First < drops[j].First })
	orphans := map[uint32]bool{} // tasks whose fork record, or an ancestor's, was dropped
	drop := func(d capture.LostRecord) {
		w := span{start: d.First, end: max(d.Last, d.First+1)}
		t := known(d.Tid)
		switch {
		case d.Type == event.Fork:
			orphans[d.Tid] = true
		case t == nil:
		case d.Type == event.Wakeup:
			t.wakeLost = widen(t.wakeLost, w)
		case d.Type == event.SysEnter || d.Type == event.SysExit:
			t.sysDoubt = widen(t.sysDoubt, w)
		case d.Type == event.Fault:
			t.cpuLost = append(t.cpuLost, w)
			t.waitLost = append(t.waitLost, w)
		case d.Type == event.BIO:
			t.waitLost = append(t.waitLost, w)
		case d.Type == event.DNS:
			t.proc.dnsDoubt = widen(t.proc.dnsDoubt, w)
		}
	}

	for _, e := range evs {
		for len(drops) > 0 && drops[0].First < e.TS {
			drop(drops[0])
			drops = drops[1:]
		}
		if e.TS > m.end {
			m.end = e.TS
		}
		switch e.Type {
		case event.Fork:
			p := known(e.Tid)
			if p == nil {
				if orphans[e.Tid] {
					orphans[e.Arg] = true
				}
				continue
			}
			p.setComm(e.TS, e.Comm)
			p.setCg(e.TS, e.Cgid)
			if old := known(e.Arg); old != nil && old.cur != Dead {
				// Its final switch was lost: it was gone before its tid
				// came back.
				old.finish(e.TS)
				old.cur, old.dead = Dead, e.TS
			}
			var proc *process
			if uint32(e.B) == p.tgid {
				proc = p.proc // a new thread of the parent's process
			}
			ch := m.add(e.Arg, uint32(e.B), proc)
			ch.parent = p
			ch.born = e.TS
			ch.pidns = e.A
			ch.setComm(e.TS, e.Comm)
			ch.setCg(e.TS, e.Cgid)
			// Not runnable until wake_up_new_task, which the parent does.
			ch.cur, ch.since = Blocked, e.TS
		case event.Exec:
			t := known(e.Tid)
			if t == nil {
				t = known(e.Arg)
				if t == nil {
					continue
				}
			}
			if c := known(e.Arg); c != nil && c != t {
				// A thread other than the leader exec'd. It took the leader's
				// tid, and the old leader dies with the caller's old tid, so
				// the caller's old record ends here.
				if c.cur != Dead {
					c.finish(e.TS)
					c.cur, c.dead = Dead, e.TS
				}
				if t.cur == Dead {
					// The old leader's final switch came first: from it to
					// here, the leader's tid waited for the caller.
					t.since = t.dead
					t.close(e.TS, interval{state: Blocked, waker: c})
					t.cur, t.since, t.dead = Running, e.TS, 0
				}
			}
			ts := e.TS
			if t == m.root && m.execIn != 0 && m.execDone == 0 {
				// The shim exec'd the command. The work of that execve is the
				// command's, so it carries the command's name.
				m.execDone, ts = e.TS, m.execIn
				// The kernel renames the task before the exec event, so a
				// switch-out in between may have recorded the new name
				// already: drop the names recorded after the execve entry.
				t.comms = t.comms[:sort.Search(len(t.comms), func(i int) bool { return t.comms[i].ts > ts })]
			}
			t.setComm(ts, e.Comm)
			t.setCg(e.TS, e.Cgid)
			t.pidns = e.A
			m.execs = append(m.execs, execInfo{ts: e.TS, t: t, filename: e.Filename, pidns: e.A, cgid: e.Cgid})
		case event.Exit:
			if t := known(e.Tid); t != nil {
				t.setComm(e.TS, e.Comm)
			}
		case event.Wakeup:
			t := known(e.Arg)
			if t == nil {
				continue
			}
			switch t.cur {
			case Blocked, Unknown:
				iv := interval{state: Blocked, wakerComm: e.Comm, wakerIRQ: e.B == 1, wakerPid: e.Pid, prevState: t.blockPrev}
				// A dead thread's tid may now belong to an untracked task.
				if wk := known(e.Tid); !iv.wakerIRQ && wk != nil && wk.cur != Dead {
					iv.waker = wk
				} else if !iv.wakerIRQ && orphans[e.Tid] {
					iv.wakerLost = true
				}
				if t.cur == Unknown {
					t.since = 0 // asleep since before tracing started
				}
				t.close(e.TS, iv)
				t.cur, t.since = Runnable, e.TS
				t.wokeRunning = false
			case Running:
				// try_to_wake_up fires sched_waking before it looks at the
				// task. A task that was about to sleep is put back on a run
				// queue once it is off the CPU, with no second waking.
				t.wokeRunning = true
			}
		case event.Switch:
			if p := known(e.Tid); p != nil && p.cur != Dead {
				p.setComm(e.TS, e.Comm)
				p.setCg(e.TS, e.Cgid)
				switch p.cur {
				case Running:
					p.close(e.TS, interval{state: Running})
				case Runnable, Blocked:
					// Missed the switch-in: running for part of it, but
					// not known which part.
					p.close(e.TS, interval{state: Unknown})
				}
				switch {
				case e.A&event.TaskDead != 0:
					p.cur, p.dead = Dead, e.TS
					p.closeSyscall(e.TS)
				case e.B == 1 || e.A == 0:
					p.cur, p.since = Runnable, e.TS
					p.wokeRunning = false
				default:
					p.cur, p.since = Blocked, e.TS
					p.blockPrev = e.A
				}
			}
			if n := known(e.Arg); n != nil && n.cur != Dead {
				switch n.cur {
				case Runnable:
					n.close(e.TS, interval{state: Runnable})
				case Blocked:
					// Woken without a wakeup record. Unknown if the capture
					// says one was dropped while it ran or slept; runnable
					// since the switch-out if a waking came while it ran.
					iv := interval{state: Blocked, prevState: n.blockPrev}
					from := n.since
					if k := len(n.iv); k > 0 {
						from = n.iv[k-1].start
					}
					if d := n.wakeLost; d != nil && d.start <= e.TS && from < d.end {
						iv.state = Unknown
					} else if n.wokeRunning {
						iv = interval{state: Runnable}
					}
					n.close(e.TS, iv)
				case Running:
					// Missed the switch-out: state since then is unknown.
					n.close(e.TS, interval{state: Unknown})
				}
				n.cur, n.since = Running, e.TS
				n.wokeRunning = false
			}
		case event.SysEnter:
			t := known(e.Tid)
			if t == nil {
				continue
			}
			t.setComm(e.TS, e.Comm)
			t.setCg(e.TS, e.Cgid)
			t.settle(e.TS)
			t.closeSyscall(e.TS)
			t.sys = append(t.sys, span{start: e.TS, end: 0, v: e.A})
			t.sysOpen = true
			if t == m.root && m.execIn == 0 && syscalls.Name(c.Meta.Arch, int64(e.A)) == "execve" {
				m.execIn = e.TS
			}
		case event.SysExit:
			if t := known(e.Tid); t != nil {
				t.setCg(e.TS, e.Cgid)
				t.settle(e.TS)
				t.closeSyscall(e.TS)
			}
		case event.Fault:
			if t := known(e.Tid); t != nil && e.A <= e.TS {
				t.faults = append(t.faults, span{start: e.A, end: e.TS, v: e.B})
			}
		case event.BIO:
			if t := known(e.Tid); t != nil && e.A <= e.TS {
				t.bios = append(t.bios, span{start: e.A, end: e.TS, v: e.B})
			}
		case event.DNS:
			t := known(e.Tid)
			if t == nil {
				continue
			}
			if d := t.proc.dnsDoubt; d != nil && d.end <= e.TS {
				t.proc.dnsLost = append(t.proc.dnsLost, span{start: d.start, end: e.TS})
				t.proc.dnsDoubt = nil
			}
			if e.A == event.DNSQuery {
				t.dnsQueries++
				t.proc.query(t, e.TS)
			} else {
				t.proc.answer(e.TS)
			}
		}
	}

	if c.Meta.EndNS > m.end {
		m.end = c.Meta.EndNS
	}
	for _, d := range drops {
		drop(d)
	}
	for _, t := range m.threads {
		// Queries still unanswered: the window lasts to the end, unless an
		// answer came after the last query (then the rest were retransmits).
		if p := t.proc; p.dnsOut > 0 {
			end := m.end
			if p.dnsAns != 0 {
				end = p.dnsAns
			}
			p.closeDNS(end)
		}
	}
	for _, t := range m.threads {
		t.finish(m.end)
		// Doubts that no later record settled last to the end.
		if d := t.sysDoubt; d != nil {
			t.cpuLost = append(t.cpuLost, span{start: d.start, end: m.end})
			t.waitLost = append(t.waitLost, span{start: d.start, end: m.end})
			t.sysDoubt = nil
		}
		if d := t.proc.dnsDoubt; d != nil {
			t.proc.dnsLost = append(t.proc.dnsLost, span{start: d.start, end: m.end})
			t.proc.dnsDoubt = nil
		}
		t.cpuLost, t.waitLost, t.proc.dnsLost = merge(t.cpuLost), merge(t.waitLost), merge(t.proc.dnsLost)
		t.proc.dns = merge(append(t.proc.dns, t.dns...))
		sort.Slice(t.faults, func(i, j int) bool { return t.faults[i].start < t.faults[j].start })
		sort.Slice(t.bios, func(i, j int) bool { return t.bios[i].start < t.bios[j].start })
		t.bioReach = reach(t.bios)
	}
	return m
}

// merge sorts spans and joins overlapping ones.
func merge(ss []span) []span {
	sort.Slice(ss, func(i, j int) bool { return ss[i].start < ss[j].start })
	var out []span
	for _, x := range ss {
		if n := len(out); n > 0 && x.start <= out[n-1].end {
			out[n-1].end = max(out[n-1].end, x.end)
			continue
		}
		out = append(out, x)
	}
	return out
}

// closeSyscall ends an open syscall (normally at its exit; at the next
// enter or the thread's death when the exit was not seen).
func (t *thread) closeSyscall(ts uint64) {
	if !t.sysOpen {
		return
	}
	t.sys[len(t.sys)-1].end = ts
	t.sysOpen = false
}

// settle ends the doubt from dropped syscall records at the first syscall
// record after the last drop: from there on the thread's syscall state is
// known again.
func (t *thread) settle(ts uint64) {
	if d := t.sysDoubt; d != nil && d.end <= ts {
		t.cpuLost = append(t.cpuLost, span{start: d.start, end: ts})
		t.waitLost = append(t.waitLost, span{start: d.start, end: ts})
		t.sysDoubt = nil
	}
}

// hits reports whether any span overlaps [s, e). ss is sorted by start and
// its spans do not overlap each other.
func hits(ss []span, s, e uint64) bool {
	i := sort.Search(len(ss), func(i int) bool { return ss[i].end > s })
	return i < len(ss) && ss[i].start < e
}

// spanAt returns the span containing ts, from spans sorted by start and
// not overlapping each other.
func spanAt(ss []span, ts uint64) *span {
	i := sort.Search(len(ss), func(i int) bool { return ss[i].start > ts })
	if i == 0 {
		return nil
	}
	if s := &ss[i-1]; ts < s.end {
		return s
	}
	return nil
}

// reach returns the running maximum of the ends of spans sorted by start:
// reach(ss)[i] is the latest end in ss[:i+1].
func reach(ss []span) []uint64 {
	r := make([]uint64, len(ss))
	var m uint64
	for i, x := range ss {
		m = max(m, x.end)
		r[i] = m
	}
	return r
}

// overlaps reports whether any span overlaps [s, e), in O(log n). ss is
// sorted by start and r is reach(ss). The spans may overlap each other, so
// a long span that started earlier can still cover [s, e): the running
// maximum of the ends catches it.
func overlaps(ss []span, r []uint64, s, e uint64) bool {
	i := sort.Search(len(ss), func(i int) bool { return ss[i].start >= e })
	return i > 0 && r[i-1] > s
}
