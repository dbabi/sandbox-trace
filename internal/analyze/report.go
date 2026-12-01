package analyze

import (
	"cmp"
	"sort"

	"github.com/dbabi/sandbox-trace/internal/capture"
	"github.com/dbabi/sandbox-trace/internal/syscalls"
)

// Row is one line of a breakdown.
type Row struct {
	// Tgid and Exec are set in by-process rows only: the process, and the
	// last file it exec'd. Name is then the process's last name.
	Tgid uint32  `json:"tgid,omitempty"`
	Name string  `json:"name"`
	Exec string  `json:"exec,omitempty"`
	NS   uint64  `json:"ns"`
	Pct  float64 `json:"pct"` // of wall time
}

// SyscallStat sums one syscall over a sandbox (all threads, not just the
// critical path). NS runs from entry to exit, so it includes waits; OnCPU
// is the part of it spent running.
type SyscallStat struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	NS    uint64 `json:"ns"`
	OnCPU uint64 `json:"oncpu_ns"`
}

// Bucket is one time slice of a sandbox's timeline. Times are summed over
// all its threads, so OnCPU can exceed the bucket width on several CPUs.
type Bucket struct {
	OnCPU   uint64 `json:"oncpu_ns"`
	Runq    uint64 `json:"runq_ns"`
	Fault   uint64 `json:"fault_ns"`
	IO      uint64 `json:"io_ns"`
	MemPeak uint64 `json:"mem_peak_bytes,omitempty"`
}

// Sandbox is everything measured in one cgroup.
type Sandbox struct {
	Cgid   uint64   `json:"cgroup_id"`
	Path   string   `json:"path"`
	Launch bool     `json:"launch"` // the cgroup the command was started in
	PidNS  []uint64 `json:"pidns"`
	Stats

	MemFirst   uint64 `json:"mem_first_bytes"`
	MemPeak    uint64 `json:"mem_peak_bytes"`
	MemLast    uint64 `json:"mem_last_bytes"`
	MemSamples int    `json:"mem_samples"`

	FirstNS uint64 `json:"first_ns"` // first activity, relative to start
	LastNS  uint64 `json:"last_ns"`

	TopSyscalls []SyscallStat `json:"top_syscalls"`
	Buckets     []Bucket      `json:"buckets"`
}

// PidNamespace is everything measured in one PID namespace, except memory
// and the timelines: a memory sample has only a cgroup.
type PidNamespace struct {
	Inode uint64 `json:"pidns"`
	Stats

	threads map[*thread]bool
	procs   map[*process]bool
}

// Stats are the sums over all threads of a cgroup or a PID namespace, not
// only the critical path.
type Stats struct {
	Threads int `json:"threads"`
	Procs   int `json:"procs"`

	CritNS     uint64 `json:"critical_ns"` // critical-path time spent here
	OnCPU      uint64 `json:"oncpu_ns"`
	RunqNS     uint64 `json:"runq_ns"`
	RunqMax    uint64 `json:"runq_max_ns"`
	RunqWaits  int    `json:"runq_waits"`
	Faults     int    `json:"faults"`
	Major      int    `json:"major_faults"`
	FaultNS    uint64 `json:"fault_ns"`
	Syscalls   int    `json:"syscalls"`
	SyscallNS  uint64 `json:"syscall_ns"`       // entry to exit, so it includes waits
	SyscallCPU uint64 `json:"syscall_oncpu_ns"` // the running part of SyscallNS
	BIOs       int    `json:"bios"`
	BIOBytes   uint64 `json:"bio_bytes"`
	BIONS      uint64 `json:"bio_ns"`
	DNSQueries int    `json:"dns_queries"`
	DNSNS      uint64 `json:"dns_ns"`
	DNSMax     uint64 `json:"dns_max_ns"`
}

func (st *Stats) runq(n uint64) {
	st.RunqNS += n
	st.RunqWaits++
	st.RunqMax = max(st.RunqMax, n)
}

func (st *Stats) fault(n uint64, major bool) {
	st.Faults++
	if major {
		st.Major++
	}
	st.FaultNS += n
}

func (st *Stats) syscall(n, cpu uint64) {
	st.Syscalls++
	st.SyscallNS += n
	st.SyscallCPU += cpu
}

func (st *Stats) bio(bytes, n uint64) {
	st.BIOs++
	st.BIOBytes += bytes
	st.BIONS += n
}

func (st *Stats) dns(t *thread) {
	st.DNSQueries += t.dnsQueries
	for _, d := range t.dns {
		st.DNSNS += d.end - d.start
		st.DNSMax = max(st.DNSMax, d.end-d.start)
	}
}

// Mark is a point on the run's timeline.
type Mark struct {
	NS     uint64 `json:"ns"` // relative to start
	Tid    uint32 `json:"tid"`
	Comm   string `json:"comm"`
	Cgid   uint64 `json:"cgroup"`
	PidNS  uint64 `json:"pidns"`
	What   string `json:"what"`
	Detail string `json:"detail,omitempty"`
}

// Proc is a tracked process.
type Proc struct {
	PID  uint32 `json:"pid"`
	Comm string `json:"comm"`
}

// Report is the analysis of one run.
type Report struct {
	Command  []string `json:"command"`
	Kernel   string   `json:"kernel"`
	Arch     string   `json:"arch"`
	ExitCode *int     `json:"exit_code,omitempty"` // nil if StillRunning
	Lost     uint64   `json:"lost_events"`
	Skipped  uint64   `json:"skipped_records"` // records that did not decode
	// Inserts into the tracked, bio_inflight and cgroups_seen maps that
	// failed because the map was full (see capture.Meta).
	TrackedFull uint64            `json:"tracked_full"`
	BIOFull     uint64            `json:"bio_inflight_full"`
	CgroupsFull uint64            `json:"cgroups_seen_full"`
	Events      int               `json:"events"`
	Attached    []string          `json:"attached_hooks"`
	Missing     map[string]string `json:"missing_hooks,omitempty"`
	IRQCheckOff string            `json:"irq_check_off,omitempty"` // see capture.Meta
	// StillRunning means tracing stopped at the -duration before the
	// command exited.
	StillRunning bool `json:"still_running,omitempty"`
	// Alive lists the tracked processes, other than the command's own,
	// that were still running at the end of the capture.
	Alive []Proc `json:"alive_at_end,omitempty"`
	// Build is the sandbox-trace version that recorded the run, and
	// BPFSHA256 the SHA-256 of its BPF object; "unknown" for a capture
	// from before they were recorded.
	Build     string `json:"build"`
	BPFSHA256 string `json:"bpf_sha256"`

	WallNS      uint64  `json:"wall_ns"` // release of the command to wait() returning, or to the -duration stop
	ExplainedNS uint64  `json:"explained_ns"`
	Explained   float64 `json:"explained_pct"`
	// SpecificNS is the critical-path time with a specific cause: every
	// kind except unknown and blocked.
	SpecificNS  uint64  `json:"specific_ns"`
	Specific    float64 `json:"specific_pct"`
	LostThreads int     `json:"lost_threads,omitempty"` // threads the capture says lost records; 0 if it does not say
	// ReadyNS is when the first process in a new PID namespace exec'd
	// (the sandbox's first program), relative to start; 0 if none.
	ReadyNS uint64 `json:"ready_ns"`
	// ReadyPath is the critical path from release to that exec; it tiles
	// [start, start+ReadyNS). ReadyByKind sums it by kind, in percent of
	// ReadyNS. Both are empty when ReadyNS is 0.
	ReadyPath   []Segment `json:"ready_path,omitempty"`
	ReadyByKind []Row     `json:"ready_by_kind,omitempty"`

	ByKind    []Row `json:"by_kind"`
	ByDetail  []Row `json:"by_detail"`
	ByProcess []Row `json:"by_process"`

	BucketNS      uint64          `json:"bucket_ns"`
	Sandboxes     []*Sandbox      `json:"sandboxes"`
	PidNamespaces []*PidNamespace `json:"pid_namespaces"` // sorted by inode number
	Timeline      []Mark          `json:"timeline"`
	Critical      []Segment       `json:"critical_path"`

	m     *model // thread histories, for WritePerfetto
	start uint64 // start of the run window
}

// Buckets is the number of timeline slices per sandbox.
const Buckets = 40

// Analyze builds the report for a capture.
func Analyze(c *capture.Capture) *Report {
	m := build(c)
	start, end := c.Meta.StartNS, c.Meta.EndNS
	if end <= start {
		end = m.end
	}
	r := &Report{
		Command:     c.Meta.Command,
		Kernel:      c.Meta.Kernel,
		Arch:        c.Meta.Arch,
		Lost:        c.Meta.Lost,
		Skipped:     c.Meta.Skipped,
		TrackedFull: c.Meta.TrackedFull,
		BIOFull:     c.Meta.BIOFull,
		CgroupsFull: c.Meta.CgroupsFull,
		Events:      len(c.Events),
		Attached:    c.Meta.Attached,
		Missing:     c.Meta.Missing,
		IRQCheckOff: c.Meta.IRQCheckOff,
		WallNS:      end - start,
		m:           m,
		start:       start,
	}
	r.Build, r.BPFSHA256 = cmp.Or(c.Meta.Build, "unknown"), cmp.Or(c.Meta.BPFSHA256, "unknown")
	if c.Meta.StillRunning {
		r.StillRunning = true
	} else {
		code := c.Meta.ExitCode
		r.ExitCode = &code
	}
	tids := map[uint32]bool{}
	for _, l := range c.Meta.LostRecords {
		tids[l.Tid] = true
	}
	r.LostThreads = len(tids)
	r.Critical = criticalPath(m, c.Meta.Arch, start, end)
	r.ByKind, r.ByDetail, r.ByProcess = breakdowns(m, r.Critical, r.WallNS)
	for _, s := range r.Critical {
		if s.Kind != KindUnknown {
			r.ExplainedNS += s.End - s.Start
		}
		if s.Kind != KindUnknown && s.Kind != KindBlocked {
			r.SpecificNS += s.End - s.Start
		}
	}
	if r.WallNS > 0 {
		r.Explained = 100 * float64(r.ExplainedNS) / float64(r.WallNS)
		r.Specific = 100 * float64(r.SpecificNS) / float64(r.WallNS)
	}
	var readyT *thread
	r.Timeline, r.ReadyNS, readyT = timeline(m, c, start)
	if r.ReadyNS > 0 {
		// Walk back from the thread that exec'd, with the same rules.
		w := &walker{m: m, arch: c.Meta.Arch}
		w.attribute(readyT, start, start+r.ReadyNS, 0)
		r.ReadyPath = w.out
		r.ReadyByKind, _, _ = breakdowns(m, r.ReadyPath, r.ReadyNS)
	}
	r.Alive = alive(m)
	r.BucketNS = max(1, (r.WallNS+Buckets-1)/Buckets)
	r.Sandboxes, r.PidNamespaces = sandboxes(m, c, r, start, end)
	return r
}

// alive lists the processes, other than root's, with a thread still alive
// at the end of the capture.
func alive(m *model) []Proc {
	live := map[uint32]bool{}
	for _, t := range m.threads {
		if t.dead == 0 && t.proc != m.root.proc {
			live[t.tgid] = true
		}
	}
	var out []Proc
	for pid := range live {
		comm := "?"
		if t := m.tids[pid]; t != nil {
			comm = t.commAt(m.end)
		}
		out = append(out, Proc{PID: pid, Comm: comm})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out
}

func pct(ns, wall uint64) float64 {
	if wall == 0 {
		return 0
	}
	return 100 * float64(ns) / float64(wall)
}

func rows(sums map[string]uint64, wall uint64) []Row {
	out := make([]Row, 0, len(sums))
	for k, v := range sums {
		out = append(out, Row{Name: k, NS: v, Pct: pct(v, wall)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NS != out[j].NS {
			return out[i].NS > out[j].NS
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// name is the segment's kind and detail, as in "cpu: syscall: read".
func (s Segment) name() string {
	if s.Detail == "" {
		return string(s.Kind)
	}
	return string(s.Kind) + ": " + s.Detail
}

func breakdowns(m *model, segs []Segment, wall uint64) (kind, detail, proc []Row) {
	k, d, p := map[string]uint64{}, map[string]uint64{}, map[uint32]uint64{}
	for _, s := range segs {
		n := s.End - s.Start
		k[string(s.Kind)] += n
		name := s.name()
		if s.Waker != "" {
			name += " (woken by " + s.Waker + ")"
		}
		d[name] += n
		if s.t != nil && s.Kind != KindTool && s.Kind != KindUnknown {
			p[s.t.tgid] += n
		}
	}
	return rows(k, wall), rows(d, wall), procRows(m, p, wall)
}

// procRows makes one row per process. A process is named by its leader's
// last name and the last file any of its threads exec'd.
func procRows(m *model, sums map[uint32]uint64, wall uint64) []Row {
	leader, exec := map[uint32]*thread{}, map[uint32]string{}
	for _, t := range m.threads {
		if t.tid == t.tgid {
			leader[t.tgid] = t
		}
	}
	for _, x := range m.execs {
		exec[x.t.tgid] = x.filename
	}
	out := make([]Row, 0, len(sums))
	for tgid, ns := range sums {
		name := "?"
		if t := leader[tgid]; t != nil {
			name = t.commAt(m.end)
		}
		out = append(out, Row{Tgid: tgid, Name: name, Exec: exec[tgid], NS: ns, Pct: pct(ns, wall)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].NS != out[j].NS {
			return out[i].NS > out[j].NS
		}
		return out[i].Tgid < out[j].Tgid
	})
	return out
}

// timeline returns the marks, and when and by which thread the first exec
// in a new PID namespace happened.
func timeline(m *model, c *capture.Capture, start uint64) ([]Mark, uint64, *thread) {
	rel := func(ts uint64) uint64 {
		if ts < start {
			return 0
		}
		return ts - start
	}
	rootNS := m.root.pidns
	var marks []Mark
	var ready uint64
	var readyT *thread
	for _, x := range m.execs {
		mk := Mark{NS: rel(x.ts), Tid: x.t.tid, Comm: x.t.commAt(x.ts), Cgid: x.cgid, PidNS: x.pidns, What: "exec", Detail: x.filename}
		if rootNS == 0 {
			rootNS = x.pidns
		}
		if x.pidns != rootNS && ready == 0 && x.ts >= start {
			ready, readyT = rel(x.ts), x.t
			mk.What = "exec (first in new pidns)"
		}
		marks = append(marks, mk)
	}
	for _, t := range m.threads {
		if t.born != 0 && t.parent != nil {
			if p := t.parent; p.pidns != 0 && t.pidns != p.pidns {
				marks = append(marks, Mark{NS: rel(t.born), Tid: t.tid, Comm: t.commAt(t.born), Cgid: t.cgAt(t.born), PidNS: t.pidns, What: "fork into new pidns"})
			}
		}
		for i, cg := range t.cgs {
			if i > 0 && t.tid == t.tgid {
				marks = append(marks, Mark{NS: rel(cg.ts), Tid: t.tid, Comm: t.commAt(cg.ts), Cgid: cg.id, PidNS: t.pidns, What: "cgroup change", Detail: c.Cgroups[cg.id]})
			}
		}
		if t.dead != 0 && t.tid == t.tgid {
			marks = append(marks, Mark{NS: rel(t.dead), Tid: t.tid, Comm: t.commAt(t.dead), Cgid: t.cgAt(t.dead), PidNS: t.pidns, What: "exit"})
		}
	}
	sort.SliceStable(marks, func(i, j int) bool {
		if marks[i].NS != marks[j].NS {
			return marks[i].NS < marks[j].NS
		}
		return marks[i].Tid < marks[j].Tid
	})
	return marks, ready, readyT
}

// clip returns the part of [s, e) inside [lo, hi).
func clip(s, e, lo, hi uint64) (uint64, uint64, bool) {
	s, e = max(s, lo), min(e, hi)
	return s, e, e > s
}

// onCPU is how long t was Running during [s, e).
func onCPU(t *thread, s, e uint64) uint64 {
	var n uint64
	i := sort.Search(len(t.iv), func(i int) bool { return t.iv[i].end > s })
	for ; i < len(t.iv) && t.iv[i].start < e; i++ {
		if iv := &t.iv[i]; iv.state == Running {
			n += min(iv.end, e) - max(iv.start, s)
		}
	}
	return n
}

// sandboxes sums the run per cgroup and per PID namespace. A thread's
// items go to the cgroup it was in at each item, and to its namespace.
func sandboxes(m *model, c *capture.Capture, r *Report, start, end uint64) ([]*Sandbox, []*PidNamespace) {
	nsBy := map[uint64]*PidNamespace{}
	getNS := func(t *thread) *PidNamespace {
		p := nsBy[t.pidns]
		if p == nil {
			p = &PidNamespace{Inode: t.pidns, threads: map[*thread]bool{}, procs: map[*process]bool{}}
			nsBy[t.pidns] = p
		}
		return p
	}
	by := map[uint64]*Sandbox{}
	get := func(id uint64) *Sandbox {
		sb := by[id]
		if sb == nil {
			sb = &Sandbox{Cgid: id, Path: c.Cgroups[id], Launch: id == c.Meta.LaunchCgroup, Buckets: make([]Bucket, Buckets), FirstNS: ^uint64(0)}
			if sb.Path == "" {
				sb.Path = "(gone before it could be named)"
			}
			by[id] = sb
		}
		return sb
	}
	// spread adds [s, e) to the buckets it covers.
	spread := func(sb *Sandbox, s, e uint64, f func(*Bucket, uint64)) {
		for s < e {
			i := (s - start) / r.BucketNS
			if i >= Buckets {
				return
			}
			bEnd := start + (i+1)*r.BucketNS
			n := min(e, bEnd) - s
			f(&sb.Buckets[i], n)
			s += n
		}
	}
	touch := func(sb *Sandbox, s, e uint64) {
		sb.FirstNS = min(sb.FirstNS, s-start)
		sb.LastNS = max(sb.LastNS, e-start)
	}
	type key struct {
		cg uint64
		nr uint64
	}
	sc := map[key]*SyscallStat{}
	threads := map[uint64]map[*thread]bool{}
	procs := map[uint64]map[*process]bool{}
	pidns := map[uint64]map[uint64]bool{}
	note := func(cg uint64, t *thread) {
		if threads[cg] == nil {
			threads[cg], procs[cg], pidns[cg] = map[*thread]bool{}, map[*process]bool{}, map[uint64]bool{}
		}
		threads[cg][t] = true
		procs[cg][t.proc] = true
		if t.pidns != 0 {
			pidns[cg][t.pidns] = true
		}
	}

	for _, t := range m.threads {
		p := getNS(t)
		for _, iv := range t.iv {
			s, e, ok := clip(iv.start, iv.end, start, end)
			if !ok {
				continue
			}
			cg := t.cgAt(iv.end - 1)
			if cg == 0 {
				continue
			}
			sb := get(cg)
			note(cg, t)
			p.threads[t], p.procs[t.proc] = true, true
			switch iv.state {
			case Running:
				touch(sb, s, e)
				sb.OnCPU += e - s
				p.OnCPU += e - s
				spread(sb, s, e, func(b *Bucket, n uint64) { b.OnCPU += n })
			case Runnable:
				sb.runq(e - s)
				p.runq(e - s)
				spread(sb, s, e, func(b *Bucket, n uint64) { b.Runq += n })
			}
		}
		for _, f := range t.faults {
			s, e, ok := clip(f.start, f.end, start, end)
			if !ok {
				continue
			}
			sb := get(t.cgAt(f.end))
			sb.fault(e-s, isMajor(f.v))
			p.fault(e-s, isMajor(f.v))
			spread(sb, s, e, func(b *Bucket, n uint64) { b.Fault += n })
		}
		for _, x := range t.sys {
			if x.start < start || x.start >= end {
				continue
			}
			s, e := x.start, min(x.end, end)
			cpu := onCPU(t, s, e)
			cg := t.cgAt(x.start)
			get(cg).syscall(e-s, cpu)
			p.syscall(e-s, cpu)
			k := key{cg, x.v}
			if sc[k] == nil {
				sc[k] = &SyscallStat{Name: syscalls.Name(c.Meta.Arch, int64(x.v))}
			}
			sc[k].Count++
			sc[k].NS += e - s
			sc[k].OnCPU += cpu
		}
		for _, b := range t.bios {
			s, e, ok := clip(b.start, b.end, start, end)
			if !ok {
				continue
			}
			sb := get(t.cgAt(b.start))
			sb.bio(b.v, e-s)
			p.bio(b.v, e-s)
			spread(sb, s, e, func(bk *Bucket, n uint64) { bk.IO += n })
		}
		if t.dnsQueries > 0 {
			get(t.cgAt(end)).dns(t)
			p.dns(t)
		}
	}
	for _, s := range r.Critical {
		if s.Cgid != 0 {
			get(s.Cgid).CritNS += s.End - s.Start
		}
		if s.t != nil {
			getNS(s.t).CritNS += s.End - s.Start
		}
	}
	for _, ms := range c.Mem {
		sb := by[ms.Cgid]
		if sb == nil || ms.TS < start || ms.TS > end {
			continue
		}
		if sb.MemSamples == 0 {
			sb.MemFirst = ms.Bytes
		}
		sb.MemSamples++
		sb.MemPeak = max(sb.MemPeak, ms.Bytes)
		sb.MemLast = ms.Bytes
		if i := (ms.TS - start) / r.BucketNS; i < Buckets {
			sb.Buckets[i].MemPeak = max(sb.Buckets[i].MemPeak, ms.Bytes)
		}
	}

	out := make([]*Sandbox, 0, len(by))
	for id, sb := range by {
		sb.Threads, sb.Procs = len(threads[id]), len(procs[id])
		for ns := range pidns[id] {
			sb.PidNS = append(sb.PidNS, ns)
		}
		sort.Slice(sb.PidNS, func(i, j int) bool { return sb.PidNS[i] < sb.PidNS[j] })
		for k, v := range sc {
			if k.cg == id {
				sb.TopSyscalls = append(sb.TopSyscalls, *v)
			}
		}
		sort.Slice(sb.TopSyscalls, func(i, j int) bool {
			a, b := sb.TopSyscalls[i], sb.TopSyscalls[j]
			if a.NS != b.NS {
				return a.NS > b.NS
			}
			return a.Name < b.Name
		})
		if len(sb.TopSyscalls) > 10 {
			sb.TopSyscalls = sb.TopSyscalls[:10]
		}
		if sb.FirstNS == ^uint64(0) {
			sb.FirstNS = 0
		}
		out = append(out, sb)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Launch != out[j].Launch {
			return out[i].Launch
		}
		if out[i].FirstNS != out[j].FirstNS {
			return out[i].FirstNS < out[j].FirstNS
		}
		return out[i].Cgid < out[j].Cgid
	})

	delete(nsBy, 0) // threads whose namespace was never seen
	nss := make([]*PidNamespace, 0, len(nsBy))
	for _, p := range nsBy {
		p.Threads, p.Procs = len(p.threads), len(p.procs)
		nss = append(nss, p)
	}
	sort.Slice(nss, func(i, j int) bool { return nss[i].Inode < nss[j].Inode })
	return out, nss
}
