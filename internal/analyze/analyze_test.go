package analyze

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"math/rand"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/dbabi/sandbox-trace/internal/capture"
	"github.com/dbabi/sandbox-trace/internal/event"
)

// arm64 syscall numbers used below.
const (
	nrEpoll    = 22 // epoll_pwait
	nrClose    = 57
	nrRead     = 63
	nrWrite    = 64
	nrFutex    = 98
	nrClockNs  = 115
	nrGetpid   = 172
	nrRecvfrom = 207
	nrExecve   = 221
	nrWait4    = 260
)

const (
	root  = 100
	cgA   = 7 // launch cgroup
	cgB   = 8 // container cgroup
	tool  = 1 // this tool's pid (untracked)
	kwork = 2 // an untracked kernel thread
)

// tb builds a synthetic capture. Times are in ns from 0.
type tb struct {
	evs  []event.Event
	comm map[uint32]string
	cg   map[uint32]uint64
}

func newTB() *tb {
	return &tb{comm: map[uint32]string{root: "runc", tool: toolComm, kwork: "kworker/0:1"}, cg: map[uint32]uint64{root: cgA}}
}

func (b *tb) add(e event.Event) {
	if e.Comm == "" {
		e.Comm = b.comm[e.Tid]
	}
	if e.Cgid == 0 {
		e.Cgid = b.cg[e.Tid]
	}
	b.evs = append(b.evs, e)
}

func (b *tb) wake(ts uint64, waker, wakee uint32) {
	b.add(event.Event{TS: ts, Type: event.Wakeup, Tid: waker, Arg: wakee})
}
func (b *tb) wakeIRQ(ts uint64, wakee uint32) {
	b.add(event.Event{TS: ts, Type: event.Wakeup, Tid: 0, Arg: wakee, B: 1, Comm: "swapper/1"})
}
func (b *tb) sw(ts uint64, prev, next uint32, state uint64) {
	b.add(event.Event{TS: ts, Type: event.Switch, Tid: prev, Arg: next, A: state})
}
func (b *tb) fork(ts uint64, parent, child, tgid uint32) {
	b.forkNS(ts, parent, child, tgid, 4026531836)
}
func (b *tb) forkNS(ts uint64, parent, child, tgid uint32, pidns uint64) {
	b.comm[child] = b.comm[parent]
	b.cg[child] = b.cg[parent]
	b.add(event.Event{TS: ts, Type: event.Fork, Tid: parent, Arg: child, B: uint64(tgid), A: pidns})
}
func (b *tb) sysIn(ts uint64, tid uint32, nr uint64) {
	b.add(event.Event{TS: ts, Type: event.SysEnter, Tid: tid, A: nr})
}
func (b *tb) sysOut(ts uint64, tid uint32) {
	b.add(event.Event{TS: ts, Type: event.SysExit, Tid: tid})
}
func (b *tb) fault(s, e uint64, tid uint32, ret uint64) {
	b.add(event.Event{TS: e, Type: event.Fault, Tid: tid, A: s, B: ret})
}
func (b *tb) bio(s, e uint64, tid uint32, n uint64) {
	b.add(event.Event{TS: e, Type: event.BIO, Tid: tid, A: s, B: n})
}
func (b *tb) dns(ts uint64, tid uint32, dir uint64) {
	b.add(event.Event{TS: ts, Type: event.DNS, Tid: tid, A: dir})
}
func (b *tb) exec(ts uint64, tid uint32, file string, pidns uint64) {
	b.add(event.Event{TS: ts, Type: event.Exec, Tid: tid, Arg: tid, A: pidns, Filename: file})
}

// release wakes the root at ts and runs it from ts+run.
func (b *tb) release(ts, run uint64) {
	b.wake(ts, tool, root)
	b.sw(ts+run, 0, root, 0)
}

func (b *tb) capture(start, end uint64) *capture.Capture {
	return &capture.Capture{
		Meta:    capture.Meta{Version: capture.Version, Arch: "arm64", RootTid: root, StartNS: start, EndNS: end, LaunchCgroup: cgA, Command: []string{"runc", "run", "x"}},
		Cgroups: map[uint64]string{cgA: "/sandbox-trace-1", cgB: "/x"},
		Events:  b.evs,
	}
}

func sumKind(r *Report) map[Kind]uint64 {
	m := map[Kind]uint64{}
	for _, s := range r.Critical {
		m[s.Kind] += s.End - s.Start
	}
	return m
}

func detail(r *Report, name string) uint64 {
	for _, row := range r.ByDetail {
		if row.Name == name {
			return row.NS
		}
	}
	return 0
}

// checkPartition asserts the critical path tiles [0, wall) exactly.
func checkPartition(t *testing.T, r *Report, start uint64) {
	t.Helper()
	checkTiles(t, r.Critical, start, r.WallNS)
}

// checkTiles asserts segs tile [start, start+n) with no gap or overlap.
func checkTiles(t *testing.T, segs []Segment, start, n uint64) {
	t.Helper()
	cur := start
	for i, s := range segs {
		if s.Start != cur || s.End <= s.Start {
			t.Fatalf("segment %d %+v does not continue at %d", i, s, cur)
		}
		cur = s.End
	}
	if cur-start != n {
		t.Fatalf("segments cover %d ns, want %d", cur-start, n)
	}
}

func TestSingleThread(t *testing.T) {
	b := newTB()
	b.release(10, 2)          // blocked until 10 (tool), runnable 10..12
	b.sysIn(20, root, nrRead) // user 12..20
	b.sysOut(30, root)        // syscall 20..30
	b.sw(100, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 105))
	checkPartition(t, r, 0)
	k := sumKind(r)
	want := map[Kind]uint64{KindTool: 10 + 5, KindRunq: 2, KindUser: 8 + 70, KindSyscall: 10}
	for kind, ns := range want {
		if k[kind] != ns {
			t.Errorf("%s: got %d, want %d (all: %v)", kind, k[kind], ns, k)
		}
	}
	if r.Explained != 100 {
		t.Errorf("explained %.1f, want 100", r.Explained)
	}
	if got := detail(r, "cpu: syscall: read"); got != 10 {
		t.Errorf("read: %d", got)
	}
}

// TestShimTimeIsTool replays the launch shim after release: its own work
// up to the execve of the command, and the execve's wait for the shim's
// untracked Go threads, are this tool's time. In the second run the root
// is preempted inside the execve after the kernel renamed it, so that
// switch-out already carries the command's name.
func TestShimTimeIsTool(t *testing.T) {
	for _, preempted := range []bool{false, true} {
		b := newTB()
		b.comm[root] = "exe"
		b.release(10, 2) // tool wake-up at 10, run-queue wait to 12
		b.sysIn(20, root, nrClose)
		b.sysOut(25, root)
		b.sysIn(30, root, nrExecve)
		b.sw(35, root, 0, 2)
		b.wakeIRQ(45, root) // reading the binary
		b.sw(46, 0, root, 0)
		b.sw(50, root, 0, 258)
		// An untracked thread of the shim's process exits and wakes it.
		b.add(event.Event{TS: 60, Type: event.Wakeup, Tid: 150, Pid: root, Arg: root, Comm: "exe"})
		b.sw(61, 0, root, 0)
		if preempted {
			b.comm[root] = "crun"
			b.sw(65, root, 0, 0)
			b.sw(67, 0, root, 0)
		}
		b.add(event.Event{TS: 70, Type: event.Exec, Tid: root, Arg: root, A: 4026531836, Filename: "/usr/bin/crun", Comm: "crun"})
		b.comm[root] = "crun"
		b.sysOut(71, root)
		b.sw(100, root, 0, event.TaskDead)
		r := Analyze(b.capture(0, 105))
		checkPartition(t, r, 0)
		for _, s := range r.Critical {
			switch {
			case s.End <= 30 && s.Kind != KindTool:
				t.Errorf("preempted %v: before the execve entry, %+v is not %s", preempted, s, KindTool)
			case s.Start >= 30 && s.End <= 70 && s.Kind != KindTool && s.Comm != "crun":
				t.Errorf("preempted %v: inside the execve, %+v does not carry the command's name", preempted, s)
			}
		}
		if k := sumKind(r)[KindTool]; k != 30+10+5 {
			t.Errorf("preempted %v: %s %d, want 30 to the execve entry, 10 in it and 5 reap; rows %v", preempted, KindTool, k, r.ByDetail)
		}
		if got := detail(r, "blocked: execve (woken by irq)"); got != 10 {
			t.Errorf("preempted %v: irq-woken wait in execve %d, want 10; rows %v", preempted, got, r.ByDetail)
		}
		for _, row := range r.ByProcess {
			if row.Name == "exe" {
				t.Errorf("preempted %v: by process has an exe row: %v", preempted, r.ByProcess)
			}
		}
	}
}

func TestToolWakerByPID(t *testing.T) {
	// The tracer, pid 4000, runs as sandbox-trace-l; thread 4002 releases
	// the root.
	const tracer = 4000
	b := newTB()
	b.add(event.Event{TS: 10, Type: event.Wakeup, Tid: 4002, Pid: tracer, Arg: root, Comm: "sandbox-trace-l"})
	b.sw(10, 0, root, 0)
	// Another untracked task named sandbox-trace, in another process.
	b.sysIn(20, root, nrFutex)
	b.sw(20, root, 0, 1)
	b.add(event.Event{TS: 40, Type: event.Wakeup, Tid: 5000, Pid: 5000, Arg: root, Comm: toolComm})
	b.sw(40, 0, root, 0)
	b.sysOut(40, root)
	// An irq that interrupted a tracer thread.
	b.sysIn(50, root, nrClockNs)
	b.sw(50, root, 0, 1)
	b.add(event.Event{TS: 70, Type: event.Wakeup, Tid: 4002, Pid: tracer, Arg: root, B: 1, Comm: "sandbox-trace-l"})
	b.sw(70, 0, root, 0)
	b.sysOut(70, root)
	b.sw(80, root, 0, event.TaskDead)
	c := b.capture(0, 85)
	c.Meta.ToolPid = tracer
	r := Analyze(c)
	checkPartition(t, r, 0)
	for name, want := range map[string]uint64{
		"sandbox-trace: release":                  10,
		"blocked (woken by sandbox-trace-l)":      0,
		"blocked: futex (woken by sandbox-trace)": 20,
		"blocked: clock_nanosleep (woken by irq)": 20,
	} {
		if got := detail(r, name); got != want {
			t.Errorf("%s: %d, want %d; rows %v", name, got, want, r.ByDetail)
		}
	}
	// A capture without the tracer's pid matches the tracer by name.
	c.Meta.ToolPid = 0
	r = Analyze(c)
	for name, want := range map[string]uint64{
		"sandbox-trace: release":             20,
		"blocked (woken by sandbox-trace-l)": 10,
	} {
		if got := detail(r, name); got != want {
			t.Errorf("no tool pid: %s: %d, want %d; rows %v", name, got, want, r.ByDetail)
		}
	}
}

func TestBlockedOnChildFollowsChild(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.fork(20, root, 101, 101)
	b.wake(21, root, 101) // wake_up_new_task
	b.sysIn(30, root, nrWait4)
	b.sw(30, root, 0, 1) // root sleeps in wait4
	b.sw(40, 0, 101, 0)  // child runnable 21..40, runs 40..
	b.wake(79, 101, root)
	b.sw(80, 101, 0, event.TaskDead)
	b.sw(85, 0, root, 0)
	b.sysOut(86, root)
	b.sw(90, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 90))
	checkPartition(t, r, 0)
	// Root's wait [30,79) is explained by the child: runnable 30..40
	// (it was waiting for a CPU since 21), then running 40..79.
	k := sumKind(r)
	if k[KindRunq] != 10+6 { // child 30..40 + root 79..85
		t.Errorf("runq %d, want 16 (%v)", k[KindRunq], k)
	}
	if k[KindBlocked] != 0 {
		t.Errorf("blocked %d, want 0: the wait is fully explained by the child", k[KindBlocked])
	}
	var childNS uint64
	for _, s := range r.Critical {
		if s.Tid == 101 {
			childNS += s.End - s.Start
		}
	}
	if childNS != 79-30 {
		t.Errorf("child on critical path %d ns, want %d", childNS, 79-30)
	}
}

func TestBlockedWokenByIRQ(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.sysIn(10, root, nrClockNs)
	b.sw(10, root, 0, 1)
	b.wakeIRQ(60, root)
	b.sw(61, 0, root, 0)
	b.sysOut(61, root)
	b.sw(70, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 70))
	checkPartition(t, r, 0)
	if got := detail(r, "blocked: clock_nanosleep (woken by irq)"); got != 50 {
		t.Errorf("nanosleep blocked %d, want 50; rows %v", got, r.ByDetail)
	}
}

// TestStillRunning: a run stopped by -duration while the root sleeps ends
// in a wait nobody ended, and the report says the command still ran
// instead of giving an exit code.
func TestStillRunning(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.sysIn(10, root, nrClockNs)
	b.sw(10, root, 0, 1)
	c := b.capture(0, 100)
	c.Meta.StillRunning = true
	r := Analyze(c)
	checkPartition(t, r, 0)
	if got := detail(r, "blocked: clock_nanosleep"); got != 90 {
		t.Errorf("unended sleep %d, want 90; rows %v", got, r.ByDetail)
	}
	var text strings.Builder
	r.WriteText(&text, TextOptions{})
	js, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "(still running, kernel") || !strings.Contains(string(js), `"still_running":true`) || strings.Contains(string(js), "exit_code") {
		t.Errorf("still running not reported:\n%s\n%s", text.String(), js)
	}

	c.Meta.StillRunning, c.Meta.ExitCode = false, 3
	r = Analyze(c)
	text.Reset()
	r.WriteText(&text, TextOptions{})
	if js, _ := json.Marshal(r); !strings.Contains(text.String(), "(exit 3, kernel") || !strings.Contains(string(js), `"exit_code":3`) || strings.Contains(string(js), "still_running") {
		t.Errorf("exit code not reported:\n%s\n%s", text.String(), js)
	}
}

// TestBuildInHeader: the text header and the JSON report name the build
// and the BPF object that recorded the run, or say unknown for a capture
// from before they were recorded. The header names the build that writes
// the report when it is another one.
func TestBuildInHeader(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.sw(10, root, 0, event.TaskDead)
	c := b.capture(0, 10)
	const dirty = "v0.0.0-20261130190606-2f7e54d1a2b3+dirty"
	for _, tc := range []struct{ build, sha, analyzer, header, js string }{
		{"", "", "", "recorded by sandbox-trace unknown   bpf sha256 unknown\n", `"build":"unknown","bpf_sha256":"unknown"`},
		{"", "", dirty, "recorded by sandbox-trace unknown   bpf sha256 unknown   analyzed by sandbox-trace " + dirty + "\n", `"build":"unknown","bpf_sha256":"unknown"`},
		{"v1.2.0", "ab12", "v1.2.0", "recorded by sandbox-trace v1.2.0   bpf sha256 ab12\n", `"build":"v1.2.0","bpf_sha256":"ab12"`},
		{"v1.2.0", "ab12", dirty, "recorded by sandbox-trace v1.2.0   bpf sha256 ab12   analyzed by sandbox-trace " + dirty + "\n", `"build":"v1.2.0","bpf_sha256":"ab12"`},
	} {
		c.Meta.Build, c.Meta.BPFSHA256 = tc.build, tc.sha
		r := Analyze(c)
		var text strings.Builder
		r.WriteText(&text, TextOptions{Build: tc.analyzer})
		lines := strings.SplitAfter(text.String(), "\n")
		js, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if len(lines) < 2 || lines[1] != tc.header || !strings.Contains(string(js), tc.js) {
			t.Errorf("build %q, bpf %q, analyzed by %q: header\n%s\nwant line 2 %q and %s in the JSON", tc.build, tc.sha, tc.analyzer, text.String(), tc.header, tc.js)
		}
	}
}

// TestAliveAtEnd: processes that outlive the command are listed, whether
// their leader or another thread is the one still alive.
func TestAliveAtEnd(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.fork(10, root, 101, 101) // outlives the root
	b.comm[101] = "sleep"
	b.exec(11, 101, "/bin/sleep", 4026531836)
	b.fork(12, root, 102, 102) // dies before the root
	b.sw(13, 102, 0, event.TaskDead)
	b.fork(14, root, 103, 103) // its leader dies, a thread lives on
	b.fork(15, 103, 104, 103)
	b.sw(16, 103, 0, event.TaskDead)
	b.fork(17, root, 105, root) // a thread of the command itself
	b.sw(20, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 30))
	checkPartition(t, r, 0)
	want := []Proc{{101, "sleep"}, {103, "runc"}}
	if len(r.Alive) != len(want) || r.Alive[0] != want[0] || r.Alive[1] != want[1] {
		t.Errorf("alive %v, want %v", r.Alive, want)
	}
	var text strings.Builder
	r.WriteText(&text, TextOptions{})
	if !strings.Contains(text.String(), "warning: 2 processes besides the command were still running at the end: 101 sleep, 103 runc\n") {
		t.Errorf("no warning in\n%s", text.String())
	}
	if js, _ := json.Marshal(r); !strings.Contains(string(js), `"alive_at_end":[{"pid":101,"comm":"sleep"},{"pid":103,"comm":"runc"}]`) {
		t.Errorf("JSON: %s", js)
	}
	r.Alive = r.Alive[:1]
	text.Reset()
	r.WriteText(&text, TextOptions{})
	if !strings.Contains(text.String(), "warning: 1 process besides the command was still running at the end: 101 sleep\n") {
		t.Errorf("no warning for one process in\n%s", text.String())
	}
}

func TestSkippedRecords(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.sw(10, root, 0, event.TaskDead)
	c := b.capture(0, 10)
	c.Meta.Skipped = 2
	r := Analyze(c)
	var text strings.Builder
	r.WriteText(&text, TextOptions{})
	if !strings.Contains(text.String(), "lost 0   skipped 2   map full:") || !strings.Contains(text.String(), "warning: 2 records could not be decoded") {
		t.Errorf("skipped records not reported:\n%s", text.String())
	}
	if js, _ := json.Marshal(r); !strings.Contains(string(js), `"lost_events":0,"skipped_records":2`) {
		t.Errorf("JSON: %s", js)
	}
}

func TestUntrackedWakerNamed(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.sysIn(10, root, nrFutex)
	b.sw(10, root, 0, 1)
	b.wake(40, kwork, root)
	b.sw(40, 0, root, 0)
	b.sysOut(40, root)
	b.sw(50, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 50))
	if got := detail(r, "blocked: futex (woken by kworker/0:1)"); got != 30 {
		t.Errorf("got %d; rows %v", got, r.ByDetail)
	}
}

func TestFaultAndIO(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	// Major fault 10..50 with a read request 12..48; blocked 12..48.
	b.sw(12, root, 0, 2)
	b.bio(12, 48, root, 4096)
	b.wakeIRQ(48, root)
	b.sw(48, 0, root, 0)
	b.fault(10, 50, root, event.VMFaultMajor)
	// read() blocked on its own block request 60..90.
	b.sysIn(55, root, nrRead)
	b.sw(60, root, 0, 2)
	b.bio(60, 90, root, 8192)
	b.wakeIRQ(90, root)
	b.sw(90, 0, root, 0)
	b.sysOut(95, root)
	b.sw(100, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 100))
	checkPartition(t, r, 0)
	if got := detail(r, "page fault: blocked on I/O (woken by irq)"); got != 36 {
		t.Errorf("fault I/O %d; rows %v", got, r.ByDetail)
	}
	if got := detail(r, "page fault: on-cpu"); got != 2+2 {
		t.Errorf("fault on-cpu %d", got)
	}
	if got := detail(r, "block I/O wait: read (woken by irq)"); got != 30 {
		t.Errorf("read I/O %d; rows %v", got, r.ByDetail)
	}
	sb := r.Sandboxes[0]
	if sb.Faults != 1 || sb.Major != 1 || sb.FaultNS != 40 {
		t.Errorf("faults %+v", sb)
	}
	if sb.BIOs != 2 || sb.BIOBytes != 12288 || sb.BIONS != 36+30 {
		t.Errorf("bios %d %d %d", sb.BIOs, sb.BIOBytes, sb.BIONS)
	}
}

func TestDNSWait(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.dns(10, root, event.DNSQuery)
	b.sysIn(11, root, nrRecvfrom)
	b.sw(12, root, 0, 1)
	b.wakeIRQ(40, root)
	b.sw(41, 0, root, 0)
	b.dns(42, root, event.DNSResponse)
	b.sysOut(42, root)
	b.sw(50, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 50))
	if got := detail(r, "DNS wait: recvfrom (woken by irq)"); got != 28 {
		t.Errorf("dns %d; rows %v", got, r.ByDetail)
	}
	sb := r.Sandboxes[0]
	if sb.DNSQueries != 1 || sb.DNSNS != 32 || sb.DNSMax != 32 {
		t.Errorf("dns stats %d %d %d", sb.DNSQueries, sb.DNSNS, sb.DNSMax)
	}
}

func TestDNSWaitOnOtherThread(t *testing.T) {
	// Like Go's resolver: thread 101 sends the query, the root waits in
	// epoll_pwait and is woken by the network irq.
	b := newTB()
	b.release(0, 0)
	b.fork(1, root, 101, root)
	b.wake(1, root, 101)
	b.sw(2, root, 101, 0)
	b.dns(5, 101, event.DNSQuery)
	b.sw(6, 101, root, 1)
	b.sysIn(7, root, 22) // epoll_pwait
	b.sw(8, root, 0, 1)
	b.wakeIRQ(58, root)
	b.sw(58, 0, root, 0)
	b.sysOut(58, root)
	b.wake(59, root, 101)
	b.sw(59, root, 101, 0)
	b.dns(60, 101, event.DNSResponse)
	b.sw(61, 101, 0, event.TaskDead)
	b.sw(61, 0, root, 0)
	b.sw(70, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 70))
	checkPartition(t, r, 0)
	if got := detail(r, "DNS wait: epoll_pwait (woken by irq)"); got != 50 {
		t.Errorf("dns %d; rows %v", got, r.ByDetail)
	}
}

func TestDNSWaitStartedBeforeQuery(t *testing.T) {
	// The root sleeps in epoll_pwait at 10, thread 101 sends a query at 20,
	// an irq wakes the root at 70, then 101 reads the answer.
	for _, tc := range []struct{ answer, dns, blocked uint64 }{
		{answer: 75, dns: 50, blocked: 10}, // outstanding at the wake: DNS wait from the query on
		{answer: 40, dns: 0, blocked: 60},  // answered during the sleep: no DNS wait
	} {
		b := newTB()
		b.release(0, 0)
		b.fork(1, root, 101, root)
		b.wake(1, root, 101)
		b.sw(2, 0, 101, 0) // 101 runs on another CPU
		b.sysIn(5, root, nrEpoll)
		b.sw(10, root, 0, 1)
		b.dns(20, 101, event.DNSQuery)
		b.wakeIRQ(70, root)
		b.sw(70, 0, root, 0)
		b.sysOut(70, root)
		b.dns(tc.answer, 101, event.DNSResponse)
		b.sw(80, 101, 0, event.TaskDead)
		b.sw(90, root, 0, event.TaskDead)
		r := Analyze(b.capture(0, 90))
		checkPartition(t, r, 0)
		if got := detail(r, "DNS wait: epoll_pwait (woken by irq)"); got != tc.dns {
			t.Errorf("answer at %d: dns %d, want %d; rows %v", tc.answer, got, tc.dns, r.ByDetail)
		}
		if got := detail(r, "blocked: epoll_pwait (woken by irq)"); got != tc.blocked {
			t.Errorf("answer at %d: blocked %d, want %d; rows %v", tc.answer, got, tc.blocked, r.ByDetail)
		}
	}
}

func TestDNSAnswerOnOtherThread(t *testing.T) {
	// The root sends the query; thread 101 of its process reads the answer.
	b := newTB()
	b.release(0, 0)
	b.fork(1, root, 101, root)
	b.wake(1, root, 101)
	b.sw(2, 0, 101, 0) // 101 runs on another CPU
	b.dns(10, root, event.DNSQuery)
	b.sysIn(11, root, nrEpoll)
	b.sw(12, root, 0, 1)
	b.wakeIRQ(38, root)
	b.sw(38, 0, root, 0)
	b.sysOut(38, root)
	b.dns(40, 101, event.DNSResponse)
	b.sysIn(45, root, nrEpoll)
	b.sw(45, root, 0, 1)
	b.wakeIRQ(60, root)
	b.sw(60, 0, root, 0)
	b.sysOut(60, root)
	b.sw(70, 101, 0, event.TaskDead)
	b.sw(70, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 75))
	checkPartition(t, r, 0)
	if got := detail(r, "DNS wait: epoll_pwait (woken by irq)"); got != 26 {
		t.Errorf("dns %d; rows %v", got, r.ByDetail)
	}
	// The answer closed the window: the wait after it is not DNS wait.
	if got := detail(r, "blocked: epoll_pwait (woken by irq)"); got != 15 {
		t.Errorf("blocked %d; rows %v", got, r.ByDetail)
	}
	sb := r.Sandboxes[0]
	if sb.DNSQueries != 1 || sb.DNSNS != 30 || sb.DNSMax != 30 {
		t.Errorf("dns stats %d %d %d", sb.DNSQueries, sb.DNSNS, sb.DNSMax)
	}
}

func TestDNSTwoQueriesInFlight(t *testing.T) {
	// Two queries (A and AAAA), then an answer, a wait, the second answer.
	b := newTB()
	b.release(0, 0)
	b.dns(10, root, event.DNSQuery)
	b.dns(11, root, event.DNSQuery)
	b.sysIn(12, root, nrRecvfrom)
	b.sw(13, root, 0, 1)
	b.wakeIRQ(30, root)
	b.sw(30, 0, root, 0)
	b.dns(31, root, event.DNSResponse)
	b.sysOut(31, root)
	b.sysIn(32, root, nrRecvfrom)
	b.sw(33, root, 0, 1)
	b.wakeIRQ(50, root)
	b.sw(50, 0, root, 0)
	b.dns(51, root, event.DNSResponse)
	b.sysOut(51, root)
	b.sw(60, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 60))
	checkPartition(t, r, 0)
	if got := detail(r, "DNS wait: recvfrom (woken by irq)"); got != 17+17 {
		t.Errorf("dns %d, want both waits; rows %v", got, r.ByDetail)
	}
	sb := r.Sandboxes[0]
	if sb.DNSQueries != 2 || sb.DNSNS != 41 || sb.DNSMax != 41 {
		t.Errorf("dns stats %d %d %d, want 2 41 41", sb.DNSQueries, sb.DNSNS, sb.DNSMax)
	}
}

func TestDNSRetransmit(t *testing.T) {
	// A query, a timeout, the same query again, one answer, then a sleep.
	b := newTB()
	b.release(0, 0)
	b.dns(10, root, event.DNSQuery)
	b.sysIn(11, root, nrRecvfrom)
	b.sw(12, root, 0, 1)
	b.wakeIRQ(30, root)
	b.sw(30, 0, root, 0)
	b.sysOut(30, root)
	b.dns(31, root, event.DNSQuery)
	b.sysIn(32, root, nrRecvfrom)
	b.sw(33, root, 0, 1)
	b.wakeIRQ(50, root)
	b.sw(50, 0, root, 0)
	b.dns(51, root, event.DNSResponse)
	b.sysOut(51, root)
	b.sysIn(55, root, nrClockNs)
	b.sw(55, root, 0, 1)
	b.wakeIRQ(70, root)
	b.sw(70, 0, root, 0)
	b.sysOut(70, root)
	b.sw(80, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 80))
	checkPartition(t, r, 0)
	if got := detail(r, "DNS wait: recvfrom (woken by irq)"); got != 18+17 {
		t.Errorf("dns %d; rows %v", got, r.ByDetail)
	}
	// The window closed at the one answer: the sleep after it is not DNS wait.
	if got := detail(r, "blocked: clock_nanosleep (woken by irq)"); got != 15 {
		t.Errorf("sleep %d; rows %v", got, r.ByDetail)
	}
	sb := r.Sandboxes[0]
	if sb.DNSQueries != 2 || sb.DNSNS != 41 || sb.DNSMax != 41 {
		t.Errorf("dns stats %d %d %d, want 2 41 41", sb.DNSQueries, sb.DNSNS, sb.DNSMax)
	}
}

func TestByProcessKeysByTgid(t *testing.T) {
	// Three processes named runc: the root, 101, and 102, which execs
	// /bin/true and is then named true.
	b := newTB()
	b.release(0, 0)
	b.fork(10, root, 101, 101)
	b.wake(10, root, 101)
	b.sysIn(20, root, nrWait4)
	b.sw(20, root, 101, 1) // root waits 20..70 for 101
	b.fork(30, 101, 102, 102)
	b.wake(30, 101, 102)
	b.sw(40, 101, 102, 1) // 101 waits 40..60 for 102
	b.sysIn(45, 102, nrExecve)
	b.comm[102] = "true"
	b.exec(50, 102, "/bin/true", 4026531836)
	b.sysOut(52, 102)
	b.wake(60, 102, 101)
	b.sw(60, 102, 101, event.TaskDead)
	b.wake(70, 101, root)
	b.sw(70, 101, root, event.TaskDead)
	b.sysOut(70, root)
	b.sw(85, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 85))
	checkPartition(t, r, 0)
	want := []Row{
		{Tgid: root, Name: "runc", NS: 20 + 15},
		{Tgid: 101, Name: "runc", NS: 20 + 10},
		{Tgid: 102, Name: "true", Exec: "/bin/true", NS: 5 + 15},
	}
	if len(r.ByProcess) != len(want) {
		t.Fatalf("by process %+v, want %+v", r.ByProcess, want)
	}
	for i, w := range want {
		w.Pct = pct(w.NS, r.WallNS)
		if r.ByProcess[i] != w {
			t.Errorf("row %d: %+v, want %+v", i, r.ByProcess[i], w)
		}
	}
	var out strings.Builder
	r.WriteText(&out, TextOptions{})
	if !strings.Contains(out.String(), "\n  102 true (/bin/true)    ") {
		t.Errorf("no row for process 102:\n%s", out.String())
	}
}

func TestMerge(t *testing.T) {
	got := merge([]span{{10, 20, 0}, {1, 5, 0}, {4, 8, 0}, {20, 25, 0}})
	want := []span{{1, 8, 0}, {10, 25, 0}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("got %v, want %v", got, want)
	}
}

// overlapsScan is the linear check that overlaps replaced.
func overlapsScan(ss []span, s, e uint64) bool {
	for i := range ss {
		if ss[i].start < e && s < ss[i].end {
			return true
		}
	}
	return false
}

func TestOverlapsMatchesScan(t *testing.T) {
	// A binary search on start alone misses the long request.
	long := []span{{10, 100, 0}, {20, 30, 0}}
	if !overlaps(long, reach(long), 50, 60) {
		t.Error("requests 10..100 and 20..30, window 50..60: want true")
	}
	rng := rand.New(rand.NewSource(1))
	for iter := 0; iter < 300; iter++ {
		ss := make([]span, rng.Intn(20))
		for i := range ss {
			s := uint64(rng.Intn(100))
			ss[i] = span{start: s, end: s + uint64(rng.Intn(4)*rng.Intn(20))} // overlapping, some zero-length
		}
		sort.Slice(ss, func(i, j int) bool { return ss[i].start < ss[j].start })
		r := reach(ss)
		check := func(s, e uint64) {
			t.Helper()
			if got, want := overlaps(ss, r, s, e), overlapsScan(ss, s, e); got != want {
				t.Fatalf("spans %v, window %d..%d: got %v, want %v", ss, s, e, got, want)
			}
		}
		for k := 0; k < 50; k++ {
			s := uint64(rng.Intn(130))
			check(s, s+uint64(rng.Intn(40)))
		}
		for _, x := range ss {
			check(x.start-min(x.start, 5), x.start) // ends at a request's start
			check(x.end, x.end+5)                   // begins at a request's end
		}
	}
}

func TestWakerBornDuringWaitUsesParent(t *testing.T) {
	// Root forks A, then blocks; A forks B (after root blocked), B wakes root.
	// Root's wait before B existed is explained by A, which created B.
	b := newTB()
	b.release(0, 0)
	b.fork(5, root, 101, 101)
	b.wake(5, root, 101)
	b.sw(10, root, 101, 1) // root blocks, A runs 10..
	b.fork(30, 101, 102, 101)
	b.wake(30, 101, 102)
	b.sw(31, 101, 102, 1) // A blocks forever, B runs 31..
	b.wake(50, 102, root)
	b.sw(51, 102, root, event.TaskDead)
	b.sw(60, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 60))
	checkPartition(t, r, 0)
	per := map[uint32]uint64{}
	for _, s := range r.Critical {
		per[s.Tid] += s.End - s.Start
	}
	// [10,50): B born at 30 -> parent A explains [10,30); B's own
	// history covers [30,50) (runnable 30..31, running 31..50).
	if per[101] != 20 || per[102] != 20 {
		t.Errorf("per tid %v, want A=20 B=20", per)
	}
}

// TestReusedTid replays tid 101 coming back after its thread died.
func TestReusedTid(t *testing.T) {
	const ns = 4026531836
	// Root forks process 101 and waits for it. 101 runs 20..50, wakes root
	// at 49 and exits at 50 (its final switch is lost unless dead).
	first := func(b *tb, dead bool) {
		b.release(0, 0)
		b.fork(10, root, 101, 101)
		b.comm[101] = "child"
		b.wake(10, root, 101)
		b.sysIn(20, root, nrWait4)
		b.sw(20, root, 101, 1)
		b.exec(20, 101, "/bin/child", ns)
		b.wake(49, 101, root)
		if dead {
			b.sw(50, 101, root, event.TaskDead)
		} else {
			b.sw(50, 0, root, 0)
		}
		b.sysOut(51, root)
	}
	// Root forks process 101 again at 60 and waits for it; root exits at 100.
	again := func(b *tb) {
		b.fork(60, root, 101, 101)
		b.comm[101] = "child"
		b.wake(60, root, 101)
		b.sysIn(70, root, nrWait4)
		b.sw(70, root, 101, 1)
		b.exec(70, 101, "/bin/child", ns)
		b.wake(89, 101, root)
		b.sw(90, 101, root, event.TaskDead)
		b.sysOut(91, root)
		b.sw(100, root, 0, event.TaskDead)
	}
	type exit struct {
		ns  uint64
		tid uint32
	}
	cases := []struct {
		name           string
		events         func(b *tb)
		end            uint64
		perTid         map[uint32]uint64
		perProc        map[string]uint64
		reap           uint64
		exits          []exit
		threads, procs int
	}{
		{
			name:    "fork again after exit",
			events:  func(b *tb) { first(b, true); again(b) },
			end:     105,
			perTid:  map[uint32]uint64{root: 52, 101: 29 + 19, 0: 5},
			perProc: map[string]uint64{"runc": 52, "child": 48},
			reap:    5,
			exits:   []exit{{50, 101}, {90, 101}, {100, root}},
			threads: 3, procs: 3,
		},
		{
			// The first 101 is closed when its tid comes back at 60.
			name:    "first final switch lost",
			events:  func(b *tb) { first(b, false); again(b) },
			end:     105,
			perTid:  map[uint32]uint64{root: 52, 101: 29 + 19, 0: 5},
			perProc: map[string]uint64{"runc": 52, "child": 48},
			reap:    5,
			exits:   []exit{{60, 101}, {90, 101}, {100, root}},
			threads: 3, procs: 3,
		},
		{
			// The second 101 is a thread of root's process, alive at the
			// end: root's process has not ended, so nothing is reap.
			name: "second is a live thread of root",
			events: func(b *tb) {
				first(b, true)
				b.fork(60, root, 101, root)
				b.wake(60, root, 101)
				b.sw(65, 0, 101, 0)
				b.sw(90, root, 0, event.TaskDead)
			},
			end:     100,
			perTid:  map[uint32]uint64{root: 20 + 1 + 40 + 10, 101: 29},
			perProc: map[string]uint64{"runc": 61, "child": 29},
			exits:   []exit{{50, 101}, {90, root}},
			threads: 3, procs: 2,
		},
		{
			// An untracked task that got the dead 101's tid wakes root.
			name: "untracked waker with a dead tid",
			events: func(b *tb) {
				first(b, true)
				b.sysIn(60, root, nrFutex)
				b.sw(60, root, 0, 1)
				b.add(event.Event{TS: 80, Type: event.Wakeup, Tid: 101, Arg: root, Comm: "other"})
				b.sw(80, 0, root, 0)
				b.sysOut(80, root)
				b.sw(90, root, 0, event.TaskDead)
			},
			end:     95,
			perTid:  map[uint32]uint64{root: 20 + 1 + 10 + 20 + 10, 101: 29, 0: 5},
			perProc: map[string]uint64{"runc": 61, "child": 29},
			reap:    5,
			exits:   []exit{{50, 101}, {90, root}},
			threads: 2, procs: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newTB()
			tc.events(b)
			r := Analyze(b.capture(0, tc.end))
			checkPartition(t, r, 0)
			perTid := map[uint32]uint64{}
			var reap uint64
			for _, s := range r.Critical {
				perTid[s.Tid] += s.End - s.Start
				if s.Kind == KindTool && s.Detail == "reap" {
					reap += s.End - s.Start
				}
			}
			if !reflect.DeepEqual(perTid, tc.perTid) {
				t.Errorf("per tid %v, want %v", perTid, tc.perTid)
			}
			perProc := map[string]uint64{}
			for _, row := range r.ByProcess {
				perProc[row.Name] = row.NS
			}
			if !reflect.DeepEqual(perProc, tc.perProc) {
				t.Errorf("per process %v, want %v", perProc, tc.perProc)
			}
			if reap != tc.reap {
				t.Errorf("reap %d, want %d", reap, tc.reap)
			}
			var exits []exit
			for _, mk := range r.Timeline {
				if mk.What == "exit" {
					exits = append(exits, exit{mk.NS, mk.Tid})
				}
			}
			if !reflect.DeepEqual(exits, tc.exits) {
				t.Errorf("exits %v, want %v", exits, tc.exits)
			}
			if sb := r.Sandboxes[0]; len(r.Sandboxes) != 1 || sb.Threads != tc.threads || sb.Procs != tc.procs {
				t.Errorf("sandboxes %d, threads %d procs %d, want 1, %d, %d", len(r.Sandboxes), sb.Threads, sb.Procs, tc.threads, tc.procs)
			}
			if tc.name == "untracked waker with a dead tid" {
				if got := detail(r, "blocked: futex (woken by other)"); got != 20 {
					t.Errorf("futex %d; rows %v", got, r.ByDetail)
				}
			}
		})
	}
}

func TestGapIsUnknown(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	// A second switch-in without a switch-out: 0..20 is unknown.
	b.sw(20, 0, root, 0)
	b.sw(30, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 30))
	checkPartition(t, r, 0)
	if k := sumKind(r); k[KindUnknown] != 20 || r.ExplainedNS != 10 {
		t.Errorf("unknown %d explained %d, want 20 and 10", k[KindUnknown], r.ExplainedNS)
	}
}

// TestLostRecordsAreUnknown drops one record of each kind from one schedule
// and checks that the time whose cause depends on it is unknown.
func TestLostRecordsAreUnknown(t *testing.T) {
	// early moves 102's wakeup of root to just before root's switch-out.
	sched := func(early bool) *tb {
		b := newTB()
		b.release(0, 0)
		// Root waits in wait4 for child 101.
		b.fork(10, root, 101, 101)
		b.wake(10, root, 101)
		b.sysIn(20, root, nrWait4)
		b.sw(20, root, 101, 1)
		b.wake(49, 101, root)
		b.sw(50, 101, root, event.TaskDead)
		b.sysOut(51, root)
		// Thread 102 wakes root from a futex wait.
		b.fork(52, root, 102, root)
		b.wake(52, root, 102)
		b.sw(53, 0, 102, 0)
		b.sysIn(58, root, nrFutex)
		if early {
			b.wake(59, 102, root)
		}
		b.sw(60, root, 0, 1)
		if !early {
			b.wake(80, 102, root)
		}
		b.sw(81, 102, 0, event.TaskDead)
		b.sw(85, 0, root, 0)
		b.sysOut(85, root)
		// read 90..100, user to 110, getpid 110..111, write 120..130.
		b.sysIn(90, root, nrRead)
		b.sysOut(100, root)
		b.sysIn(110, root, nrGetpid)
		b.sysOut(111, root)
		b.sysIn(120, root, nrWrite)
		b.sysOut(130, root)
		b.fault(140, 150, root, 0)
		// read() blocked on its own block request 160..190.
		b.sysIn(155, root, nrRead)
		b.sw(160, root, 0, 2)
		b.bio(160, 190, root, 4096)
		b.wakeIRQ(190, root)
		b.sw(190, 0, root, 0)
		b.sysOut(195, root)
		// A DNS query at 200, answered at 232.
		b.dns(200, root, event.DNSQuery)
		b.sysIn(201, root, nrRecvfrom)
		b.sw(202, root, 0, 1)
		b.wakeIRQ(230, root)
		b.sw(231, 0, root, 0)
		b.dns(232, root, event.DNSResponse)
		b.sysOut(232, root)
		b.sw(240, root, 0, event.TaskDead)
		return b
	}
	text := func(r *Report) string {
		var sb strings.Builder
		r.WriteText(&sb, TextOptions{})
		return sb.String()
	}
	for _, early := range []bool{false, true} {
		r := Analyze(sched(early).capture(0, 245))
		checkPartition(t, r, 0)
		if k := sumKind(r)[KindUnknown]; k != 0 {
			t.Errorf("nothing lost (early wakeup %v): unknown %d, want 0", early, k)
		}
	}
	cases := []struct {
		lost    capture.LostRecord
		ts      uint64 // of the dropped record
		unknown uint64
	}{
		{capture.LostRecord{Tid: 101, Type: event.Fork, First: 10, Last: 10}, 10, 29},         // root's wait4 for 101
		{capture.LostRecord{Tid: root, Type: event.Wakeup, First: 80, Last: 80}, 80, 25},      // root's futex wait and run-queue wait
		{capture.LostRecord{Tid: root, Type: event.SysExit, First: 100, Last: 100}, 100, 10},  // user time after read
		{capture.LostRecord{Tid: root, Type: event.SysEnter, First: 120, Last: 120}, 120, 10}, // write
		{capture.LostRecord{Tid: root, Type: event.Fault, First: 140, Last: 150}, 150, 10},    // the fault
		{capture.LostRecord{Tid: root, Type: event.BIO, First: 160, Last: 190}, 190, 30},      // read's wait on its request
		{capture.LostRecord{Tid: root, Type: event.DNS, First: 200, Last: 200}, 200, 28},      // recvfrom's wait for the answer
	}
	for _, tc := range cases {
		b := sched(false)
		for i, e := range b.evs {
			if e.Type == tc.lost.Type && e.TS == tc.ts {
				b.evs = append(b.evs[:i], b.evs[i+1:]...)
				break
			}
		}
		c := b.capture(0, 245)
		c.Meta.Lost, c.Meta.LostRecords = 1, []capture.LostRecord{tc.lost}
		r := Analyze(c)
		checkPartition(t, r, 0)
		if k := sumKind(r)[KindUnknown]; k != tc.unknown || r.Explained >= 100 {
			t.Errorf("%v record lost: unknown %d, want %d (explained %.1f%%); rows %v", tc.lost.Type, k, tc.unknown, r.Explained, r.ByDetail)
		}
		if !strings.Contains(text(r), "1 events lost (1 threads); the time they would explain shows as unknown") {
			t.Errorf("%v record lost: warning missing:\n%s", tc.lost.Type, text(r))
		}
	}
	// A capture that only counts lost records says so.
	c := sched(false).capture(0, 245)
	c.Meta.Lost = 1
	if s := text(Analyze(c)); !strings.Contains(s, "the capture does not say on which threads") {
		t.Errorf("warning missing:\n%s", s)
	}
}

func TestSpecific(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.sw(20, 0, root, 0) // missed switch-out: 0..20 unknown
	b.sysIn(30, root, nrClockNs)
	b.sw(30, root, 0, 1) // user 20..30, blocked 30..60
	b.wakeIRQ(60, root)
	b.sw(61, 0, root, 0) // run queue 60..61
	b.sysOut(61, root)
	b.sw(70, root, 0, event.TaskDead) // user 61..70, reap 70..80
	r := Analyze(b.capture(0, 80))
	checkPartition(t, r, 0)
	// Of 80 ns, 20 are unknown and 30 blocked: explained 60, specific 30.
	if r.ExplainedNS != 60 || r.Explained != 75 || r.SpecificNS != 30 || r.Specific != 37.5 {
		t.Errorf("explained %d (%.1f%%) specific %d (%.1f%%), want 60 (75%%) and 30 (37.5%%)", r.ExplainedNS, r.Explained, r.SpecificNS, r.Specific)
	}
	j, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]any
	if err := json.Unmarshal(j, &top); err != nil {
		t.Fatal(err)
	}
	if top["specific_ns"] != 30.0 || top["specific_pct"] != 37.5 {
		t.Errorf("json specific_ns %v specific_pct %v, want 30 and 37.5", top["specific_ns"], top["specific_pct"])
	}
	var out strings.Builder
	r.WriteText(&out, TextOptions{})
	if !strings.Contains(out.String(), "explained 75.0%   specific 37.5%") {
		t.Errorf("header does not give specific after explained:\n%s", out.String())
	}
}

func TestCycleTerminates(t *testing.T) {
	// Malformed: A and B each claim the other woke them over the same time.
	b := newTB()
	b.release(0, 0)
	b.fork(1, root, 101, 101)
	b.sw(2, root, 101, 1)
	b.sw(3, 101, 0, 1)
	b.wake(50, 101, root)
	b.wake(50, root, 101)
	b.sw(51, 0, root, 0)
	b.sw(60, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 60))
	checkPartition(t, r, 0)
}

// sandboxRun: the root forks 101 into cgB, and 101 execs /bin/true in a
// new PID namespace at 30.
func sandboxRun() *capture.Capture {
	b := newTB()
	b.release(0, 0)
	b.exec(1, root, "/usr/sbin/runc", 4026531836)
	b.fork(10, root, 101, 101)
	b.cg[101] = cgB
	b.wake(10, root, 101)
	b.sw(20, root, 101, 1) // root blocked, child runs 20..60 in cgB
	b.exec(30, 101, "/bin/true", 4026532000)
	b.wake(60, 101, root)
	b.sw(60, 101, root, event.TaskDead)
	b.sw(70, root, 0, event.TaskDead)
	return b.capture(0, 70)
}

func TestSandboxStatsAndTimeline(t *testing.T) {
	c := sandboxRun()
	c.Mem = []capture.MemSample{{TS: 15, Cgid: cgB, Bytes: 100}, {TS: 40, Cgid: cgB, Bytes: 900}, {TS: 65, Cgid: cgB, Bytes: 300}}
	r := Analyze(c)
	checkPartition(t, r, 0)
	var sb *Sandbox
	for _, s := range r.Sandboxes {
		if s.Cgid == cgB {
			sb = s
		}
	}
	if sb == nil {
		t.Fatalf("no sandbox for cgroup %d: %+v", cgB, r.Sandboxes)
	}
	if !r.Sandboxes[0].Launch {
		t.Error("launch cgroup should sort first")
	}
	if sb.OnCPU != 40 || sb.MemFirst != 100 || sb.MemPeak != 900 || sb.MemLast != 300 || sb.MemSamples != 3 {
		t.Errorf("sandbox %+v", sb)
	}
	if r.ReadyNS != 30 {
		t.Errorf("ready %d, want 30", r.ReadyNS)
	}
	var sum uint64
	for _, bk := range sb.Buckets {
		sum += bk.OnCPU
	}
	if sum != sb.OnCPU {
		t.Errorf("bucket on-cpu %d != %d", sum, sb.OnCPU)
	}
	if sb.CritNS != 40 {
		t.Errorf("critical in container %d, want 40", sb.CritNS)
	}
	var sawExec bool
	for _, mk := range r.Timeline {
		if strings.HasPrefix(mk.What, "exec (first in new pidns)") && mk.Detail == "/bin/true" {
			sawExec = true
		}
	}
	if !sawExec {
		t.Errorf("timeline %+v", r.Timeline)
	}
}

// TestMapFullReported checks that failed inserts into the BPF maps show in
// the text and JSON reports, with a warning, even at explained 100%.
func TestMapFullReported(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.sw(70, root, 0, event.TaskDead)
	c := b.capture(0, 70)
	c.Meta.TrackedFull, c.Meta.BIOFull, c.Meta.CgroupsFull = 2, 1, 3
	r := Analyze(c)
	if r.Explained != 100 {
		t.Fatalf("explained %.1f%%, want 100", r.Explained)
	}
	var out bytes.Buffer
	r.WriteText(&out, TextOptions{})
	for _, want := range []string{
		"lost 0   skipped 0   map full: tracked 2, bio_inflight 1, cgroups_seen 3\n",
		"warning: tracked map full 2 times; those tasks and all they forked were not traced",
		"warning: bio_inflight map full 1 times; those block requests were not recorded",
		"warning: cgroups_seen map full 3 times; those cgroups were not sampled",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("text report lacks %q:\n%s", want, out.String())
		}
	}
	j, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(j, []byte(`"lost_events":0,"skipped_records":0,"tracked_full":2,"bio_inflight_full":1,"cgroups_seen_full":3,`)) {
		t.Errorf("json report lacks the counts: %.200s", j)
	}

	c.Meta.TrackedFull, c.Meta.BIOFull, c.Meta.CgroupsFull = 0, 0, 0
	out.Reset()
	Analyze(c).WriteText(&out, TextOptions{})
	if strings.Contains(out.String(), "warning") {
		t.Errorf("warning without a full map:\n%s", out.String())
	}
}

// TestIRQCheckOffReported checks that the reports say when the probe could
// not tell wakeups from irq context apart.
func TestIRQCheckOffReported(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.sw(70, root, 0, event.TaskDead)
	c := b.capture(0, 70)
	c.Meta.IRQCheckOff = "no addresses"
	r := Analyze(c)
	var out bytes.Buffer
	r.WriteText(&out, TextOptions{})
	if want := "warning: irq-context check off (no addresses); a wakeup from an interrupt names the interrupted task as the waker\n"; !strings.Contains(out.String(), want) {
		t.Errorf("text report lacks %q:\n%s", want, out.String())
	}
	if j, err := json.Marshal(r); err != nil || !bytes.Contains(j, []byte(`"irq_check_off":"no addresses"`)) {
		t.Errorf("json report lacks irq_check_off (%v): %.300s", err, j)
	}
}

func TestReadyPartition(t *testing.T) {
	r := Analyze(sandboxRun())
	if r.ReadyNS != 30 {
		t.Fatalf("ready %d, want 30", r.ReadyNS)
	}
	checkTiles(t, r.ReadyPath, 0, r.ReadyNS)
	// The walk starts at 101, which waited in the run queue 10..20. A walk
	// from the root sees the root on a CPU then.
	want := []Row{{Name: string(KindUser), NS: 20, Pct: pct(20, 30)}, {Name: string(KindRunq), NS: 10, Pct: pct(10, 30)}}
	if !slices.Equal(r.ReadyByKind, want) {
		t.Errorf("ready by kind %+v, want %+v", r.ReadyByKind, want)
	}
	var user uint64
	for _, s := range r.Critical {
		if s.Kind == KindUser && s.Start < r.ReadyNS {
			user += min(s.End, r.ReadyNS) - s.Start
		}
	}
	if user != 30 {
		t.Errorf("the full path has %d ns of cpu: user before the exec, want 30", user)
	}

	// The capture ends while the root still runs.
	b := newTB()
	b.release(0, 0)
	b.exec(1, root, "/usr/sbin/runc", 4026531836)
	b.fork(5, root, 101, 101)
	b.wake(5, root, 101)
	b.sw(10, root, 101, 0) // root preempted, 101 runs 10..25
	b.exec(20, 101, "/bin/true", 4026532000)
	b.sw(25, 101, root, 1)
	r = Analyze(b.capture(0, 40))
	checkPartition(t, r, 0)
	if r.ReadyNS != 20 {
		t.Fatalf("ready %d, want 20", r.ReadyNS)
	}
	checkTiles(t, r.ReadyPath, 0, r.ReadyNS)

	c, err := capture.Load("testdata/runc-true.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	r = Analyze(c)
	if r.ReadyNS == 0 {
		t.Fatal("runc-true has no exec in a new pidns")
	}
	checkTiles(t, r.ReadyPath, c.Meta.StartNS, r.ReadyNS)

	// No exec in a new pidns: no ready partition, in the JSON or the text.
	b = newTB()
	b.release(0, 0)
	b.exec(1, root, "/usr/sbin/runc", 4026531836)
	b.sw(10, root, 0, event.TaskDead)
	r = Analyze(b.capture(0, 10))
	j, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if r.ReadyNS != 0 || r.ReadyPath != nil || r.ReadyByKind != nil || strings.Contains(string(j), `"ready_path"`) || strings.Contains(string(j), `"ready_by_kind"`) {
		t.Errorf("ready partition without an exec in a new pidns: %s", j)
	}
	if out := text(r, TextOptions{}); strings.Contains(out, "first exec in new pidns") {
		t.Errorf("text has a ready partition:\n%s", out)
	}
}

func TestPidNSStats(t *testing.T) {
	// The root (cgA) and 101 (cgB) are in namespace nsA. 102 is in cgB
	// too, but in namespace nsB.
	const nsA, nsB = 4026531836, 4026532000
	b := newTB()
	b.release(0, 0)
	b.exec(1, root, "/usr/sbin/runc", nsA)
	b.fork(10, root, 101, 101)
	b.cg[101] = cgB
	b.wake(20, root, 101)
	b.sw(20, root, 101, 1)   // root blocked 20..50, 101 runs 20..30
	b.sysIn(20, 101, nrRead) // 101 is in cgB from here
	b.sysOut(22, 101)
	b.forkNS(25, 101, 102, 102, nsB)
	b.wake(25, 101, 102)
	b.sw(30, 101, 102, 1) // 101 blocked 30..45, 102 runnable 25..30, runs 30..45
	b.sysIn(30, 102, nrRead)
	b.sysOut(33, 102)
	b.wake(45, 102, 101)
	b.sw(45, 102, 101, event.TaskDead) // 101 runs 45..50
	b.wake(50, 101, root)
	b.sw(50, 101, root, event.TaskDead) // root runs 50..60
	b.sw(60, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 60))
	checkPartition(t, r, 0)

	cg := map[uint64]*Sandbox{}
	for _, sb := range r.Sandboxes {
		cg[sb.Cgid] = sb
	}
	if cg[cgA] == nil || cg[cgB] == nil || cg[cgA].OnCPU != 30 || cg[cgB].OnCPU != 15+15 || !slices.Equal(cg[cgB].PidNS, []uint64{nsA, nsB}) {
		t.Fatalf("cgroups %+v", r.Sandboxes)
	}
	// nsA sums the root's cgA time and 101's cgB time; nsB has 102's part
	// of cgB.
	want := []PidNamespace{
		{Inode: nsA, Stats: Stats{Threads: 2, Procs: 2, CritNS: 30 + 15, OnCPU: 30 + 15, Syscalls: 1, SyscallNS: 2, SyscallCPU: 2}},
		{Inode: nsB, Stats: Stats{Threads: 1, Procs: 1, CritNS: 15, OnCPU: 15, RunqNS: 5, RunqMax: 5, RunqWaits: 1, Syscalls: 1, SyscallNS: 3, SyscallCPU: 3}},
	}
	if len(r.PidNamespaces) != len(want) {
		t.Fatalf("%d pid namespaces, want %d: %+v", len(r.PidNamespaces), len(want), r.PidNamespaces)
	}
	for i, w := range want {
		if p := r.PidNamespaces[i]; p.Inode != w.Inode || p.Stats != w.Stats {
			t.Errorf("pidns %d: %+v, want %+v", w.Inode, p.Stats, w.Stats)
		}
	}
}

func TestRunqueueStats(t *testing.T) {
	b := newTB()
	b.release(0, 5)
	b.sw(10, root, 0, 0) // preempted: runnable 10..25
	b.sw(25, 0, root, 0)
	b.sw(30, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 30))
	sb := r.Sandboxes[0]
	if sb.RunqNS != 5+15 || sb.RunqWaits != 2 || sb.RunqMax != 15 {
		t.Errorf("runq %d waits %d max %d", sb.RunqNS, sb.RunqWaits, sb.RunqMax)
	}
}

// TestNonLeaderExec: thread 101 of the root's process execs /bin/sleep at
// 40. The kernel kills the leader and gives 101 the leader's tid; the old
// leader's final switch comes under either tid, before or after the exec
// record, or is not recorded.
func TestNonLeaderExec(t *testing.T) {
	for _, form := range []string{"leader tid before exec", "old tid before exec", "old tid after exec", "not recorded"} {
		b := newTB()
		b.release(0, 0)
		b.fork(5, root, 101, root)
		b.wake(5, root, 101)
		b.sw(6, 0, 101, 0) // 101 runs on another CPU
		b.sysIn(10, root, nrFutex)
		b.sw(10, root, 0, 1)
		b.sysIn(20, 101, nrExecve)
		b.wake(22, 101, root) // the kill wakes the leader
		b.sw(23, 0, root, 0)
		b.sysOut(23, root)
		b.sw(24, 101, 0, 2) // the caller waits for the leader to exit
		b.wake(27, root, 101)
		b.sw(29, 0, 101, 0)
		switch form {
		case "leader tid before exec":
			b.sw(28, root, 0, event.TaskDead)
		case "old tid before exec":
			b.sw(35, 101, 0, event.TaskDead)
		case "old tid after exec":
			b.sw(45, 101, 0, event.TaskDead)
		}
		b.add(event.Event{TS: 40, Type: event.Exec, Tid: root, Arg: 101, A: 4026531836, Filename: "/bin/sleep", Comm: "sleep"})
		b.comm[root] = "sleep"
		b.sysOut(41, root)
		b.sysIn(50, root, nrClockNs)
		b.sw(50, root, 0, 1)
		b.wakeIRQ(90, root)
		b.sw(90, 0, root, 0)
		b.sysOut(90, root)
		b.sw(95, root, 0, event.TaskDead)
		c := b.capture(0, 100)
		r := Analyze(c)
		checkPartition(t, r, 0)
		if r.Explained < 99 {
			t.Errorf("%s: explained %.1f%%, want >= 99", form, r.Explained)
		}
		for _, s := range r.Critical {
			if s.End > 40 && s.Start < 95 && (s.Tid != root || s.Comm != "sleep") {
				t.Errorf("%s: after the exec the path is on %d (%s), want the leader's tid as sleep: %+v", form, s.Tid, s.Comm, s)
			}
		}
		// The caller's old record ends at the exec, so the cgroup's on-CPU
		// time does not count it after that.
		for _, th := range build(c).threads {
			if n := len(th.iv); th.tid == 101 && n > 0 && th.iv[n-1].end > 40 {
				t.Errorf("%s: tid 101 has states up to %d, after the exec", form, th.iv[n-1].end)
			}
		}
	}
}

// TestWakeBeforeSwitchOut: thread 101 wakes the root while the root still
// runs, just before its sleeping switch-out.
func TestWakeBeforeSwitchOut(t *testing.T) {
	for _, second := range []bool{false, true} {
		b := newTB()
		b.release(0, 0)
		b.fork(1, root, 101, root)
		b.wake(1, root, 101)
		b.sw(1, 0, 101, 0) // 101 runs on another CPU
		b.sysIn(10, root, nrFutex)
		b.wake(11, 101, root)
		b.sw(12, root, 0, 1)
		if second {
			b.wake(20, 101, root) // the waking that ended this sleep
		}
		b.sw(30, 0, root, 0)
		b.sysOut(30, root)
		b.sw(40, 101, 0, event.TaskDead)
		b.sw(50, root, 0, event.TaskDead)
		r := Analyze(b.capture(0, 55))
		checkPartition(t, r, 0)
		per := map[uint32]uint64{}
		for _, s := range r.Critical {
			per[s.Tid] += s.End - s.Start
		}
		sb := r.Sandboxes[0]
		k := sumKind(r)
		if !second {
			// Runnable from the switch-out: the early waking ended the sleep.
			if k[KindRunq] != 18 || k[KindBlocked] != 0 || per[101] != 0 {
				t.Errorf("one waking: runq %d blocked %d, 101 on path %d; want 18, 0, 0", k[KindRunq], k[KindBlocked], per[101])
			}
			if sb.RunqNS != 18 || sb.RunqWaits != 1 || sb.RunqMax != 18 {
				t.Errorf("one waking: cgroup runq %d waits %d max %d, want 18 1 18", sb.RunqNS, sb.RunqWaits, sb.RunqMax)
			}
			continue
		}
		// Blocked until the second waking, which the walk follows.
		if per[101] != 8 || k[KindRunq] != 10 || k[KindBlocked] != 0 {
			t.Errorf("two wakings: 101 on path %d, runq %d, blocked %d; want 8, 10, 0", per[101], k[KindRunq], k[KindBlocked])
		}
		if sb.RunqNS != 10 || sb.RunqWaits != 1 || sb.RunqMax != 10 {
			t.Errorf("two wakings: cgroup runq %d waits %d max %d, want 10 1 10", sb.RunqNS, sb.RunqWaits, sb.RunqMax)
		}
	}
}

func TestSandboxSyscallTime(t *testing.T) {
	b := newTB()
	b.release(0, 0)
	b.sysIn(10, root, nrRead)
	b.sw(15, root, 0, 1) // on CPU 10..15, blocked 15..25
	b.wakeIRQ(25, root)
	b.sw(27, 0, root, 0) // runnable 25..27, on CPU 27..30
	b.sysOut(30, root)
	b.sw(40, root, 0, event.TaskDead)
	r := Analyze(b.capture(0, 40))
	sb := r.Sandboxes[0]
	if sb.Syscalls != 1 || sb.SyscallNS != 20 || sb.SyscallCPU != 5+3 {
		t.Errorf("cgroup: %d syscalls, %d ns, on-cpu %d; want 1, 20 and 8", sb.Syscalls, sb.SyscallNS, sb.SyscallCPU)
	}
	if want := (SyscallStat{Name: "read", Count: 1, NS: 20, OnCPU: 5 + 3}); len(sb.TopSyscalls) != 1 || sb.TopSyscalls[0] != want {
		t.Errorf("top syscalls %+v, want [%+v]", sb.TopSyscalls, want)
	}
}

// TestRandomPartition feeds random but well-formed schedules of several
// threads and checks the critical path always tiles the wall time.
func TestRandomPartition(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for iter := 0; iter < 300; iter++ {
		b := newTB()
		b.release(0, 1)
		tids := []uint32{root}
		state := map[uint32]State{root: Running}
		var ts uint64 = 2
		for step := 0; step < 60; step++ {
			ts += uint64(1 + rng.Intn(20))
			cur := tids[rng.Intn(len(tids))]
			switch rng.Intn(6) {
			case 0: // fork
				if state[cur] == Running && len(tids) < 6 {
					child := uint32(200 + len(tids))
					b.fork(ts, cur, child, child)
					b.wake(ts, cur, child)
					tids = append(tids, child)
					state[child] = Runnable
				}
			case 1: // block
				if state[cur] == Running {
					b.sysIn(ts, cur, nrFutex)
					b.sw(ts, cur, 0, 1)
					state[cur] = Blocked
				}
			case 2: // wake by a running thread or irq
				if state[cur] == Blocked {
					waker := tids[rng.Intn(len(tids))]
					if state[waker] == Running && waker != cur {
						b.wake(ts, waker, cur)
					} else {
						b.wakeIRQ(ts, cur)
					}
					state[cur] = Runnable
				}
			case 3: // run
				if state[cur] == Runnable {
					b.sw(ts, 0, cur, 0)
					state[cur] = Running
				}
			case 4: // preempt
				if state[cur] == Running {
					b.sw(ts, cur, 0, 0)
					state[cur] = Runnable
				}
			case 5: // fault
				if state[cur] == Running {
					b.fault(ts, ts+3, cur, 0)
					ts += 3
				}
			}
		}
		end := ts + 10
		r := Analyze(b.capture(0, end))
		checkPartition(t, r, 0)
	}
}

// TestRealCapture replays a recorded runc cold start (Lima VM, kernel 7.0,
// arm64) through the whole pipeline.
func TestRealCapture(t *testing.T) {
	c, err := capture.Load("testdata/runc-true.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	r := Analyze(c)
	checkPartition(t, r, c.Meta.StartNS)
	if r.Explained < 90 {
		t.Errorf("explained %.1f%%, want >= 90", r.Explained)
	}
	if r.ReadyNS == 0 || r.ReadyNS >= r.WallNS {
		t.Errorf("ready %d of wall %d", r.ReadyNS, r.WallNS)
	}
	var sawContainer bool
	for _, sb := range r.Sandboxes {
		if !sb.Launch && len(sb.PidNS) > 1 {
			sawContainer = true
		}
		if sb.SyscallCPU > sb.SyscallNS {
			t.Errorf("%s: syscall on-cpu %d > total %d", sb.Path, sb.SyscallCPU, sb.SyscallNS)
		}
		for _, s := range sb.TopSyscalls {
			if s.OnCPU > s.NS {
				t.Errorf("%s: %s on-cpu %d > total %d", sb.Path, s.Name, s.OnCPU, s.NS)
			}
		}
	}
	if !sawContainer {
		t.Error("no container cgroup with its own pid namespace")
	}
}

// TestRealCaptureAmd64 replays the irq-busy case of scripts/validate.sh
// recorded on x86-64: the timer irq that ends the sleep interrupts a traced
// busy loop, which must not be named as the waker.
func TestRealCaptureAmd64(t *testing.T) {
	c, err := capture.Load("testdata/irq-busy-amd64.json.gz")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("no x86-64 capture recorded yet")
	}
	if err != nil {
		t.Fatal(err)
	}
	if c.Meta.Arch != "amd64" {
		t.Fatalf("capture is from %s, want amd64", c.Meta.Arch)
	}
	r := Analyze(c)
	checkPartition(t, r, c.Meta.StartNS)
	if r.Explained < 90 {
		t.Errorf("explained %.1f%%, want >= 90", r.Explained)
	}
	if got := detail(r, "blocked: clock_nanosleep (woken by irq)"); got < 190e6 {
		t.Errorf("clock_nanosleep woken by irq %d ns, want >= 190 ms; rows %v", got, r.ByDetail)
	}
}

// BenchmarkBlockedReasonManyBIOs times the critical path of one thread
// that does 10^6 synchronous reads, each one a blocked stretch that the
// disk irq ends while the thread's own request is in flight.
func BenchmarkBlockedReasonManyBIOs(b *testing.B) {
	const n = 1000000
	s := newTB()
	s.release(0, 0)
	for k := uint64(0); k < n; k++ {
		ts := 10 + 10*k
		s.sw(ts, root, 0, 2)
		s.bio(ts, ts+8, root, 4096)
		s.wakeIRQ(ts+8, root)
		s.sw(ts+9, 0, root, 0)
	}
	s.sw(10+10*n, root, 0, event.TaskDead)
	c := s.capture(0, 10+10*n+5)
	m := build(c)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		criticalPath(m, "arm64", 0, 10+10*n+5)
	}
}
