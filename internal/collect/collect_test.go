//go:build linux

package collect

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/dbabi/sandbox-trace/internal/analyze"
	"github.com/dbabi/sandbox-trace/internal/capture"
	"github.com/dbabi/sandbox-trace/internal/cgroups"
	"github.com/dbabi/sandbox-trace/internal/event"
	"github.com/dbabi/sandbox-trace/internal/probe"
)

// dnsClientArg makes the test binary send one DNS query to os.Args[2] and
// wait for the answer, as tools/dnsstub does.
const dnsClientArg = "__sandbox-trace-dns-client"

// nonLeaderArg makes the test binary exec /bin/sleep 0.05 from a thread
// other than its leader (TestNonLeaderExec).
const nonLeaderArg = "__sandbox-trace-nonleader-exec"

// TestMain lets the test binary act as the launch shim, as the real
// binary does, as a DNS client, and as the helper of TestNonLeaderExec.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == ShimArg {
		if err := Shim(os.Args[2:]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(127)
		}
	}
	if len(os.Args) > 2 && os.Args[1] == dnsClientArg {
		if err := dnsClient(os.Args[2]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) > 1 && os.Args[1] == nonLeaderArg {
		done := make(chan error)
		go func() {
			runtime.LockOSThread()
			if syscall.Gettid() == os.Getpid() {
				done <- errors.New("on the leader thread")
				return
			}
			done <- syscall.Exec("/bin/sleep", []string{"/bin/sleep", "0.05"}, os.Environ())
		}()
		os.Stderr.WriteString("non-leader exec: " + (<-done).Error() + "\n")
		os.Exit(127)
	}
	os.Exit(m.Run())
}

// dnsQuery asks for the A record of sandbox-trace.test: 36 bytes, the
// query tools/dnsstub sends.
const dnsQuery = "\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0dsandbox-trace\x04test\x00\x00\x01\x00\x01"

func dnsClient(addr string) error {
	c, err := net.Dial("udp", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Write([]byte(dnsQuery)); err != nil {
		return err
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	if n != len(dnsQuery) {
		return fmt.Errorf("answer of %d bytes, want %d", n, len(dnsQuery))
	}
	return nil
}

func needRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (BPF and cgroup creation); run: sudo go test ./internal/collect/")
	}
}

// TestTraceShellPipeline traces a command that forks, execs and sleeps, and
// checks the capture and its analysis end to end.
func TestTraceShellPipeline(t *testing.T) {
	needRoot(t)
	c, err := Run([]string{"/bin/sh", "-c", "/bin/sleep 0.05; exit 3"}, Options{DNSPort: 53, MemInterval: -1, WakeupBytes: 256 << 10, Stdout: os.Stderr, Stderr: os.Stderr, Build: "v1.2.0"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Meta.ExitCode != 3 {
		t.Errorf("exit code %d, want 3", c.Meta.ExitCode)
	}
	if c.Meta.Build != "v1.2.0" || c.Meta.BPFSHA256 != probe.ObjectSHA256() {
		t.Errorf("build %q, bpf sha256 %q; want v1.2.0 and %s", c.Meta.Build, c.Meta.BPFSHA256, probe.ObjectSHA256())
	}
	if c.Meta.Lost != 0 {
		t.Errorf("lost %d events", c.Meta.Lost)
	}
	if c.Meta.IRQCheckOff != "" {
		t.Errorf("irq-context check off: %s", c.Meta.IRQCheckOff)
	}
	var forks, sleepExec, switches int
	for _, e := range c.Events {
		switch e.Type {
		case event.Fork:
			forks++
		case event.Exec:
			if e.Filename == "/bin/sleep" {
				sleepExec++
			}
		case event.Switch:
			switches++
		}
	}
	if forks == 0 || sleepExec != 1 || switches == 0 {
		t.Errorf("forks %d, sleep execs %d, switches %d", forks, sleepExec, switches)
	}
	// The shim execs on its leader thread.
	var rootExec bool
	for _, e := range c.Events {
		if e.Type == event.Exec && e.Pid == c.Meta.RootTid {
			rootExec = true
			if e.Tid != c.Meta.RootTid || e.Arg != c.Meta.RootTid {
				t.Errorf("root's first exec: tid %d, old tid %d, want both %d", e.Tid, e.Arg, c.Meta.RootTid)
			}
			break
		}
	}
	if !rootExec {
		t.Errorf("no exec record in the root's process %d", c.Meta.RootTid)
	}
	r := analyze.Analyze(c)
	checkSlept(t, r)
	// The tracer runs as collect.test: its release is found by its pid.
	var release bool
	for _, row := range r.ByDetail {
		release = release || row.Name == "sandbox-trace: release"
		if strings.Contains(row.Name, "(woken by collect.test)") {
			t.Errorf("row %q: the tracer's wakeup is not the release", row.Name)
		}
	}
	if !release {
		t.Errorf("no sandbox-trace: release row; rows %v", r.ByDetail)
	}
}

// checkSlept checks that a run with one 50 ms sleep is explained and puts
// the sleep on the critical path.
func checkSlept(t *testing.T, r *analyze.Report) {
	t.Helper()
	if r.Explained < 99 {
		t.Errorf("explained %.1f%%", r.Explained)
	}
	var sleptNS uint64
	for _, row := range r.ByDetail {
		if row.Name == "blocked: clock_nanosleep (woken by irq)" || row.Name == "blocked: nanosleep (woken by irq)" {
			sleptNS += row.NS
		}
	}
	if sleptNS < 45e6 || sleptNS > 80e6 {
		t.Errorf("sleep attributed %d ns, want ~50ms; rows %v", sleptNS, r.ByDetail)
	}
}

// TestNonLeaderExec traces a Go program that execs /bin/sleep 0.05 from a
// thread other than its leader, so the kernel gives that thread the
// leader's tid. Which form the old leader's last switch takes is a race;
// the analyzer test of the same name covers each form.
func TestNonLeaderExec(t *testing.T) {
	needRoot(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Run([]string{exe, nonLeaderArg}, Options{DNSPort: 53, MemInterval: -1, WakeupBytes: 256 << 10, Stdout: os.Stderr, Stderr: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	if c.Meta.ExitCode != 0 {
		t.Errorf("exit code %d, want 0", c.Meta.ExitCode)
	}
	var swapped bool
	for _, e := range c.Events {
		if e.Type == event.Exec && e.Filename == "/bin/sleep" && e.Arg != e.Tid {
			swapped = true
		}
	}
	if !swapped {
		t.Error("no exec record of /bin/sleep with old tid != new tid")
	}
	checkSlept(t, analyze.Analyze(c))
}

// reads plays back the results of Read calls, as a fake probe.
type reads []struct {
	e   event.Event
	err error
}

func (r *reads) Read() (event.Event, error) {
	x := (*r)[0]
	*r = (*r)[1:]
	return x.e, x.err
}

// TestReaderSkipsBadRecord: a record that does not decode is counted and
// skipped, and only a flush, a close or another error ends the reader.
func TestReaderSkipsBadRecord(t *testing.T) {
	_, bad := event.Decode(make([]byte, 10))
	good := event.Event{TS: 1, Type: event.Switch, Tid: 5, Cgid: 7}
	c := &capture.Capture{}
	src := &reads{{good, nil}, {event.Event{}, bad}, {good, nil}, {event.Event{}, ringbuf.ErrFlushed}}
	if err := read(src, c); err != nil || len(c.Events) != 2 || c.Meta.Skipped != 1 {
		t.Errorf("err %v, events %d, skipped %d; want nil, 2, 1", err, len(c.Events), c.Meta.Skipped)
	}

	boom := errors.New("boom")
	src = &reads{{good, nil}, {event.Event{}, boom}}
	if err := read(src, &capture.Capture{}); err != boom {
		t.Errorf("err %v, want %v", err, boom)
	}
}

func TestExitCode(t *testing.T) {
	for script, want := range map[string]int{"exit 0": 0, "exit 3": 3, "kill -9 $$": 137, "kill -TERM $$": 143} {
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.Run()
		if got := exitCode(cmd.ProcessState); got != want {
			t.Errorf("sh -c %q: exit code %d, want %d", script, got, want)
		}
	}
}

// TestCheckCgroup: CheckCgroup creates and removes a cgroup named like the
// launch cgroup, and leaves none behind.
func TestCheckCgroup(t *testing.T) {
	needRoot(t)
	if err := CheckCgroup(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cgroups.Root, fmt.Sprintf("sandbox-trace-%d", os.Getpid()))
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s left behind (%v)", dir, err)
	}
}

func TestNoTrace(t *testing.T) {
	needRoot(t)
	c, err := Run([]string{"/bin/true"}, Options{NoTrace: true, Stdout: os.Stderr, Stderr: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Events) != 0 || c.Meta.EndNS <= c.Meta.StartNS {
		t.Errorf("events %d, window %d..%d", len(c.Events), c.Meta.StartNS, c.Meta.EndNS)
	}
}

// TestRunInterrupted signals this process while it traces a command, as
// Ctrl-C or kill does. Run must pass the first signal on to the command,
// kill it on the second, and return a capture with the cgroup removed.
func TestRunInterrupted(t *testing.T) {
	needRoot(t)
	for _, tc := range []struct {
		name   string
		script string
		sigs   []syscall.Signal
	}{
		{"SIGINT passed on", "echo ready; exec /bin/sleep 10", []syscall.Signal{syscall.SIGINT}},
		{"SIGTERM ignored, then kill", `trap "" INT TERM; echo ready; exec /bin/sleep 10`, []syscall.Signal{syscall.SIGTERM, syscall.SIGTERM}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.sigs[0] == syscall.SIGINT && signal.Ignored(syscall.SIGINT) {
				t.Skip("this process ignores SIGINT, so Run leaves it ignored (TestIgnoredSigint)")
			}
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			defer w.Close()
			type result struct {
				c   *capture.Capture
				err error
			}
			done := make(chan result, 1)
			go func() {
				c, err := Run([]string{"/bin/sh", "-c", tc.script}, Options{DNSPort: 53, MemInterval: -1, WakeupBytes: 256 << 10, Stdout: w, Stderr: os.Stderr})
				done <- result{c, err}
			}()
			ready := make(chan string, 1)
			go func() {
				line, _ := bufio.NewReader(r).ReadString('\n')
				ready <- line
			}()
			select {
			case line := <-ready:
				if line != "ready\n" {
					t.Fatalf("command printed %q, want ready", line)
				}
			case res := <-done:
				t.Fatalf("Run returned before the command was ready: %v", res.err)
			}
			var sent time.Time
			for i, sig := range tc.sigs {
				if i > 0 {
					time.Sleep(500 * time.Millisecond)
					select {
					case <-done:
						t.Fatal("Run returned before the second signal")
					default:
					}
				}
				sent = time.Now()
				if err := syscall.Kill(os.Getpid(), sig); err != nil {
					t.Fatal(err)
				}
			}
			var res result
			select {
			case res = <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("Run did not return within 3 s of the last signal")
			}
			if res.err != nil {
				t.Fatal(res.err)
			}
			if len(res.c.Events) == 0 {
				t.Error("no events")
			}
			t.Logf("Run returned %v after the last signal", time.Since(sent))
			dir := filepath.Join(cgroups.Root, res.c.Cgroups[res.c.Meta.LaunchCgroup])
			if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("launch cgroup %s still there (%v)", dir, err)
			}
		})
	}
}

// sigintIgnoredEnv marks the run of this test binary that TestIgnoredSigint
// starts.
const sigintIgnoredEnv = "SANDBOX_TRACE_TEST_SIGINT_IGNORED"

// TestIgnoredSigint runs this test binary again with SIGINT ignored, as a
// command started with & from a script gets it. There Run must leave
// SIGINT ignored, so that the command ignores it too.
func TestIgnoredSigint(t *testing.T) {
	needRoot(t)
	if os.Getenv(sigintIgnoredEnv) == "" {
		cmd := exec.Command("/bin/sh", "-c", `trap "" INT; exec "$0" -test.run '^TestIgnoredSigint$' -test.count=1`, os.Args[0])
		cmd.Env = append(os.Environ(), sigintIgnoredEnv+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("with SIGINT ignored: %v\n%s", err, out)
		}
		return
	}
	f, err := os.CreateTemp("", "sandbox-trace-status-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := Run([]string{"/bin/grep", "SigIgn", "/proc/self/status"}, Options{NoTrace: true, Stdout: f, Stderr: os.Stderr}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(f.Name())
	var mask uint64
	if _, err := fmt.Sscanf(string(b), "SigIgn: %x", &mask); err != nil || mask&(1<<(syscall.SIGINT-1)) == 0 {
		t.Errorf("the command's %q (%v), want the SIGINT bit set", b, err)
	}
}

// TestDuration stops tracing a command that is still running, and checks
// that a command that exits first ends the run as before.
func TestDuration(t *testing.T) {
	needRoot(t)
	opt := Options{DNSPort: 53, MemInterval: -1, WakeupBytes: 256 << 10, Duration: time.Second, Stdout: os.Stderr, Stderr: os.Stderr}
	c, err := Run([]string{"/bin/sleep", "10"}, opt)
	returned := monoNow()
	if err != nil {
		t.Fatal(err)
	}
	if wall := c.Meta.EndNS - c.Meta.StartNS; wall < 1e9 || wall > 1.05e9 {
		t.Errorf("wall %d ns, want 1.00 to 1.05 s", wall)
	}
	checkStopped(t, c, returned)
	var slept uint64
	for _, row := range analyze.Analyze(c).ByDetail {
		if row.Name == "blocked: clock_nanosleep" || row.Name == "blocked: nanosleep" {
			slept += row.NS
		}
	}
	if slept < 0.9e9 {
		t.Errorf("unended sleep attributed %d ns, want >= 0.9 s", slept)
	}
	if err := removeCgroup(filepath.Join(cgroups.Root, c.Cgroups[c.Meta.LaunchCgroup]), true); err != nil {
		t.Fatalf("kill sleep and remove its cgroup: %v", err)
	}

	// Eight dd bs=1 can make records faster than the reader takes them.
	// Run must still return soon after the stop, not when they end at 30 s.
	// nice: the reader still gets a CPU to drain the ring buffer.
	busy := opt
	busy.Duration = 500 * time.Millisecond
	busy.Hooks = map[string]bool{"sched": true, "syscalls": true}
	c, err = Run([]string{"/bin/sh", "-c", "for i in 1 2 3 4 5 6 7 8; do timeout 30 nice -n 19 dd if=/dev/zero of=/dev/null bs=1 2>/dev/null & done; wait"}, busy)
	returned = monoNow()
	if err != nil {
		t.Fatal(err)
	}
	checkStopped(t, c, returned)
	t.Logf("busy tree: %d events kept, %d lost", len(c.Events), c.Meta.Lost)
	if len(c.Events) < 1e5 {
		t.Errorf("%d events, want a busy tree", len(c.Events))
	}
	if err := removeCgroup(filepath.Join(cgroups.Root, c.Cgroups[c.Meta.LaunchCgroup]), true); err != nil {
		t.Fatalf("kill dd and remove their cgroup: %v", err)
	}

	c, err = Run([]string{"/bin/sleep", "0.1"}, opt)
	if err != nil {
		t.Fatal(err)
	}
	if wall := c.Meta.EndNS - c.Meta.StartNS; c.Meta.ExitCode != 0 || c.Meta.StillRunning || wall >= 1e9 {
		t.Errorf("exit %d, still running %v, wall %d ns; want 0, false, < 1 s", c.Meta.ExitCode, c.Meta.StillRunning, wall)
	}
}

// checkStopped checks a run that -duration stopped: Run returned (at
// returned, CLOCK_MONOTONIC) soon after the stop, the run is marked still
// running, no event is at or after the stop, and the command still runs.
// The time after the stop includes detaching the hooks, draining the ring
// buffer and closing the probe. Under -race (make integration, CI) the busy
// case in TestDuration has taken up to 7 s in the Lima VM on a loaded host,
// so the bound is 15 s, still well under the 30 s its tree runs.
func checkStopped(t *testing.T, c *capture.Capture, returned uint64) {
	t.Helper()
	after := time.Duration(returned - c.Meta.EndNS)
	t.Logf("Run returned %v after the stop", after)
	if after > 15*time.Second {
		t.Errorf("Run returned %v after the stop, want < 15 s", after)
	}
	if !c.Meta.StillRunning {
		t.Error("not marked still running")
	}
	for _, e := range c.Events {
		if e.TS >= c.Meta.EndNS {
			t.Errorf("event %+v at or after the stop at %d", e, c.Meta.EndNS)
			break
		}
	}
	if err := syscall.Kill(int(c.Meta.RootTid), 0); err != nil {
		t.Errorf("command not alive after Run: %v", err)
	}
}

// TestChildOutlivesCommand traces a shell that leaves a sleep behind. The
// sleep must show up as still running, the cgroup it keeps must be named
// in a warning, and the next run must start in a new cgroup, which
// KillLeftovers then removes.
func TestChildOutlivesCommand(t *testing.T) {
	needRoot(t)
	stderr, err := os.CreateTemp("", "sandbox-trace-stderr-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(stderr.Name())
	defer stderr.Close()
	cmd := []string{"/bin/sh", "-c", "sleep 2 &"}
	opt := Options{DNSPort: 53, MemInterval: -1, WakeupBytes: 256 << 10, Stdout: os.Stderr, Stderr: stderr}
	c, err := Run(cmd, opt)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cgroups.Root, c.Cgroups[c.Meta.LaunchCgroup])
	defer removeCgroup(dir, true)
	procs, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
	left := strings.TrimSpace(string(procs))
	alive := analyze.Analyze(c).Alive
	if left == "" || len(alive) != 1 || fmt.Sprint(alive[0].PID) != left {
		t.Errorf("alive at the end %v, want the one process left in %s (%q)", alive, dir, left)
	}
	msg, _ := os.ReadFile(stderr.Name())
	if !strings.Contains(string(msg), "warning: remove "+dir+": ") || !strings.Contains(string(msg), left) {
		t.Errorf("no warning naming %s and pid %s; stderr: %q", dir, left, msg)
	}

	opt.KillLeftovers = true
	c, err = Run(cmd, opt)
	if err != nil {
		t.Fatalf("run with %s left behind: %v", dir, err)
	}
	dir2 := filepath.Join(cgroups.Root, c.Cgroups[c.Meta.LaunchCgroup])
	if _, err := os.Stat(dir2); dir2 == dir || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("second launch cgroup %s (first %s): %v, want a new one, removed", dir2, dir, err)
	}
}

func TestHooksSubset(t *testing.T) {
	needRoot(t)
	c, err := Run([]string{"/bin/true"}, Options{Hooks: map[string]bool{"sched": true}, MemInterval: -1, WakeupBytes: 256 << 10, Stdout: os.Stderr, Stderr: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range c.Events {
		if e.Type == event.SysEnter || e.Type == event.Fault {
			t.Fatalf("got %v event with only sched hooks", e.Type)
		}
	}
	if c.Meta.Missing["syscalls"] == "" {
		t.Errorf("missing %v, want syscalls listed", c.Meta.Missing)
	}
}

// TestNoHandles checks when lookupCgroup falls back to a cgroupfs walk.
// It needs no root.
func TestNoHandles(t *testing.T) {
	for _, c := range []struct {
		err  error
		walk bool
	}{
		{fmt.Errorf("cgroup 5: %w", syscall.EPERM), true},
		{fmt.Errorf("cgroup 5: %w", syscall.EOPNOTSUPP), true},
		{fmt.Errorf("cgroup 5: %w", syscall.ESTALE), false},
		{fmt.Errorf(`cgroup 5: path "/sys/fs/cgroup/a (deleted)" is not a live cgroup under /sys/fs/cgroup`), false},
	} {
		if got := noHandles(c.err); got != c.walk {
			t.Errorf("%v: walk %v, want %v", c.err, got, c.walk)
		}
	}
}

// TestTrackedMapFull keeps three children alive at once with room for two
// tracked tasks: the failed inserts are counted and the report warns.
func TestTrackedMapFull(t *testing.T) {
	needRoot(t)
	c, err := Run([]string{"/bin/sh", "-c", "sleep 0.2 & sleep 0.2 & sleep 0.2 & wait"}, Options{DNSPort: 53, MemInterval: -1, WakeupBytes: 256 << 10, MaxTracked: 2, Stdout: os.Stderr, Stderr: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("tracked full %d, bio_inflight full %d", c.Meta.TrackedFull, c.Meta.BIOFull)
	if c.Meta.TrackedFull == 0 {
		t.Error("no failed insert into tracked counted")
	}
	var out strings.Builder
	analyze.Analyze(c).WriteText(&out, analyze.TextOptions{})
	if !strings.Contains(out.String(), "warning: tracked map full") {
		t.Errorf("report has no tracked warning:\n%s", out.String())
	}
}

// TestDNSQueryAndResponse traces one DNS query to a stub on 127.0.0.1 that
// answers after 50 ms, the way tools/dnsstub does.
func TestDNSQueryAndResponse(t *testing.T) {
	needRoot(t)
	if spec, err := btf.LoadKernelSpec(); err == nil {
		var fn *btf.Func
		if err := spec.TypeByName("udp_recvmsg", &fn); err == nil {
			t.Logf("udp_recvmsg takes %d arguments in this kernel's BTF", len(fn.Type.(*btf.FuncProto).Params))
		}
	}
	const port = 18142
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
		buf[2] |= 0x80 // QR: the query echoed as an answer with no records
		pc.WriteTo(buf[:n], from)
	}()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c, err := Run([]string{exe, dnsClientArg, pc.LocalAddr().String()}, Options{DNSPort: port, MemInterval: -1, WakeupBytes: 256 << 10, Stdout: os.Stderr, Stderr: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	if c.Meta.ExitCode != 0 {
		t.Fatalf("DNS client exit code %d", c.Meta.ExitCode)
	}
	var dns []event.Event
	for _, e := range c.Events {
		if e.Type == event.DNS {
			dns = append(dns, e)
		}
	}
	if len(dns) != 2 || dns[0].A != event.DNSQuery || dns[1].A != event.DNSResponse || dns[0].B != 36 || dns[1].B != 36 {
		t.Errorf("DNS records %+v, want a 36-byte query, then a 36-byte response", dns)
	}
	r := analyze.Analyze(c)
	var waitNS uint64
	for _, row := range r.ByKind {
		if row.Name == string(analyze.KindDNS) {
			waitNS = row.NS
		}
	}
	if waitNS < 45e6 || waitNS > 80e6 {
		t.Errorf("DNS wait %d ns, want ~50ms; rows %v", waitNS, r.ByDetail)
	}
}

// TestShortLivedCgroup traces a shell that moves itself into a new cgroup
// for 2 to 3 ms, then back, and removes it. The run writes too few records
// to wake the reader before the end, yet the cgroup must be named and
// sampled while it exists.
func TestShortLivedCgroup(t *testing.T) {
	needRoot(t)
	name := fmt.Sprintf("/sandbox-trace-short-%d", os.Getpid())
	defer os.Remove(cgroups.Root + name)
	// Builtins only, but mkdir and rmdir: few records. The loop takes 2-3 ms.
	script := fmt.Sprintf(`read -r home < /proc/self/cgroup
mkdir %[1]s%[2]s && echo $$ > %[1]s%[2]s/cgroup.procs
i=0; while [ $i -lt 3000 ]; do i=$((i+1)); done
echo $$ > %[1]s${home#0::}/cgroup.procs && rmdir %[1]s%[2]s`, cgroups.Root, name)
	for _, wakeup := range []uint64{256 << 10, 0} {
		c, err := Run([]string{"/bin/sh", "-c", script}, Options{DNSPort: 53, WakeupBytes: wakeup, Stdout: os.Stderr, Stderr: os.Stderr})
		if err != nil {
			t.Fatal(err)
		}
		var id uint64
		for k, v := range c.Cgroups {
			if v == name {
				id = k
			}
		}
		samples := 0
		for _, m := range c.Mem {
			if m.Cgid == id {
				samples++
			}
		}
		t.Logf("wakeup-bytes %d: exit %d, %d records, %s id %d, %d memory samples", wakeup, c.Meta.ExitCode, len(c.Events), name, id, samples)
		if c.Meta.ExitCode != 0 {
			t.Errorf("exit code %d", c.Meta.ExitCode)
		}
		if n := len(c.Events) * (event.HeaderSize + 8); n > 192<<10 {
			t.Errorf("%d bytes of records: not well under the 256 KiB that wake the reader", n)
		}
		if id == 0 || samples == 0 {
			t.Errorf("cgroup %s: id %d, %d memory samples; want it named and sampled", name, id, samples)
		}
	}
	// The lookup must not depend on the cgroupfs walk it falls back to.
	own, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	rel := strings.TrimSpace(strings.TrimPrefix(string(own), "0::"))
	var st syscall.Stat_t
	if err := syscall.Stat(cgroups.Root+rel, &st); err != nil {
		t.Fatal(err)
	}
	if path, err := cgroups.Path(cgroups.Root, st.Ino); err != nil || path != rel {
		t.Errorf("cgroups.Path of this test's cgroup: %q, %v; want %q", path, err, rel)
	}
}

// TestMemSamples runs the memory.current sampler, which most other traced
// tests turn off, over a command that outlasts ten sampling intervals.
func TestMemSamples(t *testing.T) {
	needRoot(t)
	c, err := Run([]string{"/bin/sleep", "0.05"}, Options{DNSPort: 53, MemInterval: 5 * time.Millisecond, WakeupBytes: 256 << 10, Stdout: os.Stderr, Stderr: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	var launch int
	for _, s := range c.Mem {
		if s.Cgid == c.Meta.LaunchCgroup && s.Bytes > 0 {
			launch++
		}
	}
	if launch == 0 {
		t.Errorf("%d memory.current samples, none of the launch cgroup, in %d ms", len(c.Mem), (c.Meta.EndNS-c.Meta.StartNS)/1e6)
	}
}
