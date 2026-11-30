//go:build linux

package collect

import (
	"os"
	"testing"

	"github.com/dbabi/sandbox-trace/internal/analyze"
	"github.com/dbabi/sandbox-trace/internal/event"
)

// TestMain lets the test binary act as the launch shim, as the real
// binary does.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == ShimArg {
		if err := Shim(os.Args[2:]); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(127)
		}
	}
	os.Exit(m.Run())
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
	c, err := Run([]string{"/bin/sh", "-c", "/bin/sleep 0.05; exit 3"}, Options{DNSPort: 53, MemInterval: -1, WakeupBytes: 256 << 10, Stdout: os.Stderr, Stderr: os.Stderr})
	if err != nil {
		t.Fatal(err)
	}
	if c.Meta.ExitCode != 3 {
		t.Errorf("exit code %d, want 3", c.Meta.ExitCode)
	}
	if c.Meta.Lost != 0 {
		t.Errorf("lost %d events", c.Meta.Lost)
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
	r := analyze.Analyze(c)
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
