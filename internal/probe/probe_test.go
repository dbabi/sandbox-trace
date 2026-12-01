//go:build linux

package probe

import (
	"bytes"
	_ "embed"
	"maps"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// TestHookPrograms checks which programs each -hooks value loads. It only
// parses the embedded object, so it needs no root.
func TestHookPrograms(t *testing.T) {
	spec, err := loadTrace()
	if err != nil {
		t.Fatal(err)
	}
	group := map[string]string{}
	for _, g := range Groups {
		for _, n := range groupProgs[g] {
			if spec.Programs[n] == nil {
				t.Errorf("group %s: no program %s in the object", g, n)
			}
			if group[n] != "" {
				t.Errorf("program %s in groups %s and %s", n, group[n], g)
			}
			group[n] = g
		}
	}
	for n := range spec.Programs {
		if group[n] == "" {
			t.Errorf("program %s is in no group", n)
		}
	}

	sched := []string{"on_exec", "on_exit", "on_fork", "on_switch", "on_wakeup_new", "on_waking"}
	noBlock := append([]string{"on_fault_enter", "on_fault_exit", "on_sys_enter", "on_sys_exit",
		"on_udp6_recv", "on_udp6_send", "on_udp_recv", "on_udp_send"}, sched...)
	for _, c := range []struct {
		want  map[string]bool
		progs []string
		off   []string
	}{
		{nil, append([]string{"on_bio_done", "on_bio_start"}, noBlock...), nil},
		{map[string]bool{"sched": true}, sched, []string{"syscalls", "faults", "block", "dns"}},
		{map[string]bool{"sched": true, "syscalls": true, "faults": true, "dns": true}, noBlock, []string{"block"}},
		{map[string]bool{"block": true}, append([]string{"on_bio_done", "on_bio_start"}, sched...), []string{"syscalls", "faults", "dns"}},
	} {
		on, off := selectGroups(c.want)
		var got []string
		for _, g := range on {
			got = append(got, groupProgs[g]...)
		}
		slices.Sort(got)
		slices.Sort(c.progs)
		if !slices.Equal(got, c.progs) || !slices.Equal(off, c.off) {
			t.Errorf("hooks %v: programs %v, off %v; want %v, off %v", c.want, got, off, c.progs, c.off)
		}
	}
}

// TestIRQAddrs reads the addresses the x86 in_irq_ctx needs from
// /proc/kallsyms listings. It needs no root.
func TestIRQAddrs(t *testing.T) {
	for _, c := range []struct {
		name, kallsyms string
		want           map[string]uint64
		on             bool
	}{
		{"6.8: pcpu_hot", "ffffffff8a4f7b20 D __per_cpu_offset\n000000000003a680 D pcpu_hot\nffffffffc0a01000 d pcpu_hot\t[mod]\n",
			map[string]uint64{"per_cpu_offset_addr": 0xffffffff8a4f7b20, "pcpu_hot_addr": 0x3a680}, true},
		{"7.0: __preempt_count", "ffffffff81000000 T _stext\nffffffff8b6340c8 D __preempt_count\nffffffff8a2c4580 D __per_cpu_offset\n",
			map[string]uint64{"per_cpu_offset_addr": 0xffffffff8a2c4580, "preempt_count_addr": 0xffffffff8b6340c8}, true},
		{"kptr_restrict hides addresses", "0000000000000000 D __per_cpu_offset\n0000000000000000 D __preempt_count\n",
			map[string]uint64{"per_cpu_offset_addr": 0, "preempt_count_addr": 0}, false},
		{"no __per_cpu_offset", "ffffffff8b6340c8 D __preempt_count\n",
			map[string]uint64{"preempt_count_addr": 0xffffffff8b6340c8}, false},
		{"no CONFIG_KALLSYMS_ALL", "ffffffff81000000 T _stext\n", map[string]uint64{}, false},
	} {
		vars, off := irqAddrs(strings.NewReader(c.kallsyms))
		if !maps.Equal(vars, c.want) || (off == "") != c.on {
			t.Errorf("%s: %v, off %q; want %v, check on %v", c.name, vars, off, c.want, c.on)
		}
	}
}

// x86Object is the x86 program, also in tests on other arches.
//
//go:embed trace_x86_bpfel.o
var x86Object []byte

// TestX86Object checks how the x86 object gets the addresses its
// in_irq_ctx reads: as variables, not as __ksym externs, which make
// cilium/ebpf fail the whole load when kallsyms hides an address. As root
// it loads the sched programs, which call in_irq_ctx, with the addresses
// 0 (check off) and set. Nothing attaches, so any arch will do.
func TestX86Object(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(x86Object))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spec.Types.AnyTypeByName(".ksyms"); err == nil {
		t.Error("the x86 object has __ksym externs")
	}
	for _, v := range irqSyms {
		if spec.Variables[v] == nil {
			t.Errorf("the x86 object has no variable %s", v)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("loading needs root; run: sudo go test ./internal/probe/")
	}
	for _, vars := range []map[string]uint64{
		{},
		{"preempt_count_addr": 0x2b200, "per_cpu_offset_addr": 0xffff800082000000},
		{"pcpu_hot_addr": 0x2b200, "per_cpu_offset_addr": 0xffff800082000000},
	} {
		spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(x86Object))
		if err != nil {
			t.Fatal(err)
		}
		for v, a := range vars {
			if err := spec.Variables[v].Set(a); err != nil {
				t.Fatal(err)
			}
		}
		progs := map[string]*ebpf.ProgramSpec{}
		for _, n := range groupProgs["sched"] {
			progs[n] = spec.Programs[n]
		}
		spec.Programs = progs
		coll, err := ebpf.NewCollection(spec)
		if err != nil {
			t.Errorf("addresses %v: %v", vars, err)
			continue
		}
		coll.Close()
	}
}

// TestLoadMissingTarget loads the probe with one group's kernel targets
// renamed to one no kernel has: only that group is missing. Root only.
func TestLoadMissingTarget(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (loads BPF); run: sudo go test ./internal/probe/")
	}
	spec, err := loadTrace()
	if err != nil {
		t.Fatal(err)
	}
	// All of them: the group's programs load in map order, and before 6.5
	// the real block_io_done target is missing too.
	for _, n := range groupProgs["block"] {
		spec.Programs[n].AttachTo = "sandbox_trace_no_such_hook"
	}
	p, err := load(spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if want := []string{"sched", "syscalls", "faults", "dns"}; !slices.Equal(p.Attached, want) {
		t.Errorf("attached %v, want %v", p.Attached, want)
	}
	if !strings.Contains(p.Missing["block"], "sandbox_trace_no_such_hook") || len(p.Missing) != 1 {
		t.Errorf("missing %v, want only block, naming the target", p.Missing)
	}
	if _, err := p.Lost(); err != nil {
		t.Errorf("maps not usable: %v", err)
	}

	p2, err := load(spec, map[string]bool{"sched": true})
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	if len(p2.links) != 6 || !slices.Equal(p2.Attached, []string{"sched"}) {
		t.Errorf("-hooks sched: %d links, attached %v; want the 6 sched programs", len(p2.links), p2.Attached)
	}

	spec.Programs["on_fork"].AttachTo = "sandbox_trace_no_such_hook"
	if p3, err := load(spec, nil); err == nil {
		p3.Close()
		t.Error("load succeeded without a sched target")
	}
}

// TestCgroupsSeenFull fills cgroups_seen, then makes a syscall from a
// tracked thread: the failed insert of its cgroup is counted. Root only.
func TestCgroupsSeenFull(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (loads BPF); run: sudo go test ./internal/probe/")
	}
	spec, err := loadTrace()
	if err != nil {
		t.Fatal(err)
	}
	spec.Maps[traceMapCgroupsSeen].MaxEntries = 1
	p, err := load(spec, map[string]bool{"syscalls": true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.maps.CgroupsSeen.Put(uint64(math.MaxUint64), uint8(1)); err != nil { // no cgroup has this id
		t.Fatal(err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := p.Track(unix.Gettid()); err != nil {
		t.Fatal(err)
	}
	unix.Getpid()
	if _, _, cg, err := p.Full(); err != nil || cg == 0 {
		t.Errorf("cgroups_seen full %d (%v), want > 0", cg, err)
	}
}
