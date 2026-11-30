//go:build linux

package probe

import (
	"os"
	"slices"
	"strings"
	"testing"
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
