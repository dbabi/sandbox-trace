package main

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"
)

// TestCheck feeds check fake results, one failure at a time, and checks
// every line and whether check passes. On the 7.0 VM every requirement
// passes, so only this test covers the failing lines.
func TestCheck(t *testing.T) {
	okLines := []string{
		"privileges               OK",
		"/sys/kernel/btf/vmlinux  OK",
		"cgroup v2                OK",
		"memory controller        OK",
		"hooks: sched             OK",
		"hooks: syscalls          OK",
		"hooks: faults            OK",
		"hooks: block             OK",
		"hooks: dns               OK",
		"kernel                   7.0.0-38-generic (README: arm64 needs 6.5+ for every hook; on 6.1 only sched and syscalls attach)",
		"irq-context wakeups      detected",
	}
	// notChecked is the lines of a failed probe.Load: the hook groups from
	// index from on, and the irq line.
	notChecked := func(from int) map[int]string {
		m := map[int]string{10: "irq-context wakeups      not checked"}
		for i := from; i <= 8; i++ {
			m[i] = fmt.Sprintf("%-24s not checked", "hooks: "+hookGroups[i-4])
		}
		return m
	}
	noRoot := notChecked(4)
	noRoot[0] = "privileges               create launch cgroup: mkdir /sys/fs/cgroup/sandbox-trace-7: permission denied"
	noLoad := notChecked(4)
	noLoad[0] = "privileges               load: map events: operation not permitted"
	noSched := notChecked(5)
	noSched[4] = "hooks: sched             sched_switch: no such file or directory"

	for _, tc := range []struct {
		name string
		set  func(r *checkResult)
		ok   bool
		want map[int]string // the lines that are not as in okLines
	}{
		{"all OK", func(*checkResult) {}, true, nil},
		{"no privileges", func(r *checkResult) {
			r.cgroup = fmt.Errorf("create launch cgroup: %w", &fs.PathError{Op: "mkdir", Path: "/sys/fs/cgroup/sandbox-trace-7", Err: syscall.EACCES})
			r.load, r.hooks, r.loaded = errors.New("memlock: failed to set memlock rlimit: operation not permitted"), nil, false
		}, false, noRoot},
		{"program does not load", func(r *checkResult) {
			r.load, r.hooks, r.loaded = errors.New("load: map events: operation not permitted"), nil, false
		}, false, noLoad},
		{"no BTF file", func(r *checkResult) {
			r.btf = &fs.PathError{Op: "stat", Path: btfPath, Err: syscall.ENOENT}
		}, false, map[int]string{1: "/sys/kernel/btf/vmlinux  stat /sys/kernel/btf/vmlinux: no such file or directory"}},
		{"cgroup v1", func(r *checkResult) {
			r.cgroupV2 = errors.New("/sys/fs/cgroup is not cgroup v2 (filesystem type 0x1021994)")
		}, false, map[int]string{2: "cgroup v2                /sys/fs/cgroup is not cgroup v2 (filesystem type 0x1021994)"}},
		{"no memory controller", func(r *checkResult) {
			r.memory = errors.New("memory is not in /sys/fs/cgroup/cgroup.subtree_control")
		}, false, map[int]string{3: "memory controller        memory is not in /sys/fs/cgroup/cgroup.subtree_control"}},
		{"block hooks missing", func(r *checkResult) {
			r.hooks["block"] = "block_io_start: no such file or directory"
		}, false, map[int]string{7: "hooks: block             block_io_start: no such file or directory"}},
		{"sched does not attach", func(r *checkResult) {
			r.hooks, r.loaded = map[string]string{"sched": "sched_switch: no such file or directory"}, false
		}, false, noSched},
		{"x86-64: the information lines do not fail check", func(r *checkResult) {
			r.arch = "amd64"
			r.irqOff = "/proc/kallsyms shows no address for __per_cpu_offset"
		}, true, map[int]string{
			9:  "kernel                   7.0.0-38-generic (README: x86-64 needs 6.5+ for every hook, 5.18+ without block I/O)",
			10: "irq-context wakeups      not detected (/proc/kallsyms shows no address for __per_cpu_offset): a wakeup from an irq names the task it interrupted",
		}},
	} {
		r := checkResult{kernel: "7.0.0-38-generic", arch: "arm64", loaded: true,
			hooks: map[string]string{"sched": "", "syscalls": "", "faults": "", "block": "", "dns": ""}}
		tc.set(&r)
		var out strings.Builder
		if ok := r.write(&out); ok != tc.ok {
			t.Errorf("%s: check passes %v, want %v", tc.name, ok, tc.ok)
		}
		got := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		if len(got) != len(okLines) {
			t.Errorf("%s: %d lines, want %d:\n%s", tc.name, len(got), len(okLines), out.String())
			continue
		}
		for i, want := range okLines {
			if w, ok := tc.want[i]; ok {
				want = w
			}
			if got[i] != want {
				t.Errorf("%s: line %d\n got %q\nwant %q", tc.name, i+1, got[i], want)
			}
		}
	}
}
