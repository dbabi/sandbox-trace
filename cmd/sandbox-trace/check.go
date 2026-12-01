package main

import (
	"cmp"
	"fmt"
	"io"
)

// btfPath is the kernel's own BTF, which loading the CO-RE program needs.
const btfPath = "/sys/kernel/btf/vmlinux"

// minKernel is what README's Kernel requirements give for each arch.
var minKernel = map[string]string{
	"arm64": "arm64 needs 6.5+ for every hook; on 6.1 only sched and syscalls attach",
	"amd64": "x86-64 needs 6.5+ for every hook, 5.18+ without block I/O",
}

// checkResult is what check found. Each error is nil if its step passed.
type checkResult struct {
	cgroup error // create and remove a cgroup named like the launch cgroup
	load   error // probe.Load, before it attached any hook group

	btf, cgroupV2, memory error

	// hooks maps each hook group probe.Load reached to "" if it attached,
	// or else to the reason. A group it did not reach is not in it.
	hooks map[string]string
	// loaded says probe.Load succeeded. irqOff is then its IRQCheckOff:
	// why a wakeup from irq context is not told apart, or "".
	loaded bool
	irqOff string

	kernel, arch string
}

// write prints one line per requirement, with OK or the reason, then two
// information lines. It reports whether every requirement is met.
func (r checkResult) write(w io.Writer) bool {
	ok := true
	line := func(name, msg string) {
		ok = ok && msg == "OK"
		fmt.Fprintf(w, "%-24s %s\n", name, msg)
	}
	text := func(err error) string {
		if err != nil {
			return err.Error()
		}
		return "OK"
	}
	line("privileges", text(cmp.Or(r.cgroup, r.load)))
	line(btfPath, text(r.btf))
	line("cgroup v2", text(r.cgroupV2))
	line("memory controller", text(r.memory))
	for _, g := range hookGroups {
		why, reached := r.hooks[g]
		switch {
		case !reached:
			why = "not checked"
		case why == "":
			why = "OK"
		}
		line("hooks: "+g, why)
	}
	fmt.Fprintf(w, "%-24s %s (README: %s)\n", "kernel", r.kernel, minKernel[r.arch])
	irq := "detected"
	switch {
	case !r.loaded:
		irq = "not checked"
	case r.irqOff != "":
		irq = "not detected (" + r.irqOff + "): a wakeup from an irq names the task it interrupted"
	}
	fmt.Fprintf(w, "%-24s %s\n", "irq-context wakeups", irq)
	return ok
}
