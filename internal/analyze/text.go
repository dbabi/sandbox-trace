package analyze

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// TextOptions control WriteText.
type TextOptions struct {
	Top      int // rows per table
	Timeline int // timeline marks to print
	// Build is the sandbox-trace version writing the report. The header
	// shows it when it is not the one that recorded the run.
	Build string
}

func ms(ns uint64) string { return fmt.Sprintf("%.2f ms", float64(ns)/1e6) }

func bytesStr(b uint64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func bar(p float64) string {
	n := int(p/5 + 0.5)
	return strings.Repeat("#", min(max(n, 0), 20))
}

// spark draws one character per bucket, scaled so that full equals scale.
func spark(vals []uint64, scale uint64) string {
	const levels = " .:-=+*#%@"
	var b strings.Builder
	for _, v := range vals {
		i := 0
		if scale > 0 && v > 0 {
			i = 1 + int(float64(v)/float64(scale)*float64(len(levels)-2))
			i = min(i, len(levels)-1)
		}
		b.WriteByte(levels[i])
	}
	return b.String()
}

func table(w io.Writer, rs []Row, top int) {
	for i, r := range rs {
		if i == top {
			var rest uint64
			for _, x := range rs[top:] {
				rest += x.NS
			}
			fmt.Fprintf(w, "  %-48s %10s %6.1f%%  (%d more)\n", "...", ms(rest), 0.0+pctOf(rs[top:]), len(rs)-top)
			break
		}
		fmt.Fprintf(w, "  %-48s %10s %6.1f%%  %s\n", trunc(r.label(), 48), ms(r.NS), r.Pct, bar(r.Pct))
	}
}

// label is a row's text. A by-process row starts with the tgid and ends
// with the last file the process exec'd.
func (r Row) label() string {
	if r.Tgid == 0 {
		return r.Name
	}
	s := fmt.Sprintf("%d %s", r.Tgid, r.Name)
	if r.Exec != "" {
		s += " (" + r.Exec + ")"
	}
	return s
}

func pctOf(rs []Row) float64 {
	var p float64
	for _, r := range rs {
		p += r.Pct
	}
	return p
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// writeStats prints the sums that a cgroup row and a PID namespace row share.
func writeStats(w io.Writer, st *Stats) {
	fmt.Fprintf(w, "    critical %s  on-cpu %s  run-queue %s (%d waits, max %s)\n",
		ms(st.CritNS), ms(st.OnCPU), ms(st.RunqNS), st.RunqWaits, ms(st.RunqMax))
	fmt.Fprintf(w, "    page faults %d (major %d) %s  syscalls %d %s (on-cpu %s)  block I/O %d req %s %s  DNS %d queries %s (max %s)\n",
		st.Faults, st.Major, ms(st.FaultNS), st.Syscalls, ms(st.SyscallNS), ms(st.SyscallCPU), st.BIOs, bytesStr(st.BIOBytes), ms(st.BIONS), st.DNSQueries, ms(st.DNSNS), ms(st.DNSMax))
}

// WriteText prints the human-readable report.
func (r *Report) WriteText(w io.Writer, o TextOptions) {
	if o.Top <= 0 {
		o.Top = 10
	}
	if o.Timeline <= 0 {
		o.Timeline = 40
	}
	status := "still running"
	if r.ExitCode != nil {
		status = fmt.Sprintf("exit %d", *r.ExitCode)
	}
	fmt.Fprintf(w, "sandbox-trace: %s  (%s, kernel %s/%s)\n", strings.Join(r.Command, " "), status, r.Kernel, r.Arch)
	fmt.Fprintf(w, "recorded by sandbox-trace %s   bpf sha256 %s", r.Build, r.BPFSHA256)
	if o.Build != "" && o.Build != r.Build {
		fmt.Fprintf(w, "   analyzed by sandbox-trace %s", o.Build)
	}
	fmt.Fprintln(w)
	if r.Events == 0 && len(r.Attached) == 0 {
		fmt.Fprintf(w, "wall %s   (not traced)\n", ms(r.WallNS))
		return
	}
	fmt.Fprintf(w, "wall %s   explained %.1f%%   specific %.1f%%", ms(r.WallNS), r.Explained, r.Specific)
	if r.ReadyNS > 0 {
		fmt.Fprintf(w, "   first exec in new pidns +%s", ms(r.ReadyNS))
	}
	fmt.Fprintf(w, "   events %d   lost %d   skipped %d   map full: tracked %d, bio_inflight %d, cgroups_seen %d\n", r.Events, r.Lost, r.Skipped, r.TrackedFull, r.BIOFull, r.CgroupsFull)
	for _, k := range slices.Sorted(maps.Keys(r.Missing)) {
		fmt.Fprintf(w, "warning: %s hooks not attached (%s); that time shows up elsewhere\n", k, r.Missing[k])
	}
	if r.IRQCheckOff != "" {
		fmt.Fprintf(w, "warning: irq-context check off (%s); a wakeup from an interrupt names the interrupted task as the waker\n", r.IRQCheckOff)
	}
	switch {
	case r.Lost > 0 && r.LostThreads > 0:
		fmt.Fprintf(w, "warning: %d events lost (%d threads); the time they would explain shows as unknown\n", r.Lost, r.LostThreads)
	case r.Lost > 0:
		fmt.Fprintf(w, "warning: %d events lost; the capture does not say on which threads: lost context switches show as unknown, other lost records can leave a wrong cause\n", r.Lost)
	}
	if r.TrackedFull > 0 {
		fmt.Fprintf(w, "warning: tracked map full %d times; those tasks and all they forked were not traced, even if explained is 100%%\n", r.TrackedFull)
	}
	if r.BIOFull > 0 {
		fmt.Fprintf(w, "warning: bio_inflight map full %d times; those block requests were not recorded, so their waits show as blocked\n", r.BIOFull)
	}
	if r.CgroupsFull > 0 {
		fmt.Fprintf(w, "warning: cgroups_seen map full %d times; those cgroups were not sampled, and have a name only if they still existed at the end\n", r.CgroupsFull)
	}
	if r.Skipped > 0 {
		fmt.Fprintf(w, "warning: %d records could not be decoded and were skipped; the BPF program and the decoder are out of sync\n", r.Skipped)
	}
	if len(r.Alive) > 0 {
		var ps []string
		for _, p := range r.Alive {
			ps = append(ps, fmt.Sprintf("%d %s", p.PID, p.Comm))
		}
		who := fmt.Sprintf("%d processes besides the command were", len(r.Alive))
		if len(r.Alive) == 1 {
			who = "1 process besides the command was"
		}
		fmt.Fprintf(w, "warning: %s still running at the end: %s\n", who, strings.Join(ps, ", "))
	}

	fmt.Fprintf(w, "\nwhere the wall time went (critical path; sums to wall)\n")
	table(w, r.ByKind, o.Top)
	if r.ReadyNS > 0 {
		fmt.Fprintf(w, "\nwhere the time to the first exec in new pidns went (critical path; sums to +%s)\n", ms(r.ReadyNS))
		table(w, r.ReadyByKind, o.Top)
	}
	fmt.Fprintf(w, "\ntop items on the critical path\n")
	table(w, r.ByDetail, o.Top)
	fmt.Fprintf(w, "\ncritical path by process (tgid, last name, last exec)\n")
	table(w, r.ByProcess, o.Top)

	fmt.Fprintf(w, "\nper cgroup (all threads, not only the critical path; bucket %s)\n", ms(r.BucketNS))
	for _, sb := range r.Sandboxes {
		tag := "sandbox"
		if sb.Launch {
			tag = "launch"
		}
		fmt.Fprintf(w, "  [%s] %s  pidns %v  procs %d threads %d  active +%s..+%s\n",
			tag, sb.Path, sb.PidNS, sb.Procs, sb.Threads, ms(sb.FirstNS), ms(sb.LastNS))
		writeStats(w, &sb.Stats)
		if sb.MemSamples > 0 {
			fmt.Fprintf(w, "    memory.current %s -> peak %s -> %s (%d samples)\n", bytesStr(sb.MemFirst), bytesStr(sb.MemPeak), bytesStr(sb.MemLast), sb.MemSamples)
		} else {
			fmt.Fprintf(w, "    memory.current not sampled (cgroup too short-lived or unnamed)\n")
		}
		if len(sb.TopSyscalls) > 0 {
			var parts []string
			for i, s := range sb.TopSyscalls {
				if i == 5 {
					break
				}
				parts = append(parts, fmt.Sprintf("%s %s (on-cpu %s) x%d", s.Name, ms(s.NS), ms(s.OnCPU), s.Count))
			}
			fmt.Fprintf(w, "    top syscalls: %s\n", strings.Join(parts, ", "))
		}
		cpu := make([]uint64, len(sb.Buckets))
		mem := make([]uint64, len(sb.Buckets))
		for i, b := range sb.Buckets {
			cpu[i], mem[i] = b.OnCPU, b.MemPeak
		}
		fmt.Fprintf(w, "    cpu |%s|  (@ = 1 CPU busy)\n", spark(cpu, r.BucketNS))
		if sb.MemPeak > 0 {
			fmt.Fprintf(w, "    mem |%s|  (@ = %s)\n", spark(mem, sb.MemPeak), bytesStr(sb.MemPeak))
		}
	}

	fmt.Fprintf(w, "\nper PID namespace (all threads, in any cgroup; memory and timelines are per cgroup only)\n")
	for _, p := range r.PidNamespaces {
		fmt.Fprintf(w, "  pidns %d  procs %d threads %d\n", p.Inode, p.Procs, p.Threads)
		writeStats(w, &p.Stats)
	}

	fmt.Fprintf(w, "\ntimeline\n")
	for i, mk := range r.Timeline {
		if i == o.Timeline {
			fmt.Fprintf(w, "  ... %d more (see --json)\n", len(r.Timeline)-i)
			break
		}
		fmt.Fprintf(w, "  +%9.3f ms  %-26s %-16s tid %-7d pidns %d  %s\n",
			float64(mk.NS)/1e6, mk.What, mk.Comm, mk.Tid, mk.PidNS, mk.Detail)
	}
}
