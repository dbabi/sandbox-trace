# Decisions

Each entry gives the decision, then why. Newest last. Measured claims point
to files under `results/`.

1. **VM: Lima `vmType: vz`, Ubuntu 26.04 LTS arm64, 4 vCPU / 6 GiB / 20 GiB.**
   Kernel 7.0 has BTF and every hook used here (`block_io_start/done`,
   arm64 BPF trampolines). The size is the project's limit on the shared Mac (AGENTS.md). SSH is pinned to
   127.0.0.1:18140 (inside the allowed 18140–18149 range, so never 2222).
   All guest port forwarding is off.
2. **gVisor comes from its signed apt repo.** The "latest" direct-download
   URL returns 404 from this network.
3. **Follow the process tree (fork-following from a shim), not a cgroup.**
   A container start spans the runtime's host-side processes and the
   container's cgroup, and runtimes move tasks between cgroups mid-start.
   The tree captures both for daemonless runtimes (runc, crun, runsc,
   podman+conmon). Daemon-based starts (dockerd/containerd) are a known gap;
   a `-cgroup` mode would cover them.
4. **The shim does a ready/release handshake and runs in its own launch
   cgroup (`CLONE_INTO_CGROUP`).** Tracking starts before the command can
   fork. The shim's Go start-up stays outside the window: it went from
   66.9 ms on the critical path to 0.9 ms. The launch cgroup separates the
   runtime's host side from this tool and the caller's session.
5. **The kernel side only filters and timestamps; all attribution is in
   Go.** The aggregation logic is unit-tested (synthetic schedules, a
   randomized partition property test, a real recorded capture), and
   captures can be re-analyzed offline on Linux or macOS (CI checks both).
6. **Critical path by following wakers, not per-thread sums.** The bpftrace
   prototype showed per-thread sums overlap: runc off-CPU 323 ms inside a
   ~40 ms start ([results/proto/coldstart-runc.txt](results/proto/coldstart-runc.txt)).
   A wakeup-chain walk partitions the wall time exactly, so every
   percentage is a share of real elapsed time. Data gaps show up as
   `unknown` instead of vanishing.
7. **`sched_waking` (not `sched_wakeup`) for waker identity, plus an
   irq-context check via `preempt_count`.** `sched_wakeup` can run later
   on the target CPU from an IPI, where "current" is unrelated. On arm64
   the count is in the task's `thread_info`. On x86 it is a per-CPU
   variable, `pcpu_hot.preempt_count` on 6.2 to 6.14 and
   `__preempt_count` before and after. The program reads it at the
   variable's address plus `__per_cpu_offset[cpu]`. The loader reads
   both addresses from `/proc/kallsyms` and passes them in as constants.
   Where kallsyms shows none (`kptr_restrict`, no `CAP_SYSLOG`), the
   check is off and the report warns. They are not `__ksym` externs:
   cilium/ebpf v0.22.0 loads only untyped ones, so `bpf_this_cpu_ptr` is
   not an option, and it fails the whole load when kallsyms hides an
   address, even a weak extern's. The x86 check has not run on an x86
   kernel yet.
8. **Wake the ring-buffer reader once 256 KiB are pending (`BPF_RB_NO_WAKEUP`
   otherwise), and drain with `Flush` at the end.** Waking on every record
   cost x2.75 on runc against x1.12 batched
   ([results/wakeup/](results/wakeup/)). The old behaviour is kept as
   `-wakeup-bytes 0` so the result can be reproduced.
9. **One fixed 64-byte record (exec: 192 bytes with the filename).** One
   decoder, one test. At ~10k events per start the size does not matter.
10. **DNS = UDP to a configurable port; "outstanding" is per process.** No
    uprobes into each container's libc. Go's resolver sends on one thread
    and waits in `epoll_pwait` on another; per-thread tracking mislabelled
    the 50 ms wait, per-process got it right
    ([results/validation/](results/validation/)).
11. **Block I/O: `block_io_start/done` keyed by request; the issuer is the
    task current at start.** Readahead and writeback by kworkers are not
    attributed to the waiter (documented limitation).
12. **Memory: poll `memory.current` every 5 ms, not `rss_stat` events.**
    It is the density-relevant number (it includes page cache and kernel
    memory), simpler, and costs nothing measurable (the `+nomem` rows in
    [results/overhead/](results/overhead/)). The kernel side reports each
    cgroup the first time a tracked task runs in it, through a small ring
    buffer that always wakes its reader. The collector names that cgroup
    from its file handle (`open_by_handle_at`; it walks cgroupfs only when
    no handle opens, without `CAP_DAC_READ_SEARCH`), samples it at once,
    then on every tick. Lookups run beside the sampling loop,
    so a slow one does not delay the other samples. Why: in the crun
    starts in [results/runtimes/](results/runtimes/), the container cgroup
    is active for 1.4 to 2.3 ms, and a start's ~2,000 records stay under the
    256 KiB that wake the main reader (8). So that cgroup was never named
    or sampled. Only cgroups that hold a tracked task are named and
    sampled during the run.
13. **Captures are gzip JSON.** Diffable after `gzip -dc`, small enough to
    commit (one start is ~100 KB), and they make a real-trace regression
    test possible.
14. **Main measurements on a non-nested VM; nested virtualization only for
    gVisor's KVM platform.** With nested virt the guest kernel runs at EL2
    on the physical counter, and VZ traps each read: `bpf_ktime_get_ns`
    1.0–1.5 µs vs 20 ns. Booting with `kvm-arm.mode=nvhe` does not help.
    Evidence: [results/vm/](results/vm/). The VM switches with
    `limactl edit sandbox-trace --set '.nestedVirtualization = true|false'`.
15. **Overhead baseline is `run -notrace`: same launcher, same clock, no
    probes.** The first baseline timed the command from bash and
    flattered the tracer.
16. **Commit the compiled BPF objects and the generated syscall tables; do
    not commit `vmlinux.h`.** Builds then need no clang. `vmlinux.h` is
    4.4 MB and `make vmlinux` regenerates it from the running kernel.
17. **The BPF program is licensed "Dual BSD/GPL"; the repo is
    Apache-2.0.** The kernel requires a GPL-compatible license string for
    the tracing helpers.
18. **Dependencies: `github.com/cilium/ebpf` v0.22.0 (MIT) and
    `golang.org/x/sys`.** Nothing else in the binary, standard library
    otherwise. Fetched with `GOPROXY=direct`. go.mod also pins the lint
    tools staticcheck (`honnef.co/go/tools`) and govulncheck
    (`golang.org/x/vuln`). `tools/tools.go` imports them under the
    `tools` build tag, so they are direct requirements: Dependabot skips
    `// indirect` ones, and a go.mod `tool` line alone leaves them
    indirect.
19. **Validation uses `gnudd` for `O_DIRECT`.** Ubuntu 26.04's `/bin/dd` is
    uutils 0.10.0, whose `iflag=direct` fails with EINVAL.
20. **The DNS validation uses a loopback-only stub (`tools/dnsstub`, port
    18141).** It never touches a real resolver (AGENTS.md: probes touch only this machine); the tool
    refuses non-loopback addresses.
21. **`favordynmods` does not explain runc's expedited RCU waits.**
    With cgroup2 remounted with it, they kept their range, 0.2 to 2.0 ms
    per start (median 0.65 ms off, 0.46 ms on, 15 interleaved starts
    each). A bpftrace stack probe found their
    source: `synchronize_rcu_expedited` in `namespace_unlock`, reached from
    `umount` and closes of detached mount trees
    ([results/rcu/](results/rcu/), [results/favordynmods/](results/favordynmods/)).
    The first pass did not test the option: its remount to off left it on,
    so only its first "off" start ran with it off
    ([remount.txt](results/favordynmods/remount.txt)). No start of the
    second pass had runc's `write` wait for `rcu_preempt`, so whether the
    option removes that wait is still open.
22. **No Perfetto/Chrome export in v0.** It was planned as later work.
    The JSON report already holds every critical-path segment, so the
    export is a formatter.
23. **Commit identity: `Ammar Al-Dbabi <aldbabi.ammar@gmail.com>`, set
    repo-local, for author and committer.** This is the owner's rule; no
    other identity is allowed. The first commits had picked up another address
    from the global git config, then the GitHub noreply address. Both were
    rewritten (`git rebase -r --root --exec 'git commit --amend ...'`, same
    trees, local backup branch `backup/pre-email-rewrite-main`). No file or
    capture contains another identity (scanned, including inside the
    `.gz` captures).
24. **The GitHub setup mirrors dbabi/agentbox, with one change.** Same
    pieces: `area/`, `type/` and `priority/` labels, numbered milestones with
    gate text, issue forms, a PR template, Dependabot, CI with pinned
    actions and a `test` aggregate check, CodeQL, private vulnerability
    reporting and a project board. The change: changes land as fast-forward
    pushes of locally made commits, not through GitHub's merge, squash or
    rebase button. Those buttons make new commits under the account's
    GitHub identity, which rule 23 forbids. So the `main` ruleset blocks
    deletion and force-pushes but does not require a pull-request merge
    (see AGENTS.md).
25. **The mascot is Whit, a scops owl with a gold stopwatch, drawn like
    Snib.** Whit uses the same grid format, renderer and craft rules as
    agentbox's Snib, and shares Snib's Ink, gold and blush. Its body is
    teal, not purple. A panel chose it: five first concepts, then three
    judges (pixel craft, story, family fit), then refinement of the winner
    and two critic rounds. Whit and Keek (a diving bell) tied at 22 of 30.
    The craft judge picked Whit; the story and family judges picked Keek.
    The tie went to Whit, and the refinement and critic rounds that
    followed were all on Whit. All five concepts are kept in
    `mascot/concepts/`. CI rebuilds the kit and fails if anything changes.
26. **Perfetto export (`-perfetto`): Chrome trace JSON written from the
    analysis model, one track per thread plus one for the critical path.**
    Entry 22 planned a formatter over the JSON report, but the report has
    no thread states. So `WritePerfetto` in `internal/analyze` reads the
    thread histories that `Analyze` keeps, and `-json` does not change.
    Times are µs with three decimals, counted from the release: 28% to 71%
    of the critical-path segments in `results/validation/*.json` are
    shorter than 1 µs, and Perfetto's JSON importer rounds fractional µs to
    the nearest ns. Every slice is clipped to the run window, because a
    root that was asleep when tracing started is Blocked from timestamp 0
    (74,774.6 s before the run in `results/runtimes/runc-10.json.gz`).
    Records carry no CPU number, so there are thread tracks but no CPU
    tracks. The critical path is a made-up process with pid 4194304 (2^22,
    above any Linux pid), sorted first.
