<p align="center"><img src="mascot/banner.png" alt="sandbox-trace banner with Whit, the pixel-art scops owl mascot, holding a gold stopwatch" width="640"></p>

<p align="center">
  <a href="https://github.com/dbabi/sandbox-trace/actions/workflows/ci.yml"><img src="https://github.com/dbabi/sandbox-trace/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/dbabi/sandbox-trace/security/code-scanning"><img src="https://github.com/dbabi/sandbox-trace/actions/workflows/github-code-scanning/codeql/badge.svg" alt="CodeQL"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/dbabi/sandbox-trace" alt="License: Apache-2.0"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/dbabi/sandbox-trace" alt="Go version"></a>
  <a href="STATUS.md"><img src="https://img.shields.io/badge/status-early%20alpha-orange" alt="Status: early alpha"></a>
</p>

# sandbox-trace

`sandbox-trace run -- <container start command>` traces the command and every
process it forks with eBPF. It then splits the command's wall time into what
the kernel was doing, so the parts add up to the whole wall time. The parts
are CPU in user space, CPU in each syscall, page faults, run-queue wait,
block I/O wait and DNS wait. It also reports resource use per cgroup and per
PID namespace, and a CPU and memory timeline per cgroup.

```
$ sudo sandbox-trace run -- runc run sandbox-trace-t10
sandbox-trace: runc run sandbox-trace-t10  (exit 0, kernel 7.0.0-38-generic/arm64)
recorded by sandbox-trace v0.0.0-20261201001109-7e0bc9d5121c   bpf sha256 abc3034e922747d9af89dbc79da0014bfdb86ecd48e3d2f3c0ce9a490880c754
wall 17.01 ms   explained 100.0%   specific 61.0%   first exec in new pidns +16.24 ms   events 9513   lost 0   skipped 0   map full: tracked 0, bio_inflight 0, cgroups_seen 0

where the wall time went (critical path; sums to wall)
  blocked                                             6.63 ms   39.0%  ########
  cpu: user                                           4.04 ms   23.8%  #####
  cpu: syscall                                        3.90 ms   22.9%  #####
  run-queue wait                                      1.22 ms    7.2%  #
  page fault                                          1.07 ms    6.3%  #
  sandbox-trace                                       0.15 ms    0.9%

critical path by process (tgid, last name, last exec)
  50902 runc (/usr/sbin/runc)                        11.66 ms   68.5%  ##############
  50924 true (/bin/true)                              4.51 ms   26.5%  #####
  ...
per cgroup (all threads, not only the critical path; bucket 0.43 ms)
  [sandbox] /sandbox-trace-t10  pidns [4026531836 4026532365]  procs 3 threads 8  active +9.97 ms..+16.45 ms
    critical 5.11 ms  on-cpu 5.56 ms  run-queue 2.37 ms (122 waits, max 0.64 ms)
    page faults 872 (major 0) 0.76 ms  syscalls 1794 28.35 ms (on-cpu 2.60 ms)  block I/O 0 req ...
    memory.current 256.0 KiB -> peak 12.9 MiB -> 12.9 MiB (3 samples)
    cpu |                       +@@@%@@@@-.:+@#* |  (@ = 1 CPU busy)
```

Full report: [results/runtimes/runc-10.txt](results/runtimes/runc-10.txt).
`sandbox-trace analyze results/runtimes/runc-10.json.gz` prints it again
from the run's capture. Every number in this README comes from a file
under [results/](results/), together with the command that produced it.

## Results

Cold start of an Alpine `/bin/true` container, 15 interleaved runs per
runtime, Lima VM (Apple M5 Pro, `vmType: vz`, 4 vCPU, Ubuntu 26.04, kernel
7.0.0). Source: [results/runtimes/SUMMARY.txt](results/runtimes/SUMMARY.txt).

| runtime | untraced (median) | traced (median) | explained (min of 15) | first exec in new pidns |
|---|---|---|---|---|
| runc 1.4.0 | 16.2 ms | 17.0 ms | 100.0% | +16.2 ms |
| crun 1.21 | 3.8 ms | 3.8 ms | 100.0% | +3.3 ms |
| gVisor runsc (systrap) | 18.2 ms | 22.7 ms | 100.0% | +3.2 ms |
| gVisor runsc (KVM platform, nested virt) | 156.1 ms | 271.6 ms | 100.0% | +16.9 ms |

The last row ran in a separate pass of 8 runs with nested virtualization
on (KVM needs it; its summary says `/dev/kvm present`), which makes the
guest's clock reads slow (see below). The host was busier during that
pass (load 57 to 60, against 23 to 43 for the rows above), and run-queue
wait is 23 to 42% of each runtime's traced wall time there (medians).
Source:
[results/runtimes-nested/SUMMARY.txt](results/runtimes-nested/SUMMARY.txt).

Findings from these traces:

- **runc** spends 68% of its critical path in the parent `runc` process and
  27% in the container process (`runc:[2:INIT]`, which execs `/bin/true`)
  ([runc-10](results/runtimes/runc-10.txt)). In every start of this pass,
  runc blocks in `write` until `rcu_preempt`, the RCU grace-period thread,
  wakes it: 2.1 to 7.8 ms per start, median 5.5 ms
  ([results/rcu/runc-write-waits.txt](results/rcu/runc-write-waits.txt)).
  Its other blocked waits include expedited RCU grace periods from
  mount-namespace teardown. A bpftrace stack probe found them
  in `synchronize_rcu_expedited` called from `namespace_unlock`, reached
  from `umount` and from `close()` of detached mount trees
  (`dissolve_on_fput`). A later pass started runc 15 times with cgroup2's
  `favordynmods` option off and 15 times with it on, interleaved. These
  waits took 0.2 to 2.0 ms per start both ways, median 0.65 ms off and
  0.46 ms on. No start of that pass had the `write` wait, off or on, so
  it does not show whether the option removes that wait. Sources:
  [results/rcu/](results/rcu/), [results/favordynmods/SUMMARY.txt](results/favordynmods/SUMMARY.txt),
  [rcu-rows.txt](results/favordynmods/rcu-rows.txt).
- **crun** is 4x faster than runc (3.8 against 16.2 ms untraced). 60% of
  its traced wall time is CPU inside syscalls, and 2.2% is blocked
  (medians). When the traced command's stdout and stderr are a file on
  the host-shared mount, as the scripts once did, crun blocks in `fchown`
  until a kworker wakes it: in 15 of 15 traced starts, against 0 of 15
  with the file on the VM's disk (15 interleaved pairs, median wall 34.2
  against 18.2 ms at a host load of 354 to 406;
  [results/stdio/SUMMARY.txt](results/stdio/SUMMARY.txt)).
- **gVisor**: 61% of the critical path is in one `gvisor_sentry` process
  ([runsc-systrap-7](results/runtimes/runsc-systrap-7.txt)) and 27% (median)
  is run-queue wait: the Sentry's Go threads wait for a CPU. With the KVM
  platform (nested pass), 5.9 to 26.3% of the traced wall time is on CPU
  inside `ioctl` (`KVM_RUN`, i.e. guest code). In every start, with
  stdout and stderr on the VM's disk, `ioctl` also blocks until a kworker
  wakes it (0.3 to 156.0 ms), and `membarrier` waits 0.8 to 10.4 ms until
  `rcu_preempt` wakes it ([kvm-rows.txt](results/runtimes-nested/kvm-rows.txt)).
- **Run-queue wait on an overloaded host.** This Mac ran other jobs during
  the tests (host load average 33 to 80 on 18 cores in spot checks of the
  first runs, 23 to 43 around the second runtimes pass, 354 to 406 around
  the stdio test, 57 to 60 around the nested pass,
  [results/vm/host-load.txt](results/vm/host-load.txt)). When a task wakes
  on an idle vCPU, that vCPU's host thread has to be scheduled first. The
  guest sees this delay as run-queue wait, so it grows with host load.

## How it works

1. **Launch.** The command starts through a small shim in its own cgroup
   (`/sys/fs/cgroup/sandbox-trace-<pid>`, or `sandbox-trace-<pid>-2`, `-3`,
   ... if an earlier run left one behind; via `CLONE_INTO_CGROUP`). The shim
   waits on a pipe. Its PID goes into a BPF map, then the shim is released
   and execs the command. Each fork of a tracked task adds the child to the
   map. This follows daemonless runtimes (runc, crun, runsc, podman with
   conmon) through every re-exec, and into the container's cgroup and PID
   namespace.
2. **Kernel side** ([internal/probe/bpf/trace.bpf.c](internal/probe/bpf/trace.bpf.c)).
   CO-RE program, `tp_btf` and `fentry`/`fexit` only:
   - `sched_switch`, `sched_waking`, `sched_wakeup_new`,
     `sched_process_fork/exec/exit`
   - `sys_enter/exit`
   - `handle_mm_fault`
   - `block_io_start/done`
   - `udp(v6)_sendmsg/recvmsg` (DNS = a configurable port)

   Each event is a 64-byte ring-buffer record, kept only for tracked tasks.
   The kernel side only filters and timestamps; all logic is in Go.
3. **Thread states.** User space replays events into a timeline per thread:
   running, runnable or blocked. Each blocked stretch records its waker. A
   waker in irq context counts as `irq`, not as whatever task the irq
   interrupted.
4. **Critical path.** Starting from the root process, the walk goes back
   through `[start, end)` like this:
   - Running time is split into user, syscall `<name>` and page fault.
   - Runnable time is run-queue wait.
   - A blocked stretch is explained by **the thread that woke it**,
     recursively: if `runc` waits in `wait4` for its child, the time is
     whatever the child was doing.
   - Time before a thread existed is explained by its parent, up to the
     fork.
   - A wait that an untracked task ended (irq, kworker, RCU kthread) gets
     a label: DNS wait if a query of the process was outstanding when it
     started, block I/O if the thread's own request was in flight, page
     fault if it slept in a fault, otherwise the syscall it slept in. If a
     query of the process is outstanding when the wait ends, the wait is
     DNS wait from that query on.

   The segments tile the wall time exactly. A randomized test checks this
   on 300 synthetic schedules.

   A second walk covers the time to the sandbox's first program: from the
   release to the first exec in a new PID namespace. It starts at the
   thread that exec'd, follows the same rules, and tiles that time. The
   report prints it as its own by-kind table, in percent of that time, so
   the program's run and the runtime's teardown are not mixed into it.
5. **Per-cgroup stats** sum over all threads, not just the critical path:
   - on-CPU time, run-queue time (total and max)
   - faults (and major faults), syscalls by name. Syscall time runs from
     entry to exit, so it includes waits; the report also shows its
     on-CPU part.
   - block requests and bytes, DNS queries and latency
   - `memory.current`, sampled every 5 ms, plus 40-bucket CPU and memory
     timelines

   PID namespaces come from the task struct (`task_active_pid_ns`). Each
   PID namespace also gets a row with the same sums over its threads, in
   whatever cgroup they ran, but no top syscalls. `memory.current` and the
   timelines stay per cgroup only: a memory sample has only a cgroup.

`-record file` saves the raw events. `sandbox-trace analyze file`
re-analyzes them on Linux or macOS, the OSes CI checks (`-json` writes the
full report, including every critical-path segment). `sandbox-trace redact
in out` copies a capture with every argument of the command after argv[0]
replaced by `<redacted>`.

## What "explained" means, and how it was checked

`explained` is the share of wall time (from releasing the command to
`wait()` returning, or to the `-duration` stop if that came first) that
the critical path assigned to a named cause.
Anything without data counts as `unknown`: gaps from missed events, an
inconsistent state (this is how a lost context switch shows), and time
whose cause a lost record would have given: the wait a lost wakeup ended,
waits ended by a task whose fork record was lost, and a thread's (for DNS,
its process's) time around its lost syscall, fault, block I/O or DNS
records. This needs the capture to say which thread lost each record
(`lost_records`). The probe does not record that yet, so other lost
records can still leave a wrong cause; the report warns when records were
lost. Since the path tiles the wall time, 100% only says no gap was seen.
A full BPF map loses data without a gap: a non-zero `map full` count in
the report's first lines means data is missing even at `explained 100.0%`.
`tracked` counts tasks that were not traced (nor anything they forked),
`bio_inflight` block requests that got no record, `cgroups_seen` cgroups
that were not sampled.

`specific` is the share of wall time in every kind except `unknown` and
`blocked`. A `blocked` wait was ended by something the walk cannot follow
(an irq, or a task outside the traced tree), and it matched no other
label. The report names only the syscall it slept in and the waker, not
what the waker was doing. A low `specific` share is not always wrong.
A timer irq ends `sleep 0.2`, so 98.4% of its wall time is `blocked`,
almost all of it `blocked: clock_nanosleep (woken by irq)`
([results/validation/sleep.txt](results/validation/sleep.txt)). That
is the right answer, but its `specific` share is low.

Whether the causes are *right* is what the ground-truth workloads check
([scripts/validate.sh](scripts/validate.sh),
[results/validation/SUMMARY.txt](results/validation/SUMMARY.txt)).
SUMMARY.txt gives each case's pass rule. Seven of the eight cases pass:

| workload | expected | sandbox-trace's top item |
|---|---|---|
| `sleep 0.2` | 200 ms sleeping | `blocked: clock_nanosleep (woken by irq)` 200.2 ms |
| `sleep 0.2` next to a busy loop on the same CPU | 200 ms sleeping, woken by the timer irq, not by the loop | `blocked: clock_nanosleep (woken by irq)` 200.1 ms |
| shell busy loop | all user CPU | `cpu: user` 256.3 of 257.6 ms |
| 4 busy loops on 1 CPU | ~75% waiting for the CPU | `run-queue wait` 262.4 of 350.7 ms (75%) |
| `O_DIRECT` 4 KiB reads | waiting on the disk | `block I/O wait: read (woken by irq)` 145.7 of 271.3 ms (54%) |
| buffered cold 64 MiB read | mostly CPU: readahead overlaps the I/O. Rule: `cpu: syscall: read` within 15 points of the untraced sys share, here 65 to 95% ([buffered-read-time.txt](results/validation/buffered-read-time.txt)) | `cpu: syscall: read` 8.8 of 19.8 ms (44.6%), `block I/O wait: read (woken by irq)` 4.1 ms. **Fails its rule.** |
| cold exec of a large binary | faults reading from disk | `page fault: on-cpu` 33.5 ms, `page fault: blocked on I/O` 18.9 ms |
| DNS query to a loopback stub that answers after 50 ms | 50 ms DNS wait | `DNS wait: epoll_pwait (woken by irq)` 50.5 ms |

The DNS case is a Go client: it sends the query on one thread and waits in
`epoll_pwait` on another, so "DNS outstanding" is tracked per process, not
per thread.

The buffered read's rule cannot pass on this VM. The untraced sys time
includes dd's start-up (exec and page faults), but `cpu: syscall: read`
does not, and tracing makes the wall longer. Without its 4.1 ms of block
I/O wait, the read would still be only 56% of the wall.

## Overhead

The baseline (`run -notrace`) uses the same launcher and the same
release-to-`wait()` timer, with no probes. Medians of interleaved runs:
[results/overhead/](results/overhead/).

| workload | untraced | all hooks | ratio |
|---|---|---|---|
| runc cold start (15 runs) | 23.9 ms | 26.5 ms | x1.11 |
| cold exec of `bpftrace --version` (9 runs) | 83.4 ms | 80.4 ms | x0.96 (noise) |
| 400k-syscall `dd bs=1` (worst case, 7 runs) | 87.4 ms | 300.3 ms | x3.44 |

The cost is about 0.5 µs per traced syscall. For syscall-heavy workloads,
drop the syscall group (`-hooks sched,faults,block,dns`): only the
sched-only row stays near x1 (x0.96) in the worst case. Two bugs were fixed while
measuring this:

- Every ring-buffer submit used to wake the reader, which sent an IPI per
  event. Now the reader wakes only once 256 KiB are pending. The old
  behaviour is still there as `-wakeup-bytes 0`:
  - runc: x2.75 (70.5 vs 25.7 ms) against x1.12 with batching
  - cold exec: x1.71 against x1.08

  Sources: [results/wakeup/](results/wakeup/).
- The first runs measured "untraced" from bash, which flattered the tracer.
  Both sides now use the same launcher.

**Nested virtualization makes kernel clock reads slow.** With Lima's
`nestedVirtualization: true`, the guest kernel boots at EL2 and uses the
physical counter. VZ traps every read of it:

- `bpf_ktime_get_ns` costs 1,087 to 1,506 ns, against 19 to 21 ns without
  nested virt
- other helpers are slower too (`bpf_get_current_pid_tgid`: 11–17 ns vs
  1 ns)
- user-space `clock_gettime` (vDSO, virtual counter) costs ~42 ns either
  way

Booting with `kvm-arm.mode=nvhe` gives nVHE KVM but does not help: the
kernel still picks the physical timer, and `ktime` stays at 1,017 to
1,891 ns. Sources: [results/vm/](results/vm/). So the main results
come from a non-nested VM, and only the gVisor KVM runs use nested virt.
Their overhead is x1.3 to x1.7.

## Kernel requirements

These minimums come from upstream kernel history, and three arm64 kernels
were tested (7.0, 6.8 and 6.1, below).
`sudo sandbox-trace check` tests a machine the way `run` works: it creates
and removes a cgroup, loads the BPF program and attaches every hook group,
then prints one line per requirement with OK or the reason.

- Linux with BTF (`CONFIG_DEBUG_INFO_BTF=y`, `/sys/kernel/btf/vmlinux`) and
  the BPF JIT.
- `tp_btf` and `fentry`/`fexit`:
  - x86-64 needs 5.5+
  - arm64 needs 6.0+ (BPF trampolines). But on the tested 6.1 kernel,
    `fentry`/`fexit` programs do not attach ("create raw tracepoint: not
    supported"), so the faults and dns hooks are missing there. Its config
    has no `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`. 6.8's has it, and
    they attach there.
- The 5.18+ `sched_switch` signature (with `prev_state`), and the BPF ring
  buffer (5.8+).
- Optional hooks, reported as missing when absent:
  - `block_io_start`/`block_io_done` need 6.5+
  - `handle_mm_fault` (faults) must be traceable (fentry/fexit)
  - `udp_sendmsg`/`udp_recvmsg` must be traceable (fentry)
- cgroup v2 mounted at `/sys/fs/cgroup`, with the memory controller for
  `memory.current`. `CLONE_INTO_CGROUP` needs 5.7+.
- Root, or `CAP_DAC_OVERRIDE` with either `CAP_BPF` + `CAP_PERFMON` or
  `CAP_SYS_ADMIN`. As a normal user on the 7.0 arm64 VM, `check` passes
  and `run -- /bin/true` traces with either set. With `CAP_BPF` but not
  `CAP_PERFMON`, the programs do not load. With `CAP_PERFMON` but not
  `CAP_BPF`, the memlock step fails
  ([results/check/caps-7.0-arm64.txt](results/check/caps-7.0-arm64.txt)).
  Without `CAP_DAC_OVERRIDE`, `run` cannot create the launch cgroup in the
  root-owned `/sys/fs/cgroup`
  ([results/check/kernel-7.0-arm64.txt](results/check/kernel-7.0-arm64.txt)).
- On x86-64, the check for wakeups from irq context reads kernel addresses
  from `/proc/kallsyms`. That needs `CAP_SYSLOG` (root has it),
  `kernel.kptr_restrict` 0 or 1, and `CONFIG_KALLSYMS_ALL=y`. Without them
  the check is off, and the report warns.
- Tested, all arm64:
  - Ubuntu 26.04, kernel 7.0.0-38-generic: every hook attaches
    ([results/check/kernel-7.0-arm64.txt](results/check/kernel-7.0-arm64.txt)).
  - Ubuntu 24.04, kernel 6.8.0-147-generic: every hook attaches, and the
    root tests pass. Its `udp_recvmsg` takes 5 arguments (7.0's takes 4)
    ([results/kernels/6.8-arm64.txt](results/kernels/6.8-arm64.txt)).
  - Debian 12, kernel 6.1.0-54-cloud-arm64: only the sched and syscalls
    hooks attach. `run -- /bin/true` exits 0 and warns that the block,
    dns and faults hooks are not attached. Two root tests fail:
    TestLoadMissingTarget wants the faults and dns hooks attached, and
    TestDNSQueryAndResponse needs the dns hooks
    ([results/kernels/6.1-arm64.txt](results/kernels/6.1-arm64.txt)).
- The x86-64 object is built but untested. That includes its check for
  wakeups from irq context, which reads the per-CPU preempt count
  (`in_irq_ctx` in the BPF code).

So: arm64 6.5+ or x86-64 6.5+ for every hook; 5.18 (x86-64) without block
I/O. On arm64 6.1, only the sched and syscalls hooks attach.

## Build and run

On the Mac, the Lima VM is described in [vm/sandbox-trace.yaml](vm/sandbox-trace.yaml)
(SSH on 127.0.0.1:18140, no port forwards:
[results/vm/port-forwards.txt](results/vm/port-forwards.txt)):

```
limactl create --name=sandbox-trace vm/sandbox-trace.yaml && limactl start sandbox-trace
limactl shell sandbox-trace
cd ~/workplace/sandbox-trace          # mounted from the host
./scripts/vm-provision.sh             # runc, crun, runsc, bpftrace, clang, go
make all                              # gofmt, mod tidy, vet, staticcheck,
                                      # shellcheck, govulncheck, test -race, build
make integration                      # root-only end-to-end tests
sudo ./scripts/mk-bundle.sh /var/lib/sandbox-trace/bundles/true /bin/true
cd /var/lib/sandbox-trace/bundles/true
sudo ~/workplace/sandbox-trace/bin/sandbox-trace run -- runc run demo
```

`make build` (part of `make all`) builds `bin/sandbox-trace` and
`bin/dnsstub`, the loopback DNS stub that `scripts/validate.sh` needs.

The BPF objects are committed. `make generate` rebuilds them, which needs
clang, bpftool and a BTF kernel.

Flags:

- `-json file`, `-perfetto file`, `-record file`
- `-hooks sched,syscalls,faults,block,dns`
- `-dns-port 53`
- `-mem-interval 5ms` (negative turns it off)
- `-duration 10s` (stop tracing after this long even if the command still
  runs; the command is not killed. 0, the default: when it exits)
- `-kill-leftovers` (at the end, kill every process still in the launch
  cgroup and remove it)
- `-redact` (keep only argv[0] of the command in the capture and the
  reports; every later argument becomes `<redacted>`)
- `-notrace`, `-wakeup-bytes 262144`
- `-top`, `-timeline`

`run` writes the text report to stdout, and the traced command's stdout
and stderr to stderr. So `run -- cmd > report.txt` saves only the report,
and `run -- cmd | grep x` filters the report, not the command's output.

`run` exits with:

- the command's exit code, or 128 + the signal number if a signal killed
  it (137 for SIGKILL), after it has written the report and the files
- 0 if `-duration` stopped tracing while the command still ran
- 125 if sandbox-trace itself failed, for example on `-dns-port 0`, a
  probe that does not load, or an output file it cannot write
- 2 if a flag does not parse (`-h` exits 0)

Experiments:

- `scripts/validate.sh`: ground truth
- `scripts/runtimes.sh`: runtime comparison
- `scripts/overhead.sh`: hook ablation
- `scripts/wakeup.sh`: reader wakeups
- `scripts/favordynmods.sh`: cgroup option A/B
- `scripts/stdio.sh`: the traced command's stdout and stderr on the
  host-shared mount or on the VM's disk

The bpftrace prototypes are in [proto/](proto/).

## Closest projects, and how this differs

- **bcc / libbpf-tools** (`runqlat`, `offcputime`, `offwaketime`,
  `biolatency`, `syscount`, `gethostlatency`) and **bpftrace**. Each
  measures one dimension, as histograms or stacks, usually system-wide or
  per PID or cgroup. `offwaketime` shows waker stacks but does not walk the
  wakeup chain to split one command's wall time. sandbox-trace merges these
  signals into a single wall-time partition for one launched process tree.
  bpftrace was used here as the prototype ([proto/](proto/)).
- **Perfetto** (thread states, and critical path from wakeups in the UI)
  and **`perf sched timehist`**. They give the same thread-state model, but
  you record a system-wide ftrace or perf trace and analyze it by hand.
  They know nothing about containers or cgroups, and have no DNS or
  block-request attribution per waiter. `-perfetto file` writes
  sandbox-trace's thread states (one track per thread) and critical path
  (one more track) as Chrome trace JSON for ui.perfetto.dev, for example
  [results/perfetto/runc-10.json](results/perfetto/runc-10.json).
- **Inspektor Gadget** (container-aware eBPF gadgets: exec, DNS, top,
  profile). It is per-container observability for Kubernetes, with no
  start-up critical path and no "where did these 17 ms go".
- **Tracee / Tetragon / Falco**: security event tracing, not latency
  attribution.
- **Parca / Pixie**: continuous on-CPU profiling. It does not cover
  off-CPU time, which is most of a start.
- **systemd-analyze critical-chain**: a critical path, but only over
  systemd units.
- **gVisor `runsc trace` / runtime monitoring**: events inside the
  sandbox. sandbox-trace looks at the host side, so it compares runtimes on
  the same terms.

The difference: one command → one wall-time partition. It follows wakers
across processes, cgroups and PID namespaces. It is checked against
ground-truth workloads, and its overhead is measured.

## Limitations

- It follows the process tree. Work a daemon does for the command
  (dockerd → containerd → shim) is not on the tree. Run the runtime
  directly, or podman, which forks conmon. A `-cgroup` mode is planned.
- Block requests are attributed to the task that issued them. Writeback
  and readahead done by kworkers count as "blocked, woken by kworker", not
  as block I/O.
- DNS means UDP to one port (IPv4/IPv6). DNS over TCP, and gVisor netstack
  DNS (inside the Sentry), are not seen.
- The waker is the task that called `try_to_wake_up`. When that task only
  relays a lock or futex, the path follows the relay. This is the usual
  approximation of wakeup-based critical paths.
- On x86 the irq-context waker check is untested (see Kernel requirements).
- Tracing adds 0.5 µs per syscall. The report explains the traced wall
  time; the overhead tables show how far that is from the untraced one.

## Layout

```
cmd/sandbox-trace      CLI (run, analyze, redact, check)
internal/probe         BPF program (bpf/trace.bpf.c), generated loaders, attach/read
internal/collect       launcher (cgroup, shim handshake), event reader, memory sampler
internal/analyze       thread timelines, critical path, per-cgroup stats, text report
internal/event         record layout and decoder
internal/capture       recorded-run file format
internal/cgroups       cgroup id -> path, memory.current
internal/syscalls      syscall names (arm64, amd64), generated
tools/dnsstub          loopback-only stand-in DNS server/client for validation
proto/                 bpftrace prototypes
scripts/               VM provisioning, bundle, experiments
results/               measured outputs
```

<p align="center"><img src="mascot/sandbox-trace-mascot.png" alt="Whit, the sandbox-trace mascot: a teal scops owl with a gold stopwatch" width="128"></p>

The mascot is Whit, a scops owl who asks every sleeping task "who woke
you?". Style guide and sources: [mascot/README.md](mascot/README.md).

Contributing: every change starts with an issue; the flow is in
[AGENTS.md](AGENTS.md). Security reports: [SECURITY.md](SECURITY.md).

License: Apache-2.0 ([LICENSE](LICENSE)). The BPF program is dual
BSD-2-Clause/GPL-2.0, because the kernel requires a GPL-compatible license
for these helpers.
