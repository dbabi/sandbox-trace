<p align="center"><img src="mascot/banner.png" alt="sandbox-trace banner with Whit, the pixel-art scops owl mascot, holding a gold stopwatch" width="640"></p>

<p align="center">
  <a href="https://github.com/dbabi/sandbox-trace/actions/workflows/ci.yml"><img src="https://github.com/dbabi/sandbox-trace/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/dbabi/sandbox-trace/security/code-scanning"><img src="https://github.com/dbabi/sandbox-trace/actions/workflows/github-code-scanning/codeql/badge.svg" alt="CodeQL"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/dbabi/sandbox-trace" alt="License: Apache-2.0"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/dbabi/sandbox-trace" alt="Go version"></a>
  <a href="STATUS.md"><img src="https://img.shields.io/badge/status-early%20alpha-orange" alt="Status: early alpha"></a>
</p>

# sandbox-trace

> [!WARNING]
> **Early alpha. No release yet.** Every traced run under [results/](results/) ran in arm64 Lima VMs on one shared Apple Silicon Mac, or on GitHub-hosted CI runners. No trace has run on bare metal. sandbox-trace loads eBPF programs as root, so run it only on machines you own.

A tracer that explains where a container or sandbox start spends its wall time. Built: the tracer, the critical-path analyzer, per-cgroup stats, captures and the Perfetto export. Designed, not built: Docker and containerd support, bounded memory, stable formats and a signed release.

[Quickstart](#quickstart) · [Architecture][arch] · [Plan][plan] · [Security model](#security-model) · [Roadmap](#roadmap) · [Results](results/)

## What is sandbox-trace

`sandbox-trace run -- <container start command>` traces the command and every
process it forks with eBPF. It splits the command's wall time into parts
that add up to the whole: CPU in user space, CPU in each syscall, page
faults, run-queue wait, block I/O wait, DNS wait, other waits (`blocked`,
named by syscall and waker), the tool's own time (`sandbox-trace`) and time
with no data (`unknown`). It also sums CPU, faults, syscalls, block I/O and
DNS per cgroup and PID namespace, and samples each cgroup's `memory.current`.

Here are five of the eight design principles of
[ARCHITECTURE.md §0][arch-principles]. Four are built:

- **The parts add up to the wall time (built).** The critical path tiles the
  time from the release of the command to `wait()`, so each share is a share
  of real time. Time without data counts as `unknown`, except time hidden by
  a lost record or a full map (#21). TestRandomPartition checks the tiling
  on 300 random schedules ([analyze_test.go:1500-1502][tiling-test]), and
  `make all` runs it ([results/checks.txt](results/checks.txt)).
- **It says what it missed (built).** The report's first lines count lost
  records and full `tracked`, `bio_inflight` and `cgroups_seen` maps. A
  full `fault_start` map is not counted ([ARCHITECTURE.md §4][arch-probe]).
  The first lines warn about each count above 0, and about a missing hook
  group or an irq check that is off ([text.go:132-155][warnings]). results/
  shows the hook warning ([6.1-arm64.txt](results/kernels/6.1-arm64.txt)),
  and TestTrackedMapFull checks the map-full warning ([integration.txt](results/integration.txt)).
- **Every kind but one has a ground-truth case (built, arm64 only).** The
  `sandbox-trace` kind has none. A case is a workload, or for `unknown` a
  unit test. The suite ran once, in the arm64 VM: 7 of the 8 workloads
  passed, and the `cpu: syscall` case failed (#111)
  ([results/validation/SUMMARY.txt](results/validation/SUMMARY.txt)).
- **Overhead is measured against an untraced run (built).** `run -notrace`
  uses the same launcher and clock, with no probes
  ([results/overhead/](results/overhead/)).
- **Its memory and its input are bounded (designed).** An event budget will
  bound the tracer's memory, and `analyze` will limit its input (milestone 2).

A runc cold start in the arm64 VM: start 10 of [runtimes.sh](scripts/runtimes.sh),
run as root in `/var/lib/sandbox-trace/bundles/true`. In this excerpt, a
line of `...` marks a cut:

```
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
...
top items on the critical path
  blocked: write (woken by rcu_preempt)               6.44 ms   37.9%  ########
...
critical path by process (tgid, last name, last exec)
  50902 runc (/usr/sbin/runc)                        11.66 ms   68.5%  ##############
  50924 true (/bin/true)                              4.51 ms   26.5%  #####
...
```

Full report, with the stats per cgroup and per PID namespace:
[results/runtimes/runc-10.txt](results/runtimes/runc-10.txt). Every measured
number here comes from a file under [results/](results/). Many of those
files do not yet record their command, machine or commit (#24, #99, #110).

## Status

Status on 2026-12-01: v0 is done. Milestone 1, cold-start attribution,
closed on 2026-11-30. Wave 1 (PR #112) landed on `main` as `b27f815` on
2026-12-01 ([results/github-settings.txt](results/github-settings.txt)).
Milestone 2, install and first trace, is in progress. There is no release
and no tag. CI runs `check` and the root tests on GitHub's arm64 and x86-64
runners ([results/ci/46585890534/](results/ci/46585890534/)).

**Works today**, in an arm64 Lima VM on an Apple Silicon Mac unless a line
says otherwise:

- The Quickstart below up to step 3, with step 1 pinned to `b27f815` and
  `GOPROXY=direct`, on two fresh Ubuntu 26.04 arm64 VMs: 34.0 s and 114.2 s
  from its first command to the end of the trace
  ([results/quickstart/ubuntu-26.04-arm64.txt](results/quickstart/ubuntu-26.04-arm64.txt)).
- Cold starts of runc, crun and gVisor runsc. Each of 15 interleaved starts
  per runtime explained 100.0% of its wall time
  ([results/runtimes/SUMMARY.txt](results/runtimes/SUMMARY.txt); medians
  and findings: [ARCHITECTURE.md §11.5][arch-runtimes]).
- Overhead against `run -notrace` (ratio of medians) on a runc cold start
  with every hook: x1.11, x1.05 and x1.12 in three passes
  ([overhead](results/overhead/runc-true.txt), [runtimes](results/runtimes/SUMMARY.txt),
  [wakeup](results/wakeup/runc-true.txt)). In the first, `-hooks sched,syscalls`
  gave x1.33, so these VM runs do not separate the runc overhead from noise
  ([ARCHITECTURE.md §11.6][arch-overhead]).
- Kernels 7.0 and 6.8 attach every hook. On 6.1 only the sched and syscalls
  hooks attach, and `run` warns ([results/check/](results/check/),
  [results/kernels/](results/kernels/)). On GitHub's x86-64 runner, kernel
  7.0.0-1020-azure, each `check` requirement is OK and the root tests pass
  ([integration-amd64.txt](results/ci/46585890534/integration-amd64.txt)).
- `run` as a normal user with `CAP_DAC_OVERRIDE`, `CAP_BPF` and
  `CAP_PERFMON` ([results/check/caps-7.0-arm64.txt](results/check/caps-7.0-arm64.txt)).

**Not yet:** a timed quickstart on x86-64 or in CI, a run of Quickstart
step 4, bounded memory and a traced podman start (milestone 2); Docker and
containerd (milestone 3); x86-64 ground truth and bare metal (milestones 4
and 6); stable formats (milestone 5); a release (milestone 7).

### Limitations

- It follows the process tree, so a daemon's work for the command is not on
  it (dockerd, containerd). Run the runtime directly.
- Writeback and readahead that kworkers do count as `blocked`, not as block
  I/O (#5). DNS means UDP to one port: DNS over TCP is not seen (#18).
- The waker is the task that called `try_to_wake_up`. When that task only
  relays a lock or futex, the path follows the relay (#9).
- The capture does not say which thread lost a record, so a lost record can
  still leave a wrong cause (#21). The report's first lines count them.
- On x86-64, no ground-truth case checks the irq-context waker check (#10).
- cpu.max throttling and VM steal time have no kind of their own (#32,
  #40). By the critical-path rules, throttled time counts as run-queue
  wait and steal time as CPU time (not checked).
- Tracing adds about 0.5 µs per syscall with every hook: a `dd` of 200,000
  1-byte reads and 200,000 writes took 300.3 ms traced and 87.4 ms untraced
  (medians, x3.44), and (300.3 − 87.4) ms / 400,000 = 0.53 µs
  ([results/overhead/syscalls-400k.txt](results/overhead/syscalls-400k.txt)).
  The report explains the traced wall time, not the untraced one.

## Why

sandbox-trace is for people who build, choose or tune container runtimes
and sandboxes, and need to know why a start takes the time it does.

- **Start-up time hides in waits.** A CPU profiler sees only CPU time. In
  the runc start above, 39.0% of the wall time is `blocked` and 7.2% is
  run-queue wait. sandbox-trace follows each wait to the task that ended
  it.
- **A wait's cause is often in another process.** In the runc start above,
  the critical path is 68.5% in `runc` and 26.5% in the container's
  process. A `write` waits until `rcu_preempt`, the RCU grace-period
  thread, wakes it ([results/runtimes/runc-10.txt](results/runtimes/runc-10.txt)).
  The critical path follows wakers across processes, cgroups and PID
  namespaces.
- **Runtimes differ for specific reasons.** In the VM, crun starts about 4
  times as fast as runc: 3.8 against 16.2 ms untraced (medians,
  [results/runtimes/SUMMARY.txt](results/runtimes/SUMMARY.txt)). In the
  runtimes pass, runc blocked in `write` until `rcu_preempt` woke it in 15
  of 15 starts (median 5.46 ms,
  [results/rcu/runc-write-waits.txt](results/rcu/runc-write-waits.txt)). A
  later pass of 30 runc starts had no such wait
  ([rcu-rows.txt](results/favordynmods/rcu-rows.txt),
  [ARCHITECTURE.md §11.5][arch-runtimes]).
- **A breakdown helps only if you can check it.** The parts add up, and
  time without data counts as `unknown`, except time hidden by a lost
  record or a full map (#21). Every kind except `sandbox-trace` has a
  known-answer case; 7 of the 8 workloads pass, and the `cpu: syscall` case
  fails (#111) ([results/validation/SUMMARY.txt](results/validation/SUMMARY.txt)).
- **Tracing changes what it measures.** Overhead is measured against an
  untraced run through the same launcher ([results/overhead/](results/overhead/)).

Today, people use bcc and bpftrace tools that each measure one thing, or
read a system-wide Perfetto or `perf sched timehist` trace by hand. Neither
splits one command's wall time into causes that add up
([ARCHITECTURE.md §1][arch-context] compares more tools).

## Quickstart

> [!NOTE]
> There is no release binary yet. These steps build sandbox-trace from source with `go install`. Signed binaries will come with the first release (milestone 7).

You need a Linux machine you own, on arm64 or x86-64 (only CI has run
x86-64), with kernel 6.1 or newer, BTF, cgroup v2, `sudo` and network
access. All five hook groups attach only on 6.5 or newer
([Kernel requirements](#kernel-requirements)). You also need Go 1.26 or
newer. On Ubuntu 26.04, these two commands install go1.26.8, which is
enough. On another distro, install Go 1.26 or newer in its own way.

```sh
sudo apt-get update
sudo apt-get install -y golang-go
```

The target is a first trace within 5 minutes of the first command,
`sudo apt-get update`. On two fresh Ubuntu 26.04 arm64 Lima VMs, these two
commands and steps 1 to 3 exited 0. From the first command to the end of
the trace took 34.0 s and 114.2 s, and steps 1 to 3 took 11.3 s and 26.1 s
([results/quickstart/ubuntu-26.04-arm64.txt](results/quickstart/ubuntu-26.04-arm64.txt)).
Those runs built commit `b27f815` with `GOPROXY=direct` and skipped step 4.
That file lists each difference. No x86-64 or CI run is timed yet.

1. Build and install the binary.
   ```sh
   go install github.com/dbabi/sandbox-trace/cmd/sandbox-trace@latest
   sudo install -m 0755 "$(go env GOPATH)/bin/sandbox-trace" /usr/local/bin/sandbox-trace
   sandbox-trace version
   ```
   There is no tag yet, so `go install` builds a recent commit on `main`
   (the Go proxy can lag a new push); `sandbox-trace version` prints which
   one. `sudo install` copies the binary to `/usr/local/bin`, where `sudo`
   finds it. If you set `GOBIN`, copy the binary from there instead.
2. Check the machine.
   ```sh
   sudo sandbox-trace check
   ```
   `check` creates and removes a cgroup, loads the BPF program and attaches
   each hook group, as `run` does. On a fresh arm64 VM with kernel 7.0, each
   of its 9 requirement lines says `OK`
   ([results/quickstart/ubuntu-26.04-arm64.txt](results/quickstart/ubuntu-26.04-arm64.txt)).
   A line that is not `OK` gives the reason, and `check` exits 1. If only an
   optional hook group fails, as on arm64 6.1, `run` still traces and warns
   ([results/kernels/6.1-arm64.txt](results/kernels/6.1-arm64.txt)). If
   `sudo` prints `command not found`, use `/usr/local/bin/sandbox-trace`.
3. Trace a command.
   ```sh
   sudo sandbox-trace run -- /bin/sleep 0.2
   ```
   The report starts like this
   ([results/quickstart/ubuntu-26.04-arm64.txt](results/quickstart/ubuntu-26.04-arm64.txt)):
   ```
   sandbox-trace: /bin/sleep 0.2  (exit 0, kernel 7.0.0-38-generic/arm64)
   recorded by sandbox-trace v0.0.0-20261201055017-b27f815d7432   bpf sha256 abc3034e922747d9af89dbc79da0014bfdb86ecd48e3d2f3c0ce9a490880c754
   wall 201.55 ms   explained 100.0%   specific 0.7%   events 720   lost 0   skipped 0   map full: tracked 0, bio_inflight 0, cgroups_seen 0

   where the wall time went (critical path; sums to wall)
     blocked                                           200.07 ms   99.3%  ####################
   ...
   top items on the critical path
     blocked: clock_nanosleep (woken by irq)           200.07 ms   99.3%  ####################
   ...
   ```
   `wall` runs from releasing the command to `wait()` returning.
   `explained` is the share with a named cause (every kind but `unknown`),
   and `specific` also leaves out `blocked`. `lost`, `skipped` and the
   `map full` counts are 0: no record was lost or skipped, and no counted
   map filled. A `map full` count above 0 means data is missing even at
   `explained 100.0%`. The top item names the syscall and what ended the
   wait: an irq ended `clock_nanosleep` after 200 ms. That is right for
   `sleep`, although `specific` is low.
4. Trace a container start with runc. This step has not been run as
   written yet (milestone 2). On Ubuntu:
   ```sh
   sudo apt-get install -y runc jq curl git
   git clone --depth 1 https://github.com/dbabi/sandbox-trace.git
   sudo ./sandbox-trace/scripts/mk-bundle.sh /var/lib/sandbox-trace/bundles/true /bin/true
   sudo sandbox-trace run -- runc run --bundle /var/lib/sandbox-trace/bundles/true sandbox-trace-demo
   ```
   `mk-bundle.sh` downloads the Alpine 3.22.8 minirootfs, checks it against
   the `.sha256` file from the same server, and writes an OCI bundle that
   runs `/bin/true`. From reading its code (no test checks this), it writes
   only under `/var/cache/sandbox-trace` and the bundle, which it replaces.

Next, `sudo sandbox-trace run -record run.json.gz -- <command>` saves the
raw events, and `sudo sandbox-trace analyze run.json.gz` prints the report
again. Record with `-redact` before you share a capture. `run` exits with
the command's code, 128 plus the signal number if a signal killed the
command, or 125 if sandbox-trace fails ([exit-status.txt](results/exit-status.txt)).
From reading the code (no test yet), a flag that does not parse gives 2,
and a `-duration` stop gives 0.
[ARCHITECTURE.md §2.1][arch-cli] lists every flag, output and exit code.

### Kernel requirements

These minimums come from upstream kernel history. Three arm64 kernels were
tested outside CI (7.0, 6.8 and 6.1), and 7.0 on both arches in CI
([ARCHITECTURE.md §10.1][arch-kernels]). v1 targets kernel 6.1 and newer.

| Need | Detail |
|---|---|
| BTF and the BPF JIT | `CONFIG_DEBUG_INFO_BTF=y`. `check` does not test the JIT. |
| `tp_btf` | 5.5+ on both arches. |
| `fentry` and `fexit` | x86-64 5.5+. arm64 6.0+ (BPF trampolines), and also `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`, so the faults and dns hooks do not attach on the tested 6.1 kernel ([results/kernels/6.1-arm64.txt](results/kernels/6.1-arm64.txt)). |
| Scheduler and ring buffer | The 5.18+ `sched_switch` signature, and the BPF ring buffer (5.8+). |
| Optional hook groups | block: 6.5+ (`block_io_start`). faults: a traceable `handle_mm_fault`. dns: `udp_sendmsg`, `udpv6_sendmsg`, `udp_recvmsg` and `udpv6_recvmsg`. `run` reports a missing group. |
| cgroups | cgroup v2 at `/sys/fs/cgroup`, with the memory controller, and `CLONE_INTO_CGROUP` (5.7+). cgroup v1 and hybrid hierarchies do not work. |
| Privileges | Root, or `CAP_DAC_OVERRIDE` with either `CAP_BPF` + `CAP_PERFMON` or `CAP_SYS_ADMIN` ([results/check/caps-7.0-arm64.txt](results/check/caps-7.0-arm64.txt)). |
| x86-64 irq check | `/proc/kallsyms` addresses: `CAP_SYSLOG`, `kernel.kptr_restrict` 0 or 1, and `CONFIG_KALLSYMS_ALL=y`. Without them the check is off, and the report warns (from reading the code; milestone 4 will check it). |

## Features

### Built

| Feature | What it does |
|---|---|
| `run` | Starts the command through a shim in its own launch cgroup, then traces it and every process it forks. 45 cold starts of runc, crun and runsc: [results/runtimes/](results/runtimes/). |
| Critical path | Splits the wall time into `cpu: user`, `cpu: syscall`, `page fault`, `run-queue wait`, `block I/O wait`, `DNS wait`, `blocked`, `sandbox-trace` and `unknown`. A wait is explained by the thread that ended it. |
| Time to the first program | A second walk splits the time from the release to the first exec in a new PID namespace. For runsc, that exec is runsc itself ([results/pidns/runsc-systrap-7.txt](results/pidns/runsc-systrap-7.txt)). |
| Waker names | A `blocked` row names the syscall and the task that ended the wait. On arm64, a wakeup from irq context counts as `irq`, not as the task it interrupted ([results/validation/irq-busy.txt](results/validation/irq-busy.txt)). |
| Block I/O and DNS waits | A wait on a block request counts for the task that issued it. A wait for a DNS answer (UDP to one port) counts for the process that sent the query ([blockio-direct.txt](results/validation/blockio-direct.txt), [dns.txt](results/validation/dns.txt)). |
| Per-cgroup and per-PID-namespace stats | Sums over all threads: on-CPU, run-queue, faults, syscalls, block I/O and DNS. Each cgroup also gets `memory.current` every 5 ms, and CPU and memory timelines. All 45 container cgroups of the runtimes pass got memory samples ([results/cgroup-checks.txt](results/cgroup-checks.txt)). |
| `check` | Tests a machine the way `run` works and prints one line per requirement ([results/check/](results/check/)). |
| `-record` and `analyze` | Save the raw events as a gzip JSON capture, and analyze it again later, on Linux ([results/version.txt](results/version.txt)) or macOS ([results/favordynmods/rcu-rows.txt](results/favordynmods/rcu-rows.txt)). A report names the version that recorded it, and also the version that analyzed it when the two differ. |
| `-json` | Writes the full report as JSON, including every critical-path segment. |
| `-perfetto` | Writes thread states and the critical path as Chrome trace JSON for ui.perfetto.dev ([results/perfetto/runc-10.json](results/perfetto/runc-10.json)). No test checks the import yet (#46). |
| `-redact` and `redact` | Keep only argv[0] of the command in the capture and the reports ([results/redact.txt](results/redact.txt)). |
| `-duration` and signals | `-duration` stops tracing while the command keeps running in the launch cgroup (TestDuration). The first SIGINT or SIGTERM goes to the command, and a second one kills it. After a signal, the capture keeps its events and the launch cgroup is removed (TestRunInterrupted). Both tests: [results/integration.txt](results/integration.txt). |
| `-kill-leftovers` | At the end, kills every process still in the launch cgroup and removes it. Without it, `run` warns, lists their PIDs and leaves them (TestChildOutlivesCommand, [results/integration.txt](results/integration.txt)). |
| `-hooks` | Turns optional hook groups off. A group that cannot attach gives a warning, not a failure ([results/kernels/6.1-arm64.txt](results/kernels/6.1-arm64.txt)). |
| `-notrace` | Runs the command through the same launcher with no probes: the overhead baseline ([results/overhead/](results/overhead/)). |
| Batched reader wakeups | The probe wakes the event reader once 256 KiB are pending (`-wakeup-bytes`). With `-wakeup-bytes 0`, every record forces a wakeup, which cost x2.75 on a runc start against x1.12 ([results/wakeup/runc-true.txt](results/wakeup/runc-true.txt)). |
| Ground-truth suite | `scripts/validate.sh` runs 8 workloads with known answers, and exits 1 if one misses its rule (`validate.sh:63, 159`). 7 of 8 passed on 2026-12-01 ([results/validation/SUMMARY.txt](results/validation/SUMMARY.txt)). |
| Experiment scripts | `runtimes.sh`, `overhead.sh`, `wakeup.sh`, `favordynmods.sh` and `stdio.sh` run interleaved comparisons. All but `stdio.sh` also time `run -notrace` as the untraced baseline. |
| CI | Unit tests on x86-64 and arm64, `check` and the root tests on arm64 and x86-64 runners, `analyze` on macOS, and lint. Actions are pinned by commit, and the token is `contents: read` ([ci.yml](.github/workflows/ci.yml)). Excerpts of one run's integration logs: [results/ci/46585890534/](results/ci/46585890534/). |

### Designed, not built

| Feature | Plan |
|---|---|
| Timed quickstart | A CI job will run this README's quickstart, ending in a traced `podman run`, in a clean KVM guest and on fresh runners. It will fail if the traced `podman run` report comes more than 300 s after the first command (milestone 2). |
| `check` with fixes | `check` will exit 0 whenever `run` works, warn about optional gaps, and print a `fix:` line under each problem (milestone 2). |
| Event budget and capture limits | `run` will stop tracing at an event budget and say so in the report. `analyze` will refuse captures past matching limits, and fuzz tests will cover the decoders (milestone 2). |
| Docker and containerd | `run -cgroup docker` and `-cgroup containerd` will also trace the daemons' threads. A `ctr run` spike will decide go or no-go first (#43, milestone 3). |
| `-user` and rootless Podman | `run -user` will start the command as another user (#66, milestone 3). |
| Attribution fixes | Run-queue wait will say what held the CPU (#6, #27). I/O issued by kernel threads will count as block I/O wait (#5). A lost record will turn only its dependent time into `unknown` (#21). All in milestone 4. |
| x86-64 ground truth and a kernel matrix | CI will also run `validate.sh` on both arches. It will run `check`, the root tests and `validate.sh` in KVM guests with x86-64 kernels 6.1, 6.8, 6.12 and 7.0 (milestone 4). |
| Overhead bounds | Milestone 4 will measure runc and crun on the x86 PC, and DECISIONS will record go (ratio of medians at most x1.25) or no-go. The release benchmark will gate the ratio of medians on the PC: runc and crun at most x1.25, runsc systrap at most x1.30 (milestone 7). Each ratio gets a 95% interval, reported but not gated. |
| Stable formats | The JSON report and the Perfetto export will carry `format_version: 1`, and a document will list every JSON key (milestone 5). |
| Secrets and escape codes | Tests will keep markers in argv (with -redact), the environment, stdin and read files out of every output. The text report will escape control bytes, bidi controls and invalid UTF-8 in names (milestone 5). |
| KVM and Firecracker | runsc on the KVM platform without nested virtualization, and Firecracker's host side, on x86-64 bare metal, with `cpu: KVM_RUN` labels (#62, #58, #60, milestone 6). |
| Signed release | Static linux/amd64 and linux/arm64 binaries, with SHA256SUMS and build-provenance attestations (#70, milestone 7). |

## Architecture

```text
   sudo sandbox-trace run -- <container start command>
                    |
+-------------------v------------------------------------------------+
| sandbox-trace: one Go binary, one run per trace (BUILT)            |
|   launcher   launch cgroup, shim, ready and release pipes          |
|   reader     drains the BPF ring buffer into memory                |
|   sampler    memory.current of each cgroup, every 5 ms             |
|   analyzer   thread states, critical path, per-cgroup stats        |
| DESIGNED: event budget and capture limits (milestone 2); -cgroup   |
| and -user (milestone 3); format_version 1 (milestone 5)            |
+---------+--------------------------------------------+-------------+
          | load, attach, read                         | write
+---------v-----------------------+    +---------------v-------------+
| kernel: CO-RE BPF (BUILT)       |    | outputs (BUILT)             |
| hook groups sched, syscalls,    |    | text report on stdout       |
| faults, block and dns           |    | -json report                |
| tracked-task map, 64 MiB ring   |    | -record capture (.json.gz)  |
+---------------------------------+    | -perfetto trace JSON        |
                                       +-----------------------------+
```

A trace is one `run`, with no daemon and no config file. A shim starts in
its own launch cgroup, and each fork of a tracked task adds the child to a
BPF map. The BPF program ([trace.bpf.c](internal/probe/bpf/trace.bpf.c))
only filters and timestamps records. Go replays them into thread states and
walks the critical path back from the root thread. [ARCHITECTURE.md][arch]
has the components, decisions, failure modes and build order, and
[DECISIONS.md](DECISIONS.md) logs each decision.

## Security model

sandbox-trace runs as root on the machine it traces.
[ARCHITECTURE.md §13][arch-sec] lists ten threats. The five most likely,
most likely first, are: a secret in a capture or report that someone
shares; a hostile capture given to `analyze`; escape codes in a traced
program's name, exec path or cgroup name; a runaway command that drives the
tracer out of memory; and a traced command that gets more privilege than
it needs.

It has seven rules. The table shows which are built:

| Rule | Status |
|---|---|
| 1. Output files are private. Captures, JSON reports and Perfetto exports get mode 0600, also over an existing file. | Built. TestEmitJSONMode checks all three files, new and over an existing 0644 file ([analyze_test.go](cmd/sandbox-trace/analyze_test.go); `make all` passes: [results/checks.txt](results/checks.txt)). [results/redact.txt](results/redact.txt) shows a new capture and a new JSON report. |
| 2. A shared file need not hold the command's arguments. `run -redact` and `sandbox-trace redact` keep only argv[0]. | Partly built. Tested for one argument in the capture, the JSON report and the text report ([results/redact.txt](results/redact.txt)). No test covers the Perfetto export, the environment, stdin or files the command reads (milestone 5). |
| 3. A run removes its launch cgroup at exit. If processes are still in it, `run` warns with their PIDs and leaves them. `-kill-leftovers` kills them first, then removes the cgroup. | Built and tested ([results/check/kernel-7.0-arm64.txt](results/check/kernel-7.0-arm64.txt); TestDuration, lines 45 to 49 of [results/integration.txt](results/integration.txt), and TestChildOutlivesCommand). If the tracer itself is killed, nothing reports the leftover cgroup yet (milestone 5). |
| 4. No network listener. | Not checked. From reading the code, sandbox-trace opens no socket, and its two test listeners bind loopback only: `tools/dnsstub`, which refuses any address that is not loopback and defaults to 127.0.0.1:18141, and TestDNSQueryAndResponse, on 127.0.0.1:18142. No test under results/ shows this yet. |
| 5. Bounded memory and bounded input. | Designed (milestone 2). Today `run` keeps every event in memory until tracing ends: in one root test, a busy tree kept 1,176,597 events in a 500 ms window ([results/integration.txt](results/integration.txt)). `analyze` decodes a whole capture with no limit, so analyze only captures you trust. |
| 6. Names in the report cannot control your terminal. | Designed (milestone 5). Today the text report prints task names, exec paths and cgroup paths as they are, control bytes included. |
| 7. Least privilege. | Partly built. Root, or `CAP_DAC_OVERRIDE` with `CAP_BPF` and `CAP_PERFMON`, is enough on arm64 7.0 ([results/check/caps-7.0-arm64.txt](results/check/caps-7.0-arm64.txt)). Under `sudo`, the traced command runs as root until `-user` lands (#66, milestone 3). |

Known limits today: under `sudo`, the traced command runs as root, with the
environment variables that sudo keeps. A capture and the reports hold the
command line, process names, exec file names and cgroup paths (a cgroup
path can hold a container id). A capture also names untracked tasks that
wake a traced task or that a traced task replaces on a CPU. Redaction
removes only the arguments.

Report a security problem privately ([SECURITY.md](SECURITY.md)), not in a public issue.

## Roadmap

Each milestone ends with a gate that must pass before the next one starts.
[PLAN.md][plan] gives each gate in full. On 2026-12-01 the GitHub
[milestones page][milestones] showed an older plan ([results/github-settings.txt](results/github-settings.txt)).

1. **Cold-start attribution (v0): done.** Gate: `run` explains at least 90%
   of a container cold start's wall time on 3 runtimes, tests cover the
   aggregation, and README lists the kernel requirements. It passed on
   2026-11-30 in an arm64 VM: every start of runc, crun and runsc systrap
   explained 100.0% (`git show f093d3e:results/runtimes/SUMMARY.txt`), and
   again on 2026-12-01 ([results/runtimes/SUMMARY.txt](results/runtimes/SUMMARY.txt)).
2. **Install and first trace: in progress.** Gate: a script runs this
   Quickstart to a traced `podman run` report (exit 0, explained at least
   90%, lost 0, map full 0) within 300 s of its first command, in a clean
   Ubuntu 26.04 KVM guest and on fresh CI runners of both arches; 15
   rootful `podman run` starts each explain at least 90%; `check` prints a
   fix for each problem; a runaway command stops at an event budget, with
   the tracer under 1 GiB; `analyze` rejects hostile captures within 30 s;
   new results/ files carry the #24 header and their command; the claims
   check passes in lint and catches a planted number.
3. **Docker, containerd and Podman: planned.** Gate: a spike of 5 seeded
   `ctr run` starts records go or no-go first; on a go, `docker run` and
   `ctr run` starts traced with `-cgroup` each explain at least 90%, with
   0.0% of the critical path in waits that a daemon ended; on a no-go,
   Docker and containerd leave v1; `-user` works, and rootless Podman
   starts each explain at least 90%; the quickstart passes on Fedora 45 and
   Debian 12; PLAN.md records the kill test, in which 3 people outside the
   project trace starts on their own machines.
4. **Accuracy and overhead on arm64 and x86-64: planned.** Gate: every
   ground-truth case passes 10 times out of 10 in CI on both arches and on
   an x86-64 PC, except irq-busy on x86-64 (if irq attribution is turned off
   there) and any relay case that README Limitations names, which must each
   fail with its known wrong cause; a kernel matrix covers x86-64 6.1, 6.8, 6.12
   and 7.0, and arm64 6.1, 6.8 and 7.0; on the PC, the ratio of medians for
   runc and crun gets a 95% interval, and DECISIONS records whether both
   stay at most x1.25 (if not, #54 moves into milestone 5).
5. **Hardening and stable formats: planned.** Gate: the JSON report and the
   Perfetto export carry `format_version: 1`; secrets in the environment,
   stdin and read files, and arguments under `-redact`, stay out of every
   output; control bytes, bidi controls and invalid UTF-8 in names reach
   the terminal only in escaped form; a killed tracer leaves no BPF program
   loaded, a full disk leaves no partial file, and a ring overflow shows as
   lost records.
6. **Sandboxes on x86-64 bare metal: planned.** Gate: on the PC, every one
   of 15 starts each of runc, crun, runsc systrap, runsc KVM, Firecracker's
   host side, Podman and rootless Podman explains at least 90%, and so do
   Docker and containerd if the milestone 3 spike was a go; runsc KVM and
   Firecracker show vCPU time as `cpu: KVM_RUN`.
7. **Benchmark and first release: planned.** Gate: from the signed release
   candidate, a person outside the project reaches a traced `podman run`
   report on a clean machine in under 5 minutes, the `gh` install included;
   one benchmark pass at the tagged commit, on the PC and in the arm64 VM,
   passes every ground-truth case but the milestone 4 exceptions; in it,
   every one of 15 starts of each v1 runtime explains at least 90% (in the
   VM, all but runsc KVM and Firecracker), and the ratio of medians on the
   PC is at most x1.25 for runc and crun and at most x1.30 for runsc
   systrap; an outside review ends with no high finding open; the release
   is signed, and its checks fail on a copy with one changed byte.

## Contributing

sandbox-trace is early, and the design still changes. Issues and pull
requests are welcome.

- Every change starts with an issue. Branch from `main` as
  `issue-<n>-<slug>`, and open a pull request with `Closes #<n>`. The owner
  squash-merges it when `test` and `lint` are green. [AGENTS.md](AGENTS.md)
  has the full rules, for people and for coding agents.
- Run `make all` before you send a change. For a change under
  `internal/probe`, `internal/collect` or `cmd/`, also run
  `make integration` (root, on Linux).
- A claim that something works needs its command and output under
  [results/](results/). A claim that something is fast also needs
  interleaved runs against `run -notrace`, with medians.
- If a report blames the wrong cause, open a **Wrong attribution** issue.
  Attach a capture made with `run -redact`, and check it for secrets first.

To develop on a Mac, use the Lima VM in [vm/sandbox-trace.yaml](vm/sandbox-trace.yaml).
[ARCHITECTURE.md §2.5][arch-build] has its setup commands, and the
`nestedVirtualization: false` setting that measurements need (#74). The BPF
objects are committed, so a build needs no clang. Most experiment scripts run
as root, on a test machine only, and some change the whole system
([ARCHITECTURE.md §11.3][arch-scripts]).

## License

Apache-2.0. See [LICENSE](LICENSE). The BPF program is dual
BSD-2-Clause/GPL-2.0, because the kernel requires a GPL-compatible license
for the tracing helpers it calls. The repo does not hold those two license
texts yet (#81).

<p align="center"><img src="mascot/sandbox-trace-mascot.png" alt="Whit, the sandbox-trace mascot: a teal scops owl with a gold stopwatch" width="128"></p>

The mascot is Whit, a scops owl who asks every sleeping task "who woke
you?". Style guide and sources: [mascot/README.md](mascot/README.md).

[arch]: docs/design/ARCHITECTURE.md
[tiling-test]: internal/analyze/analyze_test.go#L1500-L1502
[warnings]: internal/analyze/text.go#L132-L155
[arch-principles]: docs/design/ARCHITECTURE.md#0-principles
[arch-context]: docs/design/ARCHITECTURE.md#1-system-context
[arch-cli]: docs/design/ARCHITECTURE.md#21-command-line
[arch-build]: docs/design/ARCHITECTURE.md#25-build-and-ci
[arch-kernels]: docs/design/ARCHITECTURE.md#101-kernels-and-arches
[arch-probe]: docs/design/ARCHITECTURE.md#4-kernel-probe-filter-and-timestamp-only
[arch-scripts]: docs/design/ARCHITECTURE.md#113-experiment-scripts
[arch-runtimes]: docs/design/ARCHITECTURE.md#115-cold-starts-by-runtime
[arch-overhead]: docs/design/ARCHITECTURE.md#116-overhead-in-the-vm
[arch-sec]: docs/design/ARCHITECTURE.md#13-security-model
[plan]: docs/design/PLAN.md
[milestones]: https://github.com/dbabi/sandbox-trace/milestones
