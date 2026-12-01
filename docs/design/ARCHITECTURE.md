# sandbox-trace: Architecture

**Status:** v0 is built and measured on arm64; v1 is designed as
milestones 2 to 7. Implementation proof is the per-milestone gates in §15.
**Date:** 2026-12-01. **Changelog:** first version (#113).
**Code:** `main` at `b27f815` (PR #112); every `file:line` is at it.
**Base:** Go 1.26 (toolchain go1.26.11); the binary links only
github.com/cilium/ebpf v0.22.0 and golang.org/x/sys v0.50.0 (DECISIONS
18). Measured on Ubuntu 26.04 arm64, kernel 7.0.0-38-generic, in a Lima
`vz` VM (4 vCPU, 6 GiB) on a shared Apple M5 Pro Mac with 18 cores
([results/analyze/bench-many-bios.txt](../../results/analyze/bench-many-bios.txt)),
with runc 1.4.0, crun 1.21 and runsc release-20261123.2
([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)).
**Reviews:** none outside the project yet; the milestone 7 gate needs one.

[PLAN.md](PLAN.md) has the defaults, the dated status, Needs you and the
kill test. [DECISIONS.md](../../DECISIONS.md) is cited as "DECISIONS n".
*Built* means merged on `main` and tested; *designed* means planned, with
its milestone; *not built yet* marks a gap in built code. Each measured
number links its results/ file. A number without a link is a constant,
with the code line that sets it, or a gate target.

## 0. Principles

1. **The parts add up to the wall time.** The critical path tiles the
   window from the release of the shim to `wait()` exactly, so every share
   is a share of real elapsed time. TestRandomPartition checks the tiling
   on 300 random schedules (`analyze_test.go:1500-1502`). Time with no data
   is `unknown`, except time that a lost record or a full map hides (#21).
   **Limit:** a full BPF map loses data without a gap. The `map full`
   counters in the report's first lines cover `tracked`, `bio_inflight`
   and `cgroups_seen`. A full `fault_start` is not counted (§4).
2. **Say what was missed.** Lost records, `map full` counts above 0,
   missing hook groups and an irq check that is off each print a warning
   in the report's first lines (`text.go:132-155`, §14). results/ shows
   the missing-hook warning
   ([results/kernels/6.1-arm64.txt](../../results/kernels/6.1-arm64.txt)),
   and TestTrackedMapFull checks the tracked-map warning
   ([results/integration.txt](../../results/integration.txt)). No results/
   report shows the lost-record or irq-check-off warning yet. The
   milestone 4 kptr_restrict=2 leg and the milestone 5 ring-overflow test
   will show them. A missing optional hook is a warning in `run` today, and
   will be one in `check` from milestone 2. **Limit:** a lost record does
   not name its thread yet, so it can leave a wrong cause until #21
   (milestone 4).
3. **Ground truth before claims.** Every kind except `sandbox-trace` has
   a known-answer case: a workload, or for `unknown` a unit test (§7).
   `scripts/validate.sh` exits 1 when a workload misses its rule (§11).
   From milestone 4, a self-test will feed it broken reports that must
   fail, and CI will run it on both arches. **Limit:** 7 of 8 workloads
   pass today, on the arm64 VM only, and the `cpu: syscall` case fails
   (#111; [results/validation/SUMMARY.txt](../../results/validation/SUMMARY.txt)).
4. **Overhead against `run -notrace`.** The baseline uses the same
   launcher and the same clock, with no probes (DECISIONS 15). Numbers are
   ratios of medians of interleaved runs. Milestone 4 will add 95%
   intervals, and v1 will gate overhead on bare metal only. **Limit:**
   today's numbers come from a VM on a shared Mac whose 1-minute load ran
   22.75 to 816.58 in the spot checks of
   [results/vm/host-load.txt](../../results/vm/host-load.txt).
5. **The kernel filters; Go decides.** The BPF program only filters and
   timestamps tracked tasks (DECISIONS 5). All attribution is unit-tested
   Go, and a capture re-analyzes offline on Linux or macOS. **Exception:**
   if milestone 4's PC run fails the x1.25 bound, #54 moves into milestone
   5, and then syscalls that do not block will be summed in the kernel.
6. **First trace in 5 minutes.** One binary, one preflight (`check`), no
   daemon and no config file. From milestone 2, `check` will print a fix
   under each problem. **Limit:** started only by hand on the Mac, not in
   CI; a script ran and timed each step with bash `time`. It ran on two
   fresh arm64 Ubuntu 26.04 Lima VMs, with step 1 pinned to `b27f815` and
   `GOPROXY=direct`:
   34.0 s and 114.2 s from `apt-get update` to the end of the trace
   ([results/quickstart/ubuntu-26.04-arm64.txt](../../results/quickstart/ubuntu-26.04-arm64.txt)).
   Milestone 2 will time it in CI and in a KVM guest, and milestone 7 with
   a person outside the project (§12).
7. **Bounded and clean.** One launch cgroup, removed at exit when no
   process is left in it, and no network listener (not checked: from
   reading the code only, no test under results/). Output files are mode
   0600, and `-redact` keeps only argv[0]
   ([results/redact.txt](../../results/redact.txt)). **Not built yet:** an
   event budget for the tracer's memory, and limits on what a
   capture can make `analyze` decode (milestone 2). **Limit:** it needs
   root, or `CAP_DAC_OVERRIDE` with `CAP_BPF` and `CAP_PERFMON`
   ([results/check/caps-7.0-arm64.txt](../../results/check/caps-7.0-arm64.txt)),
   and the command runs with the tool's uid until `-user` (#66, milestone 3).
8. **Every number has a file.** Each claim of speed, accuracy or ease
   links a results/ file with its command, machine and commit. From
   milestone 2, `scripts/check-claims.sh` will fail lint on a number with
   no source. **Limit:** some files lack their exact command (#99, #110),
   and older files lack the machine and commit (#24). GitHub deletes CI
   logs after 90 days, so each cited CI run is copied to `results/ci/`.
   Run 46585890534 was fetched by hand with read-only `gh api` calls and
   filtered, and each of its files shows its commands
   ([results/ci/46585890534/](../../results/ci/46585890534/)). From
   milestone 2, `scripts/ci-evidence.sh` will copy every cited run.

## 1. System context

```
 operator: root, or CAP_DAC_OVERRIDE + CAP_BPF + CAP_PERFMON         maintainer: Linux or macOS
   $ sudo sandbox-trace run [flags] -- runc run <id>                   $ sandbox-trace analyze run.json.gz
        │ argv, stdin     ▲ stdout: text report                              │ capture v1 (gzip JSON)
        │                 │ stderr: the command's output, tool notes          │
┌───────▼─────────────────┴───────────────────────────────────────────────────▼──────────┐
│ sandbox-trace: one Go binary: the tracer process plus the launch shim                  │
│   no daemon, no config file, no socket (not checked, §2.4)                             │
│   cmd/sandbox-trace  run · analyze · check · redact · version                          │
│   internal/collect   launcher · event reader · new-cgroup reader · memory sampler      │
│   internal/analyze   thread states → critical path → by kind, detail and process       │
│                      per cgroup · per PID namespace · timeline                         │
│   outputs            text on stdout · -json · -record · -perfetto (mode 0600)          │
└───────┬──────────────────────────────┬───────────────────────────────┬─────────────────┘
        │ bpf(2): load, maps, rings    │ clone3 CLONE_INTO_CGROUP;     │ cgroupfs
        ▼                              ▼ pipes: fd 3 release, fd 4 ready ▼
 kernel: trace.bpf.c (CO-RE)     shim: /proc/self/exe             /sys/fs/cgroup/
  sched    tp_btf sched_*          __sandbox-trace-shim <cmd>       sandbox-trace-<pid>/ (launch)
  syscalls tp_btf sys_enter/exit   ready, wait, release, execve      memory.current, cgroup.procs,
  faults   fentry/fexit            └─ runtime: runc, crun, runsc,    cgroup.kill
           handle_mm_fault            podman + conmon               container cgroups: named by
  block    tp_btf block_io_*          └─ container: new PID           file handle, sampled every 5 ms
  dns      fentry/fexit udp*msg          namespace, new cgroup
  maps     tracked · events (64 MiB ring) · new_cgroups (64 KiB ring) · lost · full
 seen only as wakers (irq context, kworkers, RCU threads, any task outside the tree),
 or as the task that a traced task replaces on a CPU
 not traced until -cgroup (milestone 3): dockerd, containerd, containerd-shim
```

**What it is for.** `sandbox-trace run -- <container start command>`
traces the command and every process it forks with eBPF. It splits the
wall time into parts that add up to the whole: CPU in user space and in
each syscall, page faults, run-queue wait, block I/O wait, DNS wait, other
waits named by syscall and waker, the tool's own time and time with no
data (`unknown`). It also sums resource use per
cgroup and per PID namespace. It answers one question: where did the time
of this start go?

| User | Uses it to | Uses today instead |
|---|---|---|
| Developers of container runtimes and sandboxes (runc, crun, gVisor, microVM tools) | find what a cold start waits on; compare runtimes on the same terms; check a change before and after | bpftrace scripts, `strace -T`, `perf sched timehist`, debug logs |
| Platform engineers who start many containers or functions | explain a slow start on their own kernel and machine; pick a runtime; check a kernel or cgroup setting | `time`, Perfetto or ftrace traces read by hand, bcc tools |
| People who publish start-up measurements | a partition with a stated method, ground truth and overhead | their own bpftrace and timing scripts |

Today only the owner has run it. The milestone 3 kill test will ask 3
people outside the project to trace a start of their own (PLAN.md, Kill
test).

| Today's tool | Gives | Lacks for one start |
|---|---|---|
| bcc and libbpf-tools (`runqlat`, `offcputime`, `offwaketime`, `biolatency`), bpftrace | one dimension at a time, as histograms or stacks, system-wide or per PID or cgroup | no walk of the wakeup chain, so the parts do not add up to one command's wall time |
| Perfetto, `perf sched timehist` | thread states and wakeups from a system-wide trace | analysis by hand; no container view; no DNS or per-waiter block I/O |
| Inspektor Gadget | container-aware eBPF gadgets for Kubernetes | no start-up critical path |
| Tracee, Tetragon, Falco | security event tracing | not latency attribution |
| Parca, Pixie | continuous on-CPU profiling | no off-CPU time: runc's traced wall time is 32.2% blocked and 12.1% run-queue wait (medians, [results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)) |
| `systemd-analyze critical-chain` | a critical path | over systemd units only |
| gVisor `runsc trace` | events inside one sandbox | one runtime, guest side only |

## 2. Components and interfaces

sandbox-trace is one Go binary with five commands. The rest of the repo is
the BPF source, tests, experiment scripts, evidence, the dev VM and CI.

| Component | Code | Runs as | Interface | State |
|---|---|---|---|---|
| CLI | `cmd/sandbox-trace` | the caller; `run` and `check` need the privileges of §10.2 | argv, exit code, stdout, stderr (§2.1) | built |
| Launcher and shim | `internal/collect/collect.go` | the tool; the shim is the same binary, in the launch cgroup | clone3 `CLONE_INTO_CGROUP`, two pipes, signals (§2.4) | built |
| Kernel probe and decoder | `internal/probe` (`bpf/trace.bpf.c`), `internal/event` | kernel, loaded with `bpf(2)`; the decoder in the tool | maps, two ring buffers, 64-byte records (§2.3) | built |
| Readers, memory sampler, cgroup helpers | `internal/collect`, `internal/cgroups` | goroutines in the tool | the rings; `memory.current` every 5 ms; `open_by_handle_at` (§2.4) | built |
| Capture | `internal/capture` | any OS | gzip JSON, version 1 (§5) | built |
| Analyzer | `internal/analyze` | any OS | `Report`, text, JSON, Perfetto (§6 to §9) | built |
| Syscall names | `internal/syscalls`, from `scripts/gen-syscalls.sh` | any OS | `Name(arch, nr)`, else `sys_<nr>` | built |
| DNS stub | `tools/dnsstub` | `validate.sh`; its unit tests check the message encoding | UDP on loopback only, `127.0.0.1:18141` | built |
| Experiment scripts | `scripts/*.sh` | root, in a test VM (`gen-syscalls.sh`: no root; `vm-provision.sh` calls `sudo` itself) | env vars, files under results/ (§11) | built |
| Dev VM | `vm/sandbox-trace.yaml` | Lima `vz` | SSH on `127.0.0.1:18140`, no port forwards | built |
| CI | `.github/workflows/ci.yml` | GitHub-hosted runners | jobs and the required `test` check (§2.5) | built |
| Release | `release.yml` | a GitHub runner, on the owner's `v*` tag | binaries, `SHA256SUMS`, attestations (§12) | designed (milestone 7, #70) |

### 2.1 Command line

| Command | OS | Reads | Writes | Exit |
|---|---|---|---|---|
| `run [flags] -- <cmd> [args...]` | Linux | flags; the command inherits stdin | the text report on stdout; the command's stdout and stderr, and `sandbox-trace:` notes, on stderr; the files the flags name | table below |
| `analyze [flags] <capture.json.gz>` | any | a capture; flags go first | the text report; `-json` and `-perfetto` files | 0; 1 on error; 2 on a bad flag |
| `check` | Linux | BTF, cgroupfs, the probe | one line per requirement, then the kernel and irq-check lines | 0 when every requirement is OK, else 1; 2 on a bad flag |
| `redact <in> <out>` | any | a capture | a copy with each argument after argv[0] as `<redacted>` | 0; 1 on error; 2 on a bad flag |
| `version` | any | build info | `sandbox-trace <module version>` | 0 |
| `__sandbox-trace-shim <cmd>` (hidden) | Linux | fd 3 (release) | fd 4 (ready) | execs the command |

No command, or an unknown one, prints the usage on stderr and exits 2
(`main.go:57-86`). Off Linux, `run` and `check` return an error.

| `run` flag | Default | Meaning | Rejected |
|---|---|---|---|
| `-record file` | none | save the capture (§5) | a path it cannot write, before the command runs |
| `-json file`, `-perfetto file` | none | the full report as JSON; thread states and the critical path as Chrome trace JSON (§9) | as above |
| `-hooks list` | `sched,syscalls,faults,block,dns` | hook groups to attach; `sched` is always on | an unknown name |
| `-dns-port n` | 53 | the UDP port that counts as DNS | 0, and above 65535 |
| `-mem-interval d` | 5ms | `memory.current` sampling; negative turns it off | 0 |
| `-wakeup-bytes n` | 262144 | pending bytes that wake the reader; 0 wakes it for every record | 64 MiB or more |
| `-duration d` | 0: until the command exits | stop tracing after d; the command keeps running | negative |
| `-kill-leftovers` | off | at the end, `cgroup.kill` the launch cgroup and remove it | |
| `-redact` | off | keep only argv[0] of the command in every output | |
| `-notrace` | off | the same launcher with no probe: the overhead baseline | |
| `-top n`, `-timeline n` | 10, 40 | rows per table, timeline marks; `analyze` takes these and the two file flags | below 1 |

Sources: `run_linux.go:27-63`, `analyze.go:22-39`. **Designed:**
`-max-events` on `run` and `analyze` (milestone 2); `-cgroup` and `-user`
on `run` (milestone 3).

| `run` exits with | When | Evidence |
|---|---|---|
| the command's code | the command exited | `exit 3` gives 3 ([results/exit-status.txt](../../results/exit-status.txt)) |
| 128 + the signal number | a signal killed the command | `kill -9` gives 137 (same file) |
| 0 | `-duration` stopped tracing first | `run_linux.go:108`; no CLI test yet |
| 125 | sandbox-trace failed: a bad flag value, missing privileges, a probe that does not load, an output it cannot write, a command it cannot start | `-dns-port 0` and a bad `-record` path give 125, and the command does not run ([results/exit-status.txt](../../results/exit-status.txt), [results/output-paths.txt](../../results/output-paths.txt)) |
| 2 | a flag does not parse; `-h` exits 0 | `flag.ExitOnError`; TestUsage covers `-h`; no test covers exit 2 |

### 2.2 Files and formats

| File | Written by | Format | Version | Mode |
|---|---|---|---|---|
| capture (`-record`) | `run`, `redact` | gzip of one JSON object `{meta, cgroups, events, mem}` (§5) | `meta.version` 1; `analyze` rejects others | 0600 |
| JSON report (`-json`) | `run`, `analyze` | one JSON object, 34 top-level keys (§9.2) | none; `format_version` 1 from milestone 5 | 0600 |
| Perfetto export (`-perfetto`) | `run`, `analyze` | Chrome trace-event JSON (§9.3) | none; versioned in milestone 5 | 0600 |
| text report | stdout | the sections of §9.1; golden `internal/analyze/testdata/runc-true.txt` | none | n/a |
| results/ files | scripts, or by hand | hand-written files: `#` lines on the setup, then `$ <command>` and its output ([results/version.txt](../../results/version.txt)); script outputs: raw reports and summaries, such as [results/runtimes/runc-10.txt](../../results/runtimes/runc-10.txt), until the #24 header lands | the #24 header from milestone 2 | in the repo |

Files are written before the text report, so a closed stdout cannot stop
them ([results/output-paths.txt](../../results/output-paths.txt)). Mode
0600 is set before an existing file is emptied, so a failed chmod leaves
the old file as it was (`capture.go:99-119`). TestCreateChmodFails
(`capture_test.go:86`) checks this, and `make all` passes it
([results/checks.txt](../../results/checks.txt)).

### 2.3 Kernel interface

| Map | Type | Size | Key, value | Use |
|---|---|---|---|---|
| `tracked` | HASH | 65,536 | tid, u8 | tasks to record: fork adds the child, the final switch removes it |
| `events` | RINGBUF | 64 MiB | records | every record except new cgroups |
| `new_cgroups` | RINGBUF | 64 KiB | cgroup id | the first time a tracked task runs in a cgroup; always wakes its reader |
| `cgroups_seen` | HASH | 4,096 | cgroup id, u8 | cgroups already sent |
| `lost` | PERCPU_ARRAY | 1 | count | failed reserves in `events` |
| `full` | PERCPU_ARRAY | 3 | counts | failed inserts into `tracked` and `bio_inflight`; failed inserts into `cgroups_seen` or reserves in `new_cgroups` (`trace.bpf.c:158-170`) |
| `fault_start` | HASH | 65,536 | tid, start ns | open page faults |
| `bio_inflight` | HASH | 16,384 | request pointer, issuer | block requests in flight |

Maps: `trace.bpf.c:61-126`. The loader sets `dns_port` (53),
`wakeup_bytes` (256 KiB) and, on x86-64, the kallsyms addresses of
`pcpu_hot`, `__preempt_count` and `__per_cpu_offset` (`probe.go:101-128`).
A record is `struct event`, 64 bytes, little endian: `ts` (CLOCK_MONOTONIC
ns), `cgid`, `a` and `b` as u64 at 0, 8, 16 and 24; `type`, `tid`, `pid`
and `arg` as u32 at 32 to 44; `comm[16]` at 48 (`trace.bpf.c:30-56`,
`event.go:41-92`). Exec adds `filename[128]`: 192 bytes.

| Type | `tid`, `pid`, `comm`, `cgid` | `arg` | `a` | `b` |
|---|---|---|---|---|
| 1 fork | the parent | child tid | child's PID namespace inode | child tgid |
| 2 exec, plus the file name | the new tid | the old tid | PID namespace inode | |
| 3 exit | the task | | exit code | |
| 4 switch | the task switched out | next tid | `prev_state` | 1 if preempted |
| 5 wakeup | the waker; the interrupted task if in irq context | wakee tid | 1 for a new task | 1 if in irq context |
| 6 sys_enter, 7 sys_exit | the task | | syscall number; return value | |
| 8 fault | the task | fault flags | start ns | `vm_fault_t` |
| 9 bio | the issuer, not the completing task | op | issue ns | bytes |
| 10 dns | the task | | 0 query, 1 response | bytes |

### 2.4 Process, file and cgroupfs interfaces

| Interface | Used by | What happens |
|---|---|---|
| `/proc/self/exe __sandbox-trace-shim <cmd>` | launcher | starts the shim with clone3 `CLONE_INTO_CGROUP` (Go's `UseCgroupFD`) |
| pipes on fd 3 (release) and fd 4 (ready) | launcher, shim | one byte each way |
| SIGINT, SIGTERM | the caller | the first goes on to the command; a later one kills it |
| `/sys/fs/cgroup/sandbox-trace-<pid>`, or `-2` to `-100` | launcher | `mkdir` 0755 at the start, `rmdir` at the end |
| its `cgroup.procs` and `cgroup.kill` | launcher | read when the remove fails; `-kill-leftovers` writes `1` |
| `memory.current` of each named cgroup | sampler | read every `-mem-interval` |
| `open_by_handle_at` on the cgroupfs root (`FILEID_KERNFS`) | sampler | names a cgroup by id; needs `CAP_DAC_READ_SEARCH`, else a cgroupfs walk (`cgroups_linux.go:13-41`) |
| `/sys/fs/cgroup/cgroup.subtree_control` | `check`, `run` | is the memory controller on |
| `/sys/kernel/btf/vmlinux` | `check`, `run`, loader | CO-RE relocations |
| `/proc/kallsyms` | loader, x86-64 only | addresses for the irq check (§4) |

**No network (not checked).** From reading the code, the tool opens no
socket. No test under results/ shows it yet. Two test listeners exist.
`tools/dnsstub` binds only a loopback address and refuses any other
(`tools/dnsstub/main.go:53-56`). TestDNSQueryAndResponse listens on
`127.0.0.1:18142` (`collect_test.go:581-582`).
The VM forwards no guest port, and its SSH listens on `127.0.0.1:18140`
([results/vm/port-forwards.txt](../../results/vm/port-forwards.txt)).

### 2.5 Build and CI

With `GOPROXY=direct`, `make all` runs lint (gofmt, `go mod tidy -diff`,
vet, staticcheck, shellcheck, govulncheck), `go test -race` and the build.
`make integration` runs the root test binaries with `-race`. Both pass in
the VM ([results/checks.txt](../../results/checks.txt),
[results/integration.txt](../../results/integration.txt)).
`make generate` rebuilds the BPF objects with clang and bpftool.

**Dev VM.** On a Mac, development uses the Lima VM in
[vm/sandbox-trace.yaml](../../vm/sandbox-trace.yaml), with SSH on
127.0.0.1:18140 and no port forwards
([results/vm/port-forwards.txt](../../results/vm/port-forwards.txt)).
Clone the repo into the directory on its `mounts:` line (#73). For
measurements, set `nestedVirtualization: false` before `limactl create`
(#74): nesting makes every kernel clock read slow (§10.3).

```sh
limactl create --name=sandbox-trace vm/sandbox-trace.yaml && limactl start sandbox-trace
limactl shell sandbox-trace                        # then cd to the clone
./scripts/vm-provision.sh                          # runc, crun, runsc, bpftrace, clang, go
make all                                           # lint, test -race, build
make integration                                   # root-only end-to-end tests
```

CI runs on pushes to `main`, pull requests, by hand and weekly. The token
is `contents: read`, and actions are pinned by commit (`ci.yml`).

| Job | Runners | Runs | Needed by `test` |
|---|---|---|---|
| unit | ubuntu-26.04, ubuntu-26.04-arm | `go vet`; `go test -race -count=1` | yes |
| integration | ubuntu-26.04-arm, ubuntu-24.04-arm | `sudo sandbox-trace check` and the root test binaries; any `--- SKIP` fails | yes |
| integration-amd64 | ubuntu-26.04 | the same on x86-64 | no; yes from milestone 2 |
| macos | macos-26 | vet, `go test -race`, `analyze` of the golden capture | yes |
| test | ubuntu-26.04 | passes only if every needed job passed; the `main` ruleset requires it | n/a |
| lint | ubuntu-26.04 | `make lint`; a mascot rebuild must change nothing | no; the ruleset requires it |
| CodeQL | GitHub's default setup | code scanning | no |

CI run 46585890534 at `b27f815` passed all 8 jobs
([jobs.txt](../../results/ci/46585890534/jobs.txt)). Excerpts of its
three integration logs sit next to that file. The `main` ruleset requires
`test` and `lint`, and CodeQL's default setup covers actions, go and
python ([results/github-settings.txt](../../results/github-settings.txt)).

**Designed jobs:** quickstart (milestone 2, §12), runtimes (3), validate,
kernels and results (4; `results` will run `make results` and fail on a
diff, #25) and bpf-objects (5). `test` will need each of them from its
milestone (§15). The release workflow is designed too (7). From milestone 2,
the weekly run will fuzz FuzzCaptureRead, FuzzEventDecode and FuzzAnalyze
for 1 h each (3 h in total; §5).

## 3. Launcher and process tracking (follow the tree from a shim)

**Built** (`internal/collect/collect.go`):

1. Load the probe before the launch, so no fork is missed. Catch SIGTERM,
   and SIGINT unless it was ignored at start, so the cleanup always runs
   (`collect.go:384-393, 163-172`).
2. Create `/sys/fs/cgroup/sandbox-trace-<pid>`, or `-2` to `-100` if an
   earlier run left that name (`collect.go:126-142`). Its inode is
   `meta.launch_cgroup`.
3. Start `/proc/self/exe __sandbox-trace-shim <cmd>` in it with clone3
   `CLONE_INTO_CGROUP`. The shim inherits stdin; its stdout and stderr go
   to sandbox-trace's stderr. It finds the command on `PATH`, writes the
   ready byte on fd 4 and blocks on fd 3 (`collect.go:72-92, 204-208`).
4. Track the shim's pid. Start the event reader, the new-cgroup reader
   and the memory sampler (`collect.go:397-427`).
5. StartNS is CLOCK_MONOTONIC just before the release byte. The shim execs
   the command with sandbox-trace's environment, and each fork of a tracked task
   adds the child in the kernel (`trace.bpf.c:277-280`).
6. EndNS is when `wait()` returned. Flush the rings, read the `lost` and
   `full` counters, name the remaining cgroups, remove the launch cgroup
   and close the probe (`collect.go:220-246, 429-463`).

- **Why the process tree, not a cgroup.** A start spans the runtime's
  host-side processes and the container's cgroup, and runtimes move tasks
  between cgroups mid-start. Following forks from one root covers both for
  daemonless runtimes: runc, crun, runsc, and podman with conmon
  (DECISIONS 3). All 45 starts of the runtimes pass explained 100.0%
  ([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)),
  and each container cgroup was named and sampled
  ([results/cgroup-checks.txt](../../results/cgroup-checks.txt)). No podman
  start has been traced yet (#61, milestone 2).
- **Why a ready/release handshake.** Tracking starts before the command
  can fork, and the shim's Go start-up stays outside the window
  (DECISIONS 4). Inside the window, the launcher still adds the
  `sandbox-trace` kind: median 0.9% of runc's traced wall time, 3.2% of
  crun's and 0.6% of runsc systrap's
  ([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)).
  The probes' cost is in the other kinds: traced against untraced medians
  were x1.05 for runc, x1.00 for crun and x1.25 for runsc systrap in the
  same file (§11.6). DECISIONS 4 also cites "66.9 ms to 0.9 ms", which no
  file shows (#89).
- **Why the shim is the tool's own binary.** Nothing else to install. The
  shim must exec on its leader thread, because the probe tracks only its
  pid, so `init` locks the OS thread (`collect.go:66-70`).
- **Why a launch cgroup.** It keeps the runtime's host side apart from
  this tool and from the caller's session. The report lists it first, as
  `[launch]`
  ([results/check/kernel-7.0-arm64.txt](../../results/check/kernel-7.0-arm64.txt)).
- **Signals, `-duration` and leftovers.** The first SIGINT or SIGTERM goes
  to the command, and a later one kills it. The capture keeps its events
  and the launch cgroup is removed (TestRunInterrupted). No CLI test sends
  a signal, so no file shows the report or the output files after one.
  At the `-duration` mark the tool detaches the hooks, drains the rings
  and drops later records; the command keeps running
  (`collect.go:430-448`). `Run` returned 0.49 to 0.60 s after the last
  signal, and 0.59 s and 2.09 s after the two `-duration` stops, the
  second with the busy tree
  ([results/integration.txt](../../results/integration.txt)). Processes
  left in the launch cgroup get a warning with their PIDs at once. A busy
  cgroup with no PID listed is retried for up to 100 ms, while a task
  exits (`collect.go:225-246`). `-kill-leftovers` writes `cgroup.kill`
  and waits up to 5 s.

**What it can't see.** Work that a daemon does for the command, as in
`docker run`, is not on the tree. By the rules of §6 it would show as
`blocked` waits named after the daemon. No daemon start has been traced.

**Not built yet: every event stays in memory** (`collect.go:313-327`). In
TestDuration, the busy tree kept 1,176,597 events in a 500 ms window
([results/integration.txt](../../results/integration.txt), lines 48 and
51). **Designed, milestone 2:** `-max-events n` will stop tracing the
way `-duration` does, and both reports will say
`stopped: event budget (<n> events) at +<t>`. Its default will come from
a measured peak per kept event, so that a run, final analysis included,
stays under 1 GiB.

**Designed, milestone 3: daemons and users.** A spike will seed
`tracked` by hand with every thread in containerd's cgroup and trace 5
`ctr run` starts; a no-go drops Docker and containerd from v1. On a go,
`-cgroup <path>[,...]` will add every thread of those cgroups to
`tracked` before the release (#43). `-cgroup docker` and
`-cgroup containerd` will find the daemons' cgroups in
`/proc/<pid>/cgroup`. `-user <user>` will start the command with that
uid and gid (#66). Gates: §15.

## 4. Kernel probe (filter and timestamp only)

**Built.** One CO-RE program, compiled for arm64 and x86-64 by bpf2go.
Every program is `tp_btf`, `fentry` or `fexit` (`probe.go:243`).

| Group | Programs | Required | Kernel needs | Attaches on |
|---|---|---|---|---|
| sched | tp_btf `sched_process_fork`, `sched_process_exec`, `sched_process_exit`, `sched_switch`, `sched_waking`, `sched_wakeup_new` | yes | `sched_switch` with `prev_state` (5.18+) | arm64 6.1, 6.8, 7.0; x86-64 and arm64 7.0 (CI) |
| syscalls | tp_btf `sys_enter`, `sys_exit` | no | | arm64 6.1, 6.8, 7.0; x86-64 and arm64 7.0 (CI) |
| faults | fentry and fexit `handle_mm_fault` | no | on arm64, `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS` | arm64 6.8, 7.0; x86-64 and arm64 7.0 (CI) |
| block | tp_btf `block_io_start`, `block_io_done` | no | 6.5+ | arm64 6.8, 7.0; x86-64 and arm64 7.0 (CI) |
| dns | fentry `udp_sendmsg`, `udpv6_sendmsg`; fexit `udp_recvmsg`, `udpv6_recvmsg` | no | as faults | arm64 6.8, 7.0; x86-64 and arm64 7.0 (CI) |

Sources: [results/check/kernel-7.0-arm64.txt](../../results/check/kernel-7.0-arm64.txt),
[results/kernels/6.8-arm64.txt](../../results/kernels/6.8-arm64.txt),
[results/kernels/6.1-arm64.txt](../../results/kernels/6.1-arm64.txt), and
for CI, the `check` lines of the three integration logs in
[results/ci/46585890534/](../../results/ci/46585890534/).

- **Tracking.** A record is kept only for a tid in `tracked`
  (`trace.bpf.c:175-178`). A fork by a tracked task adds the child. A
  non-leader exec moves tracking to the new tid. The final switch
  (`TASK_DEAD`) drops the tid, so a reused tid is not picked up
  (`trace.bpf.c:277-310, 362-365`; from reading the code, no test under
  results/ yet).
- **Why each group loads on its own.** A `tp_btf` or `fentry` program
  binds its target at load time. So the maps load first, and then each
  group loads and attaches against them (`probe.go:179-226`). A sched
  failure is fatal and prints the verifier log. Another group's failure
  goes to `missing`, and the report warns. On Debian 12's 6.1,
  `run -- /bin/true` exits 0 with that warning
  ([results/kernels/6.1-arm64.txt](../../results/kernels/6.1-arm64.txt)).
- **Why `sched_waking` names the waker.** It runs in the waker's context.
  `sched_wakeup` can run later on the target CPU from an IPI, where the
  current task is unrelated (DECISIONS 7).
- **Wakeups from irq context.** Each wakeup carries a flag: the preempt
  count masked with NMI, HARDIRQ and SOFTIRQ_OFFSET
  (`trace.bpf.c:244-267`). arm64 reads `current->thread_info`. x86-64
  reads a per-CPU variable, `pcpu_hot.preempt_count` on 6.2 to 6.14 and
  `__preempt_count` otherwise, at its kallsyms address plus
  `__per_cpu_offset[cpu]`. Hidden addresses turn the check off, and the
  report warns (`probe.go:130-177`; from reading the code, until the
  milestone 4 kptr_restrict=2 leg checks it). They are not `__ksym` externs,
  because cilium/ebpf v0.22.0 then fails the whole load (DECISIONS 7).
- **Evidence for the irq check.** arm64: the irq-busy case gets 200.06 ms
  of `blocked: clock_nanosleep (woken by irq)` next to a busy loop on the
  same CPU ([results/validation/irq-busy.txt](../../results/validation/irq-busy.txt)).
  x86-64: in CI job integration-amd64, on 7.0.0-1020-azure at `b27f815`,
  `check` printed `irq-context wakeups detected`
  ([results/ci/46585890534/integration-amd64.txt](../../results/ci/46585890534/integration-amd64.txt)).
  That line means that the kallsyms addresses were found, so the irq check
  is on (`check.go:65-72`, `probe.go:133-177`). No irq-context wakeup was
  checked on x86-64 (#10, milestone 4).
- **Why batched reader wakeups.** `submit` forces a wakeup only when
  256 KiB are pending, and `Flush` drains the rest at the end
  (`trace.bpf.c:128-141`; DECISIONS 8). A forced wakeup on every record
  (`-wakeup-bytes 0`) cost x2.75 on a runc start, against x1.12 batched
  ([results/wakeup/runc-true.txt](../../results/wakeup/runc-true.txt)).
- **Why a second ring for new cgroups.** A crun container cgroup is
  active for only 1.4 to 2.3 ms (the `[sandbox]` lines of `crun-*.txt` in
  [results/runtimes/](../../results/runtimes/)), and crun's 2,024 to 2,053
  records per start stay under the 256 KiB that wake the main reader
  (DECISIONS 12). So the first sight of a cgroup goes to `new_cgroups`,
  which always wakes its reader (`trace.bpf.c:152-173`).
- **Cost.** About 0.5 µs per traced syscall: a 400k-syscall `dd` takes
  x3.44 with every hook, and (300.3 − 87.4) ms / 400,000 = 0.53 µs.
  `-hooks sched` stays at x0.96 there
  ([results/overhead/syscalls-400k.txt](../../results/overhead/syscalls-400k.txt)).
  A runc cold start gave x1.11, but `-hooks sched,syscalls` gave x1.33 in
  the same pass
  ([results/overhead/runc-true.txt](../../results/overhead/runc-true.txt)),
  so these runs do not separate the runc cost from noise (§11.6). These
  are VM numbers (§10.3). **Designed, only if milestone 4's PC run
  fails x1.25 (#54):** syscalls that do not block will be summed in the
  kernel (milestone 5).
- **Why the compiled objects are committed.** Builds need no clang
  (DECISIONS 16). The 45 runtimes reports record BPF SHA-256 `abc3034e…`,
  the hash of the committed `internal/probe/trace_arm64_bpfel.o`. **Not
  built yet:** no check against `trace.bpf.c` (#82, milestone 5).

**Limits.** The kernel counts lost records per CPU, not per thread:
`lost_records` has no producer yet (`capture.go:49-51`; #21). A failed
insert into `fault_start` is not counted in `full` (`trace.bpf.c:440`).
Records carry no CPU number, so there are no CPU tracks (DECISIONS 26).
The map sizes are fixed; a full map warns but does not stop the run.

## 5. Event model and capture format (gzip JSON, version 1)

- **Why one fixed record.** One decoder and one test (DECISIONS 9). The
  size does not matter at start-up scale. A runc start has 9,248 to 10,039
  records, crun 2,024 to 2,053, and runsc systrap 20,735 to 38,172 (the
  `events` field of each report in
  [results/runtimes/](../../results/runtimes/)). So DECISIONS 9's "~10k
  events per start" holds for runc only.
- **Decode.** A record that is too short, has an unknown type or is a
  short exec record wraps `ErrBadRecord`. The reader counts it in
  `skipped` and goes on (`event.go:61-92`, `collect.go:313-327`).
  `skipped` above 0 means the object and the decoder are out of sync.
- **One clock.** The probe stamps records with `bpf_ktime_get_ns`, and the
  launcher and the sampler read CLOCK_MONOTONIC (`collect.go:94-98`).
- **Capture** (`capture.go:17-88`). `meta` has 23 keys, from the version,
  command and window to the counters, hook groups, build, BPF SHA-256 and
  the tool's pid. `events` use the keys `ts`, `t`, `tid`, `pid`, `arg`,
  `cg`, `a`, `b`, `c` and `f`. `mem` holds `{ts, cg, b}` samples, and
  `cgroups` maps each id to its path.
- **Why gzip JSON.** It is diffable after `gzip -dc`, small enough to
  commit, and a real capture makes a regression test (DECISIONS 13). The
  repo commits 137 captures under results/, and TestRealCapture replays
  `internal/analyze/testdata/runc-true.json.gz`.
- **Compatibility.** `Read` rejects any version but 1. Missing keys
  decode as zero, so older captures still load (`capture.go:193-196`),
  and their build shows as `unknown`
  ([results/version.txt](../../results/version.txt)).

**Not built yet: decoding has no limits.** `capture.Read` decodes the
whole file, with no limit on size or event count, and checks the version
only after that (`capture.go:187-200`). No fuzz target covers it. This
matters because the Wrong attribution issue form asks strangers to attach
captures.

**Designed, milestone 2: capture limits.** `Read` will check the version
first, stop past an event-count limit and a decompressed-size limit, and
name the limit in its error. The default event limit will equal `run`'s
default `-max-events`, so a capture written at the default budget loads
with the `analyze` defaults. FuzzCaptureRead, FuzzEventDecode and
FuzzAnalyze will run for 1 h each (3 h in total) in the weekly CI run
(§2.5). On every pull request, the unit job's `go test` will run only
their seed corpora. A streaming capture v2 is out of scope (#42, §16).

## 6. Thread states and critical path (follow the waker)

**Built.** `build` replays the records in time order into a history per
thread: Running, Runnable, Blocked, Dead, or Unknown where data is missing
(`internal/analyze/model.go:14-24, 241-516`). Only the root and the
threads that tracked threads forked get histories.

- **fork:** the child is Blocked until its `wakeup_new`. Same tgid: it
  joins the parent's process.
- **wakeup:** ends a Blocked stretch and records the waker's process and
  name, its tid if it is traced, and the irq flag. A waking that comes
  while the target still runs is kept for its next sleep
  (TestWakeBeforeSwitchOut).
- **switch:** `TASK_DEAD` gives Dead; preempted or `prev_state` 0 gives
  Runnable; anything else gives Blocked. A switch-in from Blocked with no
  wakeup is Unknown when a dropped wakeup may explain it, but only when the
  capture's `lost_records` names the dropped record. No code records it
  until #21 (milestone 4).
- **exec:** a non-leader exec hands the history to the new tid. The shim's
  `execve` counts as the command's.
- **Spans:** syscalls, faults and block requests per thread; DNS windows
  per process, opened by a query from any thread and closed by an answer
  read on any thread (`model.go:101-132`).

The critical path explains `[start, end)` from the root thread
(`critpath.go:80-145, 239-259`):

1. Time before a thread was born goes to its parent, up to the fork.
2. Running time is `cpu: user`, `cpu: syscall` with the syscall's name, or
   `page fault`.
3. Runnable time is `run-queue wait`.
4. A wait that a tracked thread ended is explained by that thread over the
   same interval, recursively, up to 1,000 levels.
5. A wait that sandbox-trace ended is `sandbox-trace: release`. The shim's
   `execve` waiting for its own Go threads is `sandbox-trace: shim`.
6. A wait whose cause a dropped record hides is `unknown`, but only when
   the capture's `lost_records` names the dropped record. No code records
   it until #21 (milestone 4).
7. A wait that anything else ended gets a label from §7.
8. After the root's process is gone, the rest is `sandbox-trace: reap`.

- **Why follow wakers, not per-thread sums.** Per-thread sums count
  parallel threads more than once, and they do not say which wait held up
  the command. The walk tiles the wall time, so a gap shows as `unknown`
  (DECISIONS 6). DECISIONS 6 cites numbers that its source,
  [results/proto/coldstart-runc.txt](../../results/proto/coldstart-runc.txt),
  does not show (#89).
- **Evidence.** TestRandomPartition checks the tiling on 300 random
  schedules (`analyze_test.go:1500-1502`). TestCycleTerminates stops on a
  waker cycle. TestRealCapture replays a recorded runc start. `make all`
  runs them ([results/checks.txt](../../results/checks.txt)).
- **Explained and specific.** `explained` counts every kind but
  `unknown`; `specific` also leaves out `blocked` (`report.go:249-260`).
  Median `specific`: runc 67.8%, crun 97.8%, runsc systrap 93.0%
  ([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)). A
  low share can be right: `sleep 0.2` is almost all
  `blocked: clock_nanosleep (woken by irq)`
  ([results/validation/sleep.txt](../../results/validation/sleep.txt)).
- **Ready path.** A second walk starts at the first exec in a PID
  namespace other than the root's, tiles `[start, start+ready)`, and is
  summed by kind (`report.go:261-269`). **Limit:** for runsc, that exec
  is runsc itself, so its ready time does not compare with runc's or
  crun's ([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt); #98).

**Limits.** *Relays:* the waker is the task that called `try_to_wake_up`.
When it only relays a futex or a lock, the path follows the relay. Go
daemons relay wakeups, so milestone 3 will add chain, poll, spin and mutex
relay cases (#9). *Depth:* chains deeper than 1,000 waits end in the
blocked label (`critpath.go:46-48`). *Lost records:* until #21, only lost
context switches show as `unknown`, and the report warns that other lost
records can leave a wrong cause (`text.go:138-143`; no results/ report
shows this warning yet).

## 7. Attribution categories (nine kinds that tile the wall)

| Kind | When | Detail | Ground truth (§11.1) |
|---|---|---|---|
| `cpu: user` | on a CPU, not in a syscall or fault | | `cpu`: PASS |
| `cpu: syscall` | on a CPU inside a syscall | the syscall | `blockio-buffered`: FAIL |
| `page fault` | in `handle_mm_fault`, on a CPU or blocked | `on-cpu`, `blocked`, `blocked on I/O` | `majorfault`: PASS |
| `run-queue wait` | runnable, not running | | `runq`: PASS |
| `block I/O wait` | blocked while its own block request is in flight | the syscall | `blockio-direct`: PASS |
| `DNS wait` | blocked while a DNS query of its process is outstanding | the syscall | `dns`: PASS |
| `blocked` | blocked, woken by an irq or a task outside the tree, with no other label | the syscall and the waker | `sleep`, `irq-busy`: PASS |
| `sandbox-trace` | the tool's release, shim and reap | `release`, `shim`, `reap` | none; median 0.6% to 3.2% of wall in the runtimes pass ([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)) |
| `unknown` | no data: a gap; or time that a dropped record hides, but only when the capture's `lost_records` names the dropped record (no code records it until #21, milestone 4) | | TestGapIsUnknown, TestLostRecordsAreUnknown |

**How a wait that nobody in the tree ended gets its label**
(`critpath.go:217-237`). The walk looks at what the thread was doing when
it went to sleep, in this order:

1. A DNS query of its process was outstanding: `DNS wait: <syscall>`.
2. It slept in a page fault: `page fault: blocked on I/O` if its own block
   request overlapped the wait, else `page fault: blocked`.
3. Its own block request was in flight: `block I/O wait: <syscall>`.
4. It slept in a syscall: `blocked: <syscall>`. Else: `blocked`.

A query sent during the wait and still open at its end makes the rest of
the wait `DNS wait` (`critpath.go:127-135`). Detail rows name the waker,
as in `blocked: clock_nanosleep (woken by irq)`.

- **Why DNS is UDP to one port, outstanding per process.** No uprobes
  into each container's libc (DECISIONS 10). A Go program can send on one
  thread and wait on another, so the wait is tracked per process. The dns
  case gets 50.49 ms against a stub that answers after 50 ms
  ([results/validation/dns.txt](../../results/validation/dns.txt)). In
  its capture, one thread (tid 46659) sends the query and reads the
  answer ([dns.json.gz](../../results/validation/dns.json.gz)). So no
  results/ file shows a query and its answer on two threads, as
  DECISIONS 10 says for Go's resolver.
- **Why block I/O is keyed by request.** Completion runs in irq context,
  so the issuer is the task current at `block_io_start` (DECISIONS 11;
  `trace.bpf.c:469-518`).

**Limits:**
- Writeback and readahead that kworkers issue count as `blocked`, not as
  block I/O (#5, milestone 4).
- Run-queue wait is not split into idle-CPU delay, waits behind other
  tasks and waits behind sandbox-trace's own threads (#6, #27, milestone
  4). In a VM it also holds the time the host takes to run the vCPU. No
  controlled run measures that share.
- The buffered-read rule failed in its one run on the VM, and two
  reasons make a pass unlikely: the untraced sys time includes dd's
  start-up, which `cpu: syscall: read` does not, and tracing makes the
  wall longer (#111, #12, milestone 4). Even with its 4.05 ms of block
  I/O wait taken out of the wall, the read is only 56% of the rest (8.81 of
  15.71 ms,
  [results/validation/blockio-buffered.txt](../../results/validation/blockio-buffered.txt)).
- `ioctl(KVM_RUN)` shows as a plain `ioctl` (#60, milestone 6).
- irq and softirq time, cpu.max throttling, VM steal time, DNS over TCP
  and FUSE waits have no kind of their own (§16).

## 8. Per-cgroup and PID-namespace stats (all threads, not only the path)

**Built.** The report sums over every tracked thread, not only the
critical path (`report.go:438-634`). Each item counts in the cgroup and
the PID namespace its thread was in at that time.

| Stat | Per cgroup | Per PID namespace |
|---|---|---|
| threads, processes, critical-path time | yes | yes |
| on-CPU time; run-queue time, count and longest wait | yes | yes |
| page faults and major faults, with their time | yes | yes |
| syscalls: count, entry-to-exit time and its on-CPU part | yes | yes |
| block requests: count, bytes, time; DNS queries: count, total and longest wait | yes | yes |
| top 10 syscalls | yes | no |
| `memory.current`: first, peak, last, sample count; CPU and memory timelines in 40 buckets | yes | no |

- **Order.** The launch cgroup comes first, then the others by first
  activity. A cgroup gone before it could be named prints as
  `(gone before it could be named)` (`report.go:455-457, 617-625`).
- **PID namespaces** come from `task_active_pid_ns` in the task struct
  (`trace.bpf.c:216-226`). A memory sample has only a cgroup, so memory and
  the timelines stay per cgroup.
- **The sampler.** Every `-mem-interval` (5 ms), it reads `memory.current`
  of each named cgroup. When `new_cgroups` reports a cgroup, it names it
  on its own goroutine and samples it at once, so a slow lookup does not
  delay the other samples (`sampler.go`; DECISIONS 12). It skips `/` and
  `*.slice`.
- **Why poll `memory.current`.** It includes page cache and kernel memory,
  which matter for density (DECISIONS 12). In the runtimes pass, 45 of 45
  container cgroups were sampled, and no cgroup but those and the launch
  cgroups was. The first
  sample came 0.099 to 0.432 ms into the cgroup's active window
  ([results/cgroup-checks.txt](../../results/cgroup-checks.txt)).
- **What the overhead runs do not show.** They do not bound the sampler's
  cost. On runc and dd the rows without sampling were slower (x1.61
  against x1.11, x5.56 against x3.44), and on the bpftrace exec faster
  (x0.93 against x0.96)
  ([runc-true.txt](../../results/overhead/runc-true.txt),
  [syscalls-400k.txt](../../results/overhead/syscalls-400k.txt),
  [bpftrace-version-cold.txt](../../results/overhead/bpftrace-version-cold.txt)).
  The noise is larger than the cost, so DECISIONS 12's "costs nothing
  measurable" is not shown.

**Limits.** The peak is the largest sample, not `memory.peak` (#22). Root
tests check that samples exist (TestMemSamples, TestShortLivedCgroup;
[results/integration.txt](../../results/integration.txt)). No test checks a
sampled value or the peak (#22). For a cgroup with no samples, the report
prints one fixed guess, `(cgroup too short-lived or unnamed)`, also when
the memory controller is off (#23; `text.go:191`). A child forked with
`CLONE_INTO_CGROUP` counts in its parent's cgroup until its first syscall
or switch-out (#14). #22, #23 and #14 are in milestone 4.

## 9. Outputs (files first, mode 0600)

### 9.1 Text report

**Built** (`text.go:105-229`). The sections, in order:

1. The header: the command, its exit status, the kernel and arch; the
   recording build and BPF SHA-256; wall, explained, specific, the first
   exec in a new PID namespace, events, lost, skipped and map full.
2. Warnings.
3. The critical path by kind.
4. The ready path by kind.
5. The top items, with their wakers.
6. The path by process.
7. Per cgroup: memory, the top 5 syscalls and sparklines.
8. Per PID namespace.
9. The timeline: exec, the first exec in a new PID namespace, a fork into
   a new one, a cgroup change and exit.

Example: [results/runtimes/runc-10.txt](../../results/runtimes/runc-10.txt).
With `-notrace` it prints `wall ... (not traced)`. **Not built yet:** task
names, exec paths, cgroup paths and the command line are printed as they
are, control bytes included (§13).

### 9.2 JSON report

**Built** (`report.go:149-203`). 34 top-level keys. Eight are omitted
when empty: `exit_code` (absent while still running), `missing_hooks`,
`irq_check_off`, `still_running`, `alive_at_end`, `lost_threads`,
`ready_path` and `ready_by_kind`. `critical_path` holds every segment. The
scripts read `wall_ns`, `explained_pct`, `specific_pct`, `ready_ns`,
`by_kind`, `by_detail`, `ready_by_kind`, `lost_events` and `exit_code`.
**Not built yet:** no version key. **Designed, milestone 5:**
`format_version: 1` as the first key; `docs/json-report.md` will list
every key with its type, unit and when it is absent; a golden test will
fail when a key is renamed or removed and the version stays the same.

### 9.3 Perfetto export

**Built** (DECISIONS 26; `perfetto.go:48-119`). Chrome trace-event JSON for
ui.perfetto.dev, written from the analysis model. One track per thread
holds Running, Runnable, Blocked and Unknown slices; a Blocked slice
carries the syscall, the waker, and the waker's tid when the waker is
traced. One more track holds the critical path, as a made-up process with
pid 4194304 (2^22), sorted first. Times are µs with three decimals from
the release, because many segments are shorter than 1 µs. Slices are
clipped to the run window. The export needs a `Report` from `Analyze`,
since the JSON report has no thread histories. **Not built yet:** no loader has read
[results/perfetto/runc-10.json](../../results/perfetto/runc-10.json).
**Designed, milestone 5:** a pinned `trace_processor_shell` will load a
fresh export with 0 error or data-loss rows (#46), and the export will
carry `format_version` and the sandbox-trace version.

### 9.4 Redaction

**Built.** `run -redact` and `sandbox-trace redact in out` replace every
argument after argv[0] with `<redacted>` (`capture.go:90-97`). With
`-redact`, a marker argument appears 0 times in the capture, the JSON
report and the text report, and the capture and the JSON report are
root-owned 0600 ([results/redact.txt](../../results/redact.txt)). A
redacted capture still holds argv[0], task names, exec file names and
cgroup paths, and a cgroup path can hold a container id (SECURITY.md).
**Designed, milestone 5:** markers in the arguments (with `-redact`), the
environment, stdin and a file the command reads will each appear 0 times
in all four outputs.

### 9.5 What 1.x keeps (designed, milestone 5)

The CLI flags, the exit codes of §2.1, the JSON keys of `format_version`
1, and loading capture version 1. In 1.x, formats will only gain keys.

## 10. Platform support (Linux 6.1+, arm64 and x86-64, cgroup v2)

### 10.1 Kernels and arches

| Kernel and arch | Where | Result | Evidence |
|---|---|---|---|
| 7.0.0-38-generic, arm64 | Ubuntu 26.04, Lima VM | every hook attaches; the root tests pass (that file records no kernel, #24) | [results/check/kernel-7.0-arm64.txt](../../results/check/kernel-7.0-arm64.txt), [results/integration.txt](../../results/integration.txt) |
| 6.8.0-147-generic, arm64 | Ubuntu 24.04.5, Lima VM | every hook attaches; every command exits 0; `udp_recvmsg` takes 5 arguments, 7.0's takes 4 | [results/kernels/6.8-arm64.txt](../../results/kernels/6.8-arm64.txt) |
| 6.1.0-54-cloud-arm64 | Debian 12, Lima VM | only sched and syscalls attach; `run` exits 0 and warns; `check` exits 1; TestLoadMissingTarget and TestDNSQueryAndResponse fail | [results/kernels/6.1-arm64.txt](../../results/kernels/6.1-arm64.txt) |
| 7.0.0-1020-azure, x86-64 and arm64 | GitHub's ubuntu-26.04, ubuntu-26.04-arm and ubuntu-24.04-arm runners | CI run 46585890534 at `b27f815`: every `check` requirement line OK, the root tests pass. On x86-64, `check` printed `irq-context wakeups detected`: the kallsyms addresses were found, so the irq check is on. No irq-context wakeup was checked on x86-64 (#10) | [results/ci/46585890534/](../../results/ci/46585890534/) |
| x86-64 6.1, 6.8, 6.12, 7.0 | KVM guests in CI | designed | milestone 4 |
| x86-64 bare metal | the owner's PC | designed | milestone 4 (#56) |
| macOS | CI job `macos`; the Mac | `analyze`, `redact` and `version` work; `run` and `check` return an error | `run_other.go`, `main.go:73-80`; `analyze` on the Mac: [results/favordynmods/rcu-rows.txt](../../results/favordynmods/rcu-rows.txt) |

**Requirements:** BTF at `/sys/kernel/btf/vmlinux` and the BPF JIT;
cgroup v2 at `/sys/fs/cgroup`, with no v1 or hybrid hierarchy;
`CLONE_INTO_CGROUP` (5.7+), the BPF ring buffer (5.8+) and the 5.18+
`sched_switch`. `block_io_start` and `block_io_done` need 6.5+. On arm64,
`fentry` and `fexit` need `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`:
Debian 12's 6.1 lacks it, and 6.8 has it. So all hooks attach only on
6.5+. 6.1 is the oldest tested kernel and the v1 minimum.

`check` tests some of these the way `run` uses them
(`check_linux.go:24-89`). It stats the BTF file, checks with `statfs` that
`/sys/fs/cgroup` is cgroup2, reads `cgroup.subtree_control` for the memory
controller, creates and removes a cgroup, and loads the probe with every
hook group. No code checks the JIT or a kernel version. The 5.7, 5.8 and
5.18 minimums come from upstream kernel history only, and no kernel older
than 6.1 was tested. `check.go:12-16` holds only the hint that the
`kernel` line prints.

- **Why one object per arch.** bpf2go builds both objects from one source,
  with `-target arm64,amd64` (`gen.go:5`). Both objects are committed
  (DECISIONS 16). Syscall numbers differ per arch, so the capture records
  `arch`, and the analyzer names syscalls from generated tables.
- **Not built yet:** TestRealCaptureAmd64 skips, because no x86-64
  capture is committed (`analyze_test.go:1596-1600`).

### 10.2 Privileges

- Root through `sudo`, or a normal user with `CAP_DAC_OVERRIDE` plus
  `CAP_BPF` and `CAP_PERFMON`, or plus `CAP_SYS_ADMIN`. With either set on
  arm64 7.0, `check` and `run -- /bin/true` exit 0. `CAP_BPF` without
  `CAP_PERFMON` fails the program load, and `CAP_PERFMON` without
  `CAP_BPF` fails the memlock step
  ([results/check/caps-7.0-arm64.txt](../../results/check/caps-7.0-arm64.txt)).
  Without `CAP_DAC_OVERRIDE`, the `mkdir` of the launch cgroup fails
  ([results/check/kernel-7.0-arm64.txt](../../results/check/kernel-7.0-arm64.txt)).
  No x86-64 non-root run exists yet (#84, milestone 4).
- On x86-64 the irq check needs kernel addresses in `/proc/kallsyms`:
  `CAP_SYSLOG`, `kernel.kptr_restrict` 0 or 1, and `CONFIG_KALLSYMS_ALL`.
  Without them it is off, and the report warns (from reading the code;
  the milestone 4 kptr_restrict=2 leg will check it).
- The command runs with the tool's uid and full environment: as root under
  `sudo` (`collect.go:91, 204-207`). `-user` will land in milestone 3.

### 10.3 VMs and nested virtualization

- **Why the main measurements run without nesting.** With Lima's
  `nestedVirtualization: true`, the guest kernel boots at EL2 on the
  physical counter, and VZ traps every read of it (DECISIONS 14).
  `bpf_ktime_get_ns` then costs 1,087 to 1,506 ns, against 19 to 21 ns
  without
  ([results/vm/helpercost-nested.txt](../../results/vm/helpercost-nested.txt),
  [results/vm/helpercost-nonested.txt](../../results/vm/helpercost-nonested.txt)).
  `kvm-arm.mode=nvhe` does not help: 1,017 to 1,891 ns
  ([results/vm/helpercost-nested-nvhe.txt](../../results/vm/helpercost-nested-nvhe.txt)).
- **What nesting costs.** Tracing cost x1.30 on runc and runsc systrap
  and x1.74 on runsc KVM in the nested pass
  ([results/runtimes-nested/SUMMARY.txt](../../results/runtimes-nested/SUMMARY.txt)),
  against x1.00 to x1.25 in the main pass
  ([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)),
  whose files do not record the nested setting (#24). Only runsc's KVM
  platform needs nesting. From milestone 6 it will run on the x86 PC, on
  bare metal.
- **Not built yet:** `vm/sandbox-trace.yaml` ships
  `nestedVirtualization: true`, although AGENTS.md wants it off for the
  main measurements. Milestone 2 will make `false` the default (#74). The
  switch: `limactl edit sandbox-trace --set '.nestedVirtualization = false'`.
- **The shared Mac.** Its load is noted in §0. One untraced runc start
  took 691 ms against a 23.9 ms median
  ([results/overhead/runc-true.txt](../../results/overhead/runc-true.txt)).
  So v1 will gate overhead on the x86 PC only. Lima's own DNS listens on
  loopback ports outside 18140 to 18149
  ([results/vm/port-forwards.txt](../../results/vm/port-forwards.txt);
  #109, milestone 2).

## 11. Validation and experiments (ground truth before claims)

### 11.1 Ground truth

**Built.** `scripts/validate.sh` runs 8 workloads whose answer is known.
Each case has a pass rule on its JSON report, plus exit 0, explained at
least 99% and lost 0. The script exits 1 if any case fails
(`validate.sh:63, 159`). The bounds of the disk-dependent cases come from 5
untraced cold runs on the same machine. `validate.sh` passes no `-hooks`
flag, so every case gets `run`'s default: all five hook groups
(`run_linux.go:34`).

| Case | Workload | Rule | Result |
|---|---|---|---|
| sleep | `sleep 0.2` | at least 190 ms of `blocked: [clock_]nanosleep (woken by irq)` | 200.16 ms, PASS |
| irq-busy | `sleep 0.2` next to a busy loop on the same CPU | the same | 200.06 ms, PASS |
| cpu | a shell busy loop | `cpu: user` at least 95% | 99.5%, PASS |
| runq | 4 busy loops on 1 CPU | `run-queue wait` 65 to 85% | 74.8%, PASS |
| blockio-direct | `O_DIRECT` 4 KiB reads with gnudd | `block I/O wait` at least 50% | 53.9%, PASS |
| blockio-buffered | a cold buffered 64 MiB read | `cpu: syscall: read` within 15 points of the untraced sys share: 65 to 95% | 44.6%, FAIL |
| majorfault | a cold exec of `bpftrace --version` | fault and block wait at least the untraced bound, 19.5 ms | 20.75 ms (18.91 + 1.85, rounded parts), PASS |
| dns | a Go client against the loopback stub, which answers after 50 ms | `DNS wait` 45 to 55 ms | 50.49 ms, PASS |

Run on the arm64 VM, kernel 7.0.0-38-generic, 2026-12-01. The verdicts
come from
[results/validation/SUMMARY.txt](../../results/validation/SUMMARY.txt),
and the values from each case's report next to it, such as
[blockio-buffered.txt](../../results/validation/blockio-buffered.txt).
SUMMARY.txt cuts each value to one decimal instead of rounding it
(`validate.sh:58`), so it prints 44.5% for blockio-buffered's 44.6%. Each
case's report, JSON report and capture sit next to the summary.

**Why ground truth.** A partition that tiles the wall can still name the
wrong cause. Only a workload with a known answer shows which. **Not built
yet:** nothing shows that the rules fail on a wrong answer; the suite ran
once, on one machine; no CI job runs it (#3); it needs Ubuntu 26.04's
`gnudd`; no case checks futex or lock relays (#9). **Designed, milestone
4:** broken copies of each committed report must FAIL, 10 repeats must
give each case's required result, and CI will run the suite on both
arches and in KVM guests (§15).

### 11.2 Measurement rules

- Interleave the configs round-robin, so host noise hits all of them, with
  15 runs per config for cold starts. Run with nested virtualization off.
  The main runtimes pass is
  `RUNS=15 RUNTIMES='runc crun runsc-systrap' scripts/runtimes.sh`. The
  script's defaults are 10 runs and four runtimes. The fourth, runsc-kvm,
  needs `/dev/kvm`, which the non-nested VM lacks (`runtimes.sh:9, 24, 64`).
- Report medians and the ratio of medians against `run -notrace`
  (DECISIONS 15). The first baseline timed the untraced command from bash
  with `date +%s%N` (`git show a5083a3:scripts/overhead.sh`). Against it,
  every hook set of the bpftrace cold exec gave x0.71 to x0.93, so it
  flattered the tracer
  (`git show a5083a3:results/overhead/bpftrace-version-cold.txt`).
- **Designed:** the #24 header on every results/ file: time, uname, CPU,
  virtualization, clock source and commit (milestone 2). p25, p75 and a
  95% paired-bootstrap interval with a fixed seed; a ratio whose interval
  holds 1.00 is noise; overhead gated on the x86 PC only (milestone 4,
  #79).
- A results/ file names a commit on `main`, or a pull-request head with
  its PR number. Several files name pull-request commits without the
  number, and the squash merge left those commits off `main`, such as
  `7e0bc9d` in [results/version.txt](../../results/version.txt). From
  milestone 2, the #24 header will name the commit this way.

### 11.3 Experiment scripts

Most experiment scripts need root on a test machine.
`proto/userclock.py` needs none, and `vm-provision.sh` runs as the user
and calls `sudo` itself. Some change the whole system, as the last column
says (#102, milestone 2).

| Script | Measures | Writes | System-wide changes |
|---|---|---|---|
| `validate.sh` | ground truth (§11.1) | results/validation/ | `drop_caches`; a DNS stub on `127.0.0.1:18141` |
| `runtimes.sh` | cold starts per runtime, interleaved with `-notrace` (`RUNS`, `RUNTIMES`, `BUNDLE`, `OUT`); the main pass is `RUNS=15 RUNTIMES='runc crun runsc-systrap' scripts/runtimes.sh` | results/runtimes/ | none beyond the containers |
| `overhead.sh <name> <runs> -- <cmd>` | hook ablation: untraced, sched, plus syscalls, plus faults, every hook, every hook without memory sampling | results/overhead/ | `drop_caches` with `COLD=1` |
| `wakeup.sh <name> <runs> -- <cmd>` | untraced, `-wakeup-bytes 0` and 262144 | results/wakeup/ | `drop_caches` with `COLD=1` |
| `favordynmods.sh` | runc starts with cgroup2's `favordynmods` off and on | results/favordynmods/ | remounts `/sys/fs/cgroup`, restores it off at exit |
| `stdio.sh` | crun starts with output on the host-shared mount or on the VM disk | results/stdio/ | none |
| `mk-bundle.sh`, `vm-provision.sh` | the Alpine 3.22.8 OCI bundle; the VM's packages and gVisor | bundles under `/var/lib/sandbox-trace/`; the Alpine tarball in `/var/cache/sandbox-trace/` | apt installs and downloads |
| `proto/*.bt`, `proto/userclock.py` | bpftrace prototypes and clock costs | results/proto/, results/rcu/, results/vm/ | none |

### 11.4 Evidence rules

Every claim that something works or is fast has its command and output
under results/ (AGENTS.md). Findings about runtimes stay findings, with
where they were measured: crun's `fchown` wait shows in 15 of 15 starts
with the output on the host-shared mount, against 0 of 15 on the VM disk
([results/stdio/SUMMARY.txt](../../results/stdio/SUMMARY.txt)). **Not
built yet:** some files lack their exact command (#110, #99); nothing
rebuilds the reports from their captures (#25, milestone 4); only one CI
run is under results/, fetched by hand with read-only `gh api` calls and
filtered, and each of its files shows its commands
([results/ci/46585890534/](../../results/ci/46585890534/)). **Designed,
milestone 2:** `scripts/ci-evidence.sh` will copy CI job logs with
read-only `gh` calls and refuse to write a token, an email address or a
home path. `docs/claims.tsv` will list each number in the docs with its
file, and `scripts/check-claims.sh` will fail `make lint` on a number its
file lacks.

### 11.5 Cold starts by runtime

Cold start of an Alpine `/bin/true` container, 15 interleaved runs per
runtime, in the dev VM ([vm/sandbox-trace.yaml](../../vm/sandbox-trace.yaml):
`vmType: vz`, 4 vCPU, Ubuntu 26.04, kernel 7.0.0-38-generic) on the test Mac
([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)).

| runtime | untraced (median) | traced (median) | explained (min) | first exec in new pidns |
|---|---|---|---|---|
| runc 1.4.0 | 16.2 ms | 17.0 ms | 100.0% | +16.2 ms |
| crun 1.21 | 3.8 ms | 3.8 ms | 100.0% | +3.3 ms |
| gVisor runsc (systrap) | 18.2 ms | 22.7 ms | 100.0% | +3.2 ms (runsc itself) |
| gVisor runsc (KVM platform, nested virt, 8 runs) | 156.1 ms | 271.6 ms | 100.0% | +16.9 ms (runsc itself) |

`explained (min)` is the lowest value over the runs. For runsc, the first
exec in a new PID namespace is runsc re-executing itself (`/proc/self/exe`),
not the container's program. So that column does not compare runsc with
runc and crun
([results/pidns/runsc-systrap-7.txt](../../results/pidns/runsc-systrap-7.txt)).

The last row ran in a separate pass of 8 runs with nested virtualization on.
KVM needs it, and its summary says `/dev/kvm present`. Nesting makes the
guest's clock reads slow (§10.3). The host was busier around that pass:
load 57 to 60 just before and just after it, against 23 to 43 just
before and just after the pass of the rows above
([results/vm/host-load.txt](../../results/vm/host-load.txt)). Run-queue
wait is 23 to 42% of each runtime's traced wall time there (medians,
[results/runtimes-nested/SUMMARY.txt](../../results/runtimes-nested/SUMMARY.txt)).
The files of the main pass do not record the VM's nested setting (#24).

Findings from these traces. Each one holds for this VM only (§11.4):

- **runc.** Over the 15 starts, the parent `runc` process holds 43.3 to
  72.2% of the critical path (median 61.0%). The container process
  (`runc:[2:INIT]`, which execs `/bin/true`) holds 23.2 to 39.9% (median
  30.5%). Source: the `critical path by process` rows of
  `results/runtimes/runc-0.txt` to `runc-14.txt`, for example
  [runc-10](../../results/runtimes/runc-10.txt). In every start of this
  pass, runc blocks in `write` until `rcu_preempt`, the RCU grace-period
  thread, wakes it: 2.08 to 7.81 ms per start, median 5.46 ms
  ([results/rcu/runc-write-waits.txt](../../results/rcu/runc-write-waits.txt)).
  Its other blocked waits include expedited RCU grace periods from
  mount-namespace teardown. A bpftrace stack probe found them in
  `synchronize_rcu_expedited` called from `namespace_unlock`, reached from
  `umount` and from `close()` of detached mount trees (`dissolve_on_fput`).
  A later pass started runc 15 times with cgroup2's `favordynmods` option
  off and 15 times with it on, interleaved. These waits took 205 to
  2,036 µs per start, median 647 µs off and 458 µs on. No start of that
  pass had the `write` wait, off or on, so it does not show whether the
  option removes that wait. Sources: [results/rcu/](../../results/rcu/),
  [results/favordynmods/SUMMARY.txt](../../results/favordynmods/SUMMARY.txt),
  [rcu-rows.txt](../../results/favordynmods/rcu-rows.txt).
- **crun** starts about 4 times as fast as runc (3.8 against 16.2 ms
  untraced). 60.5% of its traced wall time is CPU inside syscalls, and 2.2%
  is blocked (medians,
  [results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)). When
  the traced command's stdout and stderr are a file on the host-shared
  mount, as the scripts once did, crun blocks in `fchown` until a kworker
  wakes it. That happened in 15 of 15 traced starts, against 0 of 15 with
  the file on the VM's disk (15 interleaved pairs, median wall 34.2 against
  18.2 ms, with a host load of 354 to 406 just before and just after
  ([results/vm/host-load.txt](../../results/vm/host-load.txt));
  [results/stdio/SUMMARY.txt](../../results/stdio/SUMMARY.txt)).
- **gVisor.** Over the 15 systrap starts, one `gvisor_sentry` process holds
  55.9 to 68.2% of the critical path (median 62.1%; for example
  [runsc-systrap-7](../../results/runtimes/runsc-systrap-7.txt)). 26.5% of
  the traced wall time (median,
  [SUMMARY.txt](../../results/runtimes/SUMMARY.txt)) is run-queue wait: the
  Sentry's Go threads wait for a CPU. With the KVM platform (nested pass),
  5.9 to 26.3% of the traced wall time is on CPU inside `ioctl`. The report
  does not yet say which `ioctl` (#60). In every start, with stdout and
  stderr on the VM's disk, `ioctl` also blocks until a kworker wakes it
  (0.28 to 156.04 ms), and `membarrier` waits 0.79 to 10.43 ms until
  `rcu_preempt` wakes it
  ([kvm-rows.txt](../../results/runtimes-nested/kvm-rows.txt)).
- **Run-queue wait on an overloaded host.** The Mac ran other jobs during
  the tests. Its load average on 18 cores was 33 to 80 in spot checks of
  the first runs, 23 to 43 around the second runtimes pass, 354 to 406
  around the stdio test and 57 to 60 around the nested pass
  ([results/vm/host-load.txt](../../results/vm/host-load.txt), copied by
  hand from the terminal). When a task wakes on an idle vCPU, that vCPU's
  host thread has to be scheduled first. The guest sees this delay as
  run-queue wait. No controlled run has measured how it changes with host
  load.

### 11.6 Overhead in the VM

The baseline, `run -notrace`, uses the same launcher and the same
release-to-`wait()` timer, with no probes. Medians of interleaved runs in
the arm64 VM ([results/overhead/](../../results/overhead/)):

| workload | untraced | all hooks | ratio |
|---|---|---|---|
| runc cold start (15 runs) | 23.9 ms | 26.5 ms | x1.11 |
| cold exec of `bpftrace --version` (9 runs) | 83.4 ms | 80.4 ms | x0.96 (noise) |
| 400k-syscall `dd bs=1` (worst case, 7 runs) | 87.4 ms | 300.3 ms | x3.44 |

- Single runs vary a lot on the shared Mac: one untraced runc start took
  691 ms against the 23.9 ms median, and one traced start took 1,486 ms.
  In the same pass, `-hooks sched,syscalls` gave x1.33, more than every
  hook ([runc-true.txt](../../results/overhead/runc-true.txt)). So these
  runs do not separate the runc cost from noise.
- The bpftrace row comes from an older pass of 2026-11-29 (git history),
  and its file records no date or code version (#110).
- Each pass gives its own runc ratio: x1.11 here, x1.05 in the runtimes
  pass ([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt))
  and x1.12 in the wakeup pass
  ([results/wakeup/runc-true.txt](../../results/wakeup/runc-true.txt)). #75
  replaces them with one benchmark at the release commit.
- The cost is about 0.5 µs per traced syscall (§4). For syscall-heavy
  commands, `-hooks sched` stayed at x0.96 in the worst case
  ([syscalls-400k.txt](../../results/overhead/syscalls-400k.txt)). No run
  has measured a set that drops only the syscalls group, such as
  `-hooks sched,faults,block,dns` (#91).
- With `-wakeup-bytes 0`, every record forces a wakeup. That cost x2.75
  on runc (70.5 against 25.7 ms) and x1.71 on the cold exec, against x1.12
  and x1.08 with one wakeup per 256 KiB
  ([results/wakeup/](../../results/wakeup/)). The code before batching
  submitted with flags 0 (`git show a5083a3`), which wakes the reader only
  when it has caught up. That code was not measured. DECISIONS 8 calls
  `-wakeup-bytes 0` the old behaviour, but it is not.
- With nested virtualization, `bpf_get_current_pid_tgid` costs 11 to 17 ns
  against 1 ns, besides the clock cost of §10.3
  ([results/vm/helpercost-nested.txt](../../results/vm/helpercost-nested.txt),
  [results/vm/helpercost-nonested.txt](../../results/vm/helpercost-nonested.txt)).
  A Python `time.monotonic_ns()` call (vDSO) costs 40 to 43 ns net of an
  empty loop, nested or not: 57 − 14 and 55 − 15 ns nested, 53 − 12 ns
  not nested
  ([results/vm/userclock-nested.txt](../../results/vm/userclock-nested.txt),
  [results/vm/userclock-nonested.txt](../../results/vm/userclock-nonested.txt)).

## 12. Install, quickstart and release (from source until milestone 7)

**Built.** There is no release and no tag. README Quickstart step 1
builds from source with
`go install github.com/dbabi/sandbox-trace/cmd/sandbox-trace@latest`.
Then `sudo install -m 0755` copies the binary to `/usr/local/bin`, where
`sudo` finds it. `git clone` plus `make build` also works (§2.5). Neither
needs clang, because the BPF objects are committed (DECISIONS 16).

- **Why `go install` first.** It needs only Go 1.26: no clone, no make
  and no clang. On Ubuntu 26.04, `sudo apt-get install -y golang-go` gives
  go1.26.8, which is enough
  ([results/quickstart/ubuntu-26.04-arm64.txt](../../results/quickstart/ubuntu-26.04-arm64.txt)).
  The first fetch of each version makes the public Go module mirror and
  checksum database record it, so this path is the owner's call (PLAN.md,
  Needs you, item 3).
- **Evidence.** On fresh Ubuntu 26.04 arm64 Lima VMs at `b27f815`, the
  README's Go commands and steps 1 to 3 exited 0. The runs were started
  by hand on the Mac, not in CI; a script ran and timed each step with
  bash `time`. From `apt-get update`, the first command, to the end of
  the trace took 34.0 s and 114.2 s, in 2 runs. Steps 1 to 3 took 11.3 s
  and 26.1 s (same file). Those runs named the commit instead of
  `@latest`, set `GOPROXY=direct`, also ran `go version` and skipped
  step 4. No x86-64, CI or podman run is timed yet.
- **Not checked yet:** no results/ file shows who owns the copy in
  `/usr/local/bin`. `scripts/quickstart.sh` (milestone 2) will print
  `ls -ln` of it.

**Clean and fresh machines.** A *clean machine* runs Ubuntu 26.04 as its
official image installs it: no Go, no container runtime and no checkout
of this repo. In CI, it will be a KVM guest booted from a pinned Ubuntu
26.04 cloud image (designed, milestone 2). A GitHub runner is only
*fresh*: new for each job, but its image ships preinstalled tools
(assumed, not checked, §15). The two quickstart runs (started by hand on
the Mac, not in CI; a script ran and timed each step with bash `time`)
used fresh Lima VMs, booted from Lima's Ubuntu 26.04 image and set up by
Lima's cloud-init (same file).

**Designed, milestone 2: the timed quickstart.**
- In milestone 2, the Quickstart's last step will become a traced
  `podman run` (#61). The gate needs that report.
- `scripts/quickstart.sh` will run the commands of the README Quickstart's
  `sh` code blocks in order: the Go commands, then steps 1 to 4. So the
  script and the README will not drift. It will change step 1 only: step
  1 will install the commit under test instead of `@latest` (in CI,
  `@$GITHUB_SHA`), with `GOPRIVATE=github.com/dbabi/sandbox-trace` set,
  and the script will print that it did. With `GOPRIVATE` set, go fetches
  this module straight from GitHub, and the public mirror and checksum
  database record no version of it, not even a pull request's merge
  commit. The dependencies still go through the proxy and the checksum
  database. Everything else will run as written. The script will print
  each command with its exit code and time, then `go version`,
  `go env GOPRIVATE`, `ls -ln /usr/local/bin/sandbox-trace` and the wall
  time from the first command.
- `scripts/kvm-guest.sh` will boot the pinned cloud image (its URL and
  SHA-256 will be in the script) in a KVM guest on the x86-64 runner, and
  will run `quickstart.sh` in it with the commit under test.
  `quickstart.sh` will set `GOPRIVATE` itself, so the guest needs no other
  setting for it. `/dev/kvm` on that runner is assumed, not checked (§15).
- The `quickstart` CI job will run `quickstart.sh` in the KVM guest and on
  fresh ubuntu-26.04 and ubuntu-26.04-arm runners, and `test` will need
  it. The job will land after the owner answers PLAN.md, Needs you,
  item 3. On a no, step 1 will become `git clone` plus `make build` at
  the commit under test, and the job will run that. `ci.yml` has no
  quickstart job today.

**Designed, milestone 7: the release.**
- `release.yml` will run on the owner's `v*` tag. It will build static
  (`CGO_ENABLED=0`) linux/amd64 and linux/arm64 binaries. It will publish
  them with `SHA256SUMS`, build-provenance attestations, LICENSE and the
  LICENSES/ texts (#70, #81).
- **Why static binaries.** They load no shared library, so one binary per
  arch serves each distro that v1 supports.
- **Why keyless attestations.** There is no signing key to store or lose.
  `gh attestation verify` checks a binary against the public Sigstore log
  (PLAN.md, Needs you, item 8).
- The Quickstart will then start from the release binary: install `gh`,
  download the binary, run `sha256sum -c SHA256SUMS` and
  `gh attestation verify`, then steps 2 to 4. `go install` will stay as
  the second way. A clean machine is not assumed to have `gh`, so its
  install will count in the 5 minutes, and so will `gh auth login` if
  `gh attestation verify` needs a token (not checked yet).
- The milestone 7 gate will time this with a person outside the project
  on a clean machine, from the first command to the traced report, the
  `gh` install included. It will also change one byte of a copy, and both
  checks must fail (§15).

**Gate scripts (designed; none exists yet):**

| Script | Milestone | Checks |
|---|---|---|
| `scripts/quickstart.sh` | 2 | the README Quickstart as written, except that step 1 installs the commit under test with `GOPRIVATE` set: every step exits 0, and the last report, a traced `podman run`, shows `(exit 0,`, explained >= 90%, lost 0 and map full 0, within 300 s of the first command |
| `scripts/kvm-guest.sh` | 2 | boots the pinned image in a KVM guest and runs `quickstart.sh` there with the commit under test; fails, and says why, when `/dev/kvm` is missing or the image's SHA-256 differs |
| `scripts/ci-evidence.sh` | 2 | copies a cited CI run's logs to `results/ci/<run>/` with read-only `gh` calls; refuses to write a token, an email address or a home path (§11.4) |
| `scripts/check-claims.sh` | 2 | fails `make lint` when a number in the docs is missing from the results/ file that `docs/claims.tsv` names (§11.4) |
| `scripts/check-repo-settings.sh` | 5 | reads private vulnerability reporting, CodeQL default setup and the `main` ruleset with read-only `gh api` calls, and writes `results/github-settings.txt`; exits 1 if one is off, or if the ruleset no longer requires `test` and `lint` (#71) |

## 13. Security model

sandbox-trace runs as root, loads BPF programs and starts the command it
traces. People share its files in bug reports. The threats, most likely
first:

| Threat | Control | State |
|---|---|---|
| A secret in the traced command line leaks when someone shares a capture or report | `-redact` and `redact` keep only argv[0] ([results/redact.txt](../../results/redact.txt)); files are mode 0600; the Wrong attribution form tells users to redact and check. The probe records syscall numbers and return values, task names, the exec file name, and sizes, flags and ids, but no syscall arguments, environment, file data or packet data (`trace.bpf.c:269-583`; from reading the code, no test under results/ yet) | built; milestone 5 will test the environment, stdin, a read file and the Perfetto export |
| A stranger's capture makes a maintainer's `analyze` run out of memory or hang | none today (§5) | designed, milestone 2: the version first, event and size limits, three fuzz targets |
| A traced program sends escape sequences to the operator's root terminal through its task name (`prctl(PR_SET_NAME)`), its exec path or a cgroup name | none today (§9.1) | designed, milestone 5: control bytes, invalid UTF-8 and bidi controls escaped, as Go's `%q` does |
| A runaway traced workload makes the root tracer use all memory | none today (§3) | designed, milestone 2: the event budget |
| The traced command gets more privilege than it needs | none: under `sudo` it runs as root with sandbox-trace's environment, which holds the variables sudo keeps (§10.2) | designed, milestone 3: `-user` |
| A tampered build or BPF object | two modules in the binary (DECISIONS 18); `GOPROXY=direct` in the Makefile; govulncheck in lint finds no vulnerabilities ([results/checks.txt](../../results/checks.txt)); actions pinned by commit; token `contents: read`; each capture records the object's SHA-256. A user's `go install` (§12) goes through the public module proxy, and the go command checks each module, this one included, against the public checksum database. So a proxy cannot serve a changed copy of a version that is already recorded, but a version that was bad when it was first recorded stays bad | built; milestone 5 will check the objects against the source (#82); milestone 7 will ship `SHA256SUMS` and build-provenance attestations (#70) |
| A tampered download in the test setup | `mk-bundle.sh` checks the Alpine tarball against a SHA-256 from the same CDN (`mk-bundle.sh:15-22`): this catches corruption, not tampering. `vm-provision.sh` trusts the gVisor key it fetches | designed, milestone 2: a pinned hash and key fingerprint (#96) |
| Network exposure | no socket in the tool (from reading the code; no test under results/ yet); the DNS stub and TestDNSQueryAndResponse bind loopback only; the VM forwards no guest port ([results/vm/port-forwards.txt](../../results/vm/port-forwards.txt)) | partly checked: the VM part is shown, the tool part is not. Lima's own DNS listens on two loopback ports outside 18140-18149 (#109) |
| A tracer killed with SIGKILL leaves state behind | none: from reading the code (not checked), the launch cgroup stays. A later run with the same PID takes the `-2` name. Nothing reports the leftover | designed, milestone 5: `check` lists leftover cgroups; a test shows that no BPF program stays loaded |
| A vulnerability report goes public | private vulnerability reporting (SECURITY.md), on when read on 2026-12-01 ([results/github-settings.txt](../../results/github-settings.txt)); the issue chooser links it | built |

**What holds today.** From reading the code (no test under results/
yet): only events that involve a task of the launched tree are recorded,
and reused tids are not followed (§4). Those events also name untracked
wakers and the tasks that a traced task replaces on a CPU (see
Residuals). Outputs are 0600, also over an existing file (TestEmitJSONMode;
`make all` passes it: [results/checks.txt](../../results/checks.txt)). A bad
output path fails before the command runs
([results/output-paths.txt](../../results/output-paths.txt)). The cleanup
runs after SIGINT and SIGTERM
([results/integration.txt](../../results/integration.txt)).

**Residuals**, each with its plan:
- Redaction keeps argv[0], task names, exec file names and cgroup paths,
  and a cgroup path can hold a container id. Accepted: users check a
  capture before they share it (SECURITY.md).
- A capture also names untracked tasks that touch the traced tree: each
  waker, and each task switched out for a traced one, with tid, pid, task
  name and cgroup (`trace.bpf.c:189-202, 341-384`; `collect.go:455-463`).
  Redaction keeps them. In v1, SECURITY.md will list them (milestone 5).
- A capture is not signed: its kernel, build and BPF SHA-256 are what the
  file says. Accepted: the milestone 2 limits bound what a bad file costs,
  not whether it tells the truth.
- BPF and the launch cgroup need root, or capabilities close to it
  (§10.2). Accepted for v1.
- With the planned `-cgroup` (milestone 3), a daemon's work for other
  clients will be traced too, and the process rows will show it.
- With `kernel.kptr_restrict=2` on x86-64, the irq check is off. From
  reading the code, the report warns (`text.go:135-137`; not checked).
  The milestone 4 kptr_restrict=2 leg will check it.

**Test-model limits** (what the gates cannot show):
- Every accuracy and overhead number so far comes from one arm64 VM on a
  shared Mac. Bare metal will start in milestone 4.
- At `b27f815`, every CI integration leg ran 7.0.0-1020-azure, the
  ubuntu-24.04-arm leg included
  ([results/ci/46585890534/](../../results/ci/46585890534/)). CI covers no 6.x kernel until the
  milestone 4 kernels job, and the `ci.yml` comment that promises an older
  kernel is wrong.
- A GitHub runner is fresh but not clean: its image ships preinstalled
  tools (assumed, not checked, §15). The quickstart's clean machine will
  be a KVM guest (§12, milestone 2).
- The ground-truth workloads are synthetic. Only the milestone 3 field
  reports test real starts on other people's machines.

## 14. Failure modes

| Failure | What users see | Recovery |
|---|---|---|
| Not root, or no `CAP_DAC_OVERRIDE` | `run`: `sandbox-trace: run: needs root (see sandbox-trace check)`, exit 125. `check`: the `privileges` line names the failed `mkdir`, exit 1 ([results/check/kernel-7.0-arm64.txt](../../results/check/kernel-7.0-arm64.txt)) | Run with `sudo`, or with a capability set of §10.2. From milestone 2, `check` will print `fix: run with sudo`. |
| No kernel BTF | `run: needs kernel BTF at /sys/kernel/btf/vmlinux (see sandbox-trace check)`, exit 125 (`run_linux.go:75-77`) | Boot a kernel with `CONFIG_DEBUG_INFO_BTF=y`. |
| No cgroup v2 at `/sys/fs/cgroup` | `run: needs cgroup v2 at /sys/fs/cgroup (see sandbox-trace check)`, exit 125 | Boot with the unified hierarchy; v1 and hybrid are out of scope. |
| Memory controller off | `run`: `warning: the memory controller is not on in /sys/fs/cgroup/cgroup.subtree_control, so memory.current is not sampled`, and the trace goes on. `check`: the line fails, exit 1 (`check.go:53`) | Add `memory` to `cgroup.subtree_control`. From milestone 2, `check` will warn and exit 0. |
| An optional hook group does not attach | `warning: faults hooks not attached (<reason>); that time shows up elsewhere`; `run` exits with the command's code; `check` exits 1 ([results/kernels/6.1-arm64.txt](../../results/kernels/6.1-arm64.txt)) | Use 6.5+, and on arm64 a kernel with `CONFIG_DYNAMIC_FTRACE_WITH_DIRECT_CALLS`. From milestone 2, `check` will warn and exit 0. |
| The sched group does not load | exit 125, with `sched hooks:` and the verifier log (`probe.go:199-205`) | Open a bug with the `check` output. |
| A bad flag value | for example `run: bad -dns-port 0`, exit 125, before the command runs ([results/exit-status.txt](../../results/exit-status.txt)) | Fix the flag. |
| A flag that does not parse | the flag error and usage on stderr, exit 2 | Fix the flag. |
| An output path it cannot write | `open /nonexistent/x.json.gz: no such file or directory`, exit 125; the command does not run ([results/output-paths.txt](../../results/output-paths.txt)) | Fix the path. |
| The command does not exist | `launch shim did not start`, exit 125 (`collect.go:213-216`) | Fix the command or `PATH`. |
| stdout closes early, as with a pipe to `head` | exit 141; the capture and the JSON report are already written ([results/output-paths.txt](../../results/output-paths.txt)) | Read the files, or `analyze` the capture. |
| SIGINT or SIGTERM to `run` | the first reaches the command and a second kills it; the capture keeps its events and the launch cgroup is removed (TestRunInterrupted, [results/integration.txt](../../results/integration.txt)); no CLI test sends a signal | None needed. |
| The command outlives `-duration` | `stopped tracing after 1s; the command (pid N) is still running in /sys/fs/cgroup/sandbox-trace-<pid>` (TestDuration, [results/integration.txt](../../results/integration.txt)); `still_running` in the JSON; exit 0 (`run_linux.go:108`; no CLI test yet) | Kill it, or pass `-kill-leftovers`. |
| Processes are left in the launch cgroup | `warning: remove /sys/fs/cgroup/sandbox-trace-<pid>: device or resource busy; pids in its cgroup.procs: [...]` ([results/integration.txt](../../results/integration.txt)); a later run with the same PID takes the `-2` name | `-kill-leftovers` (`cgroup.kill`, up to 5 s), or kill the PIDs and `rmdir` the cgroup. |
| The ring buffer fills | `lost N` in the first lines, and `warning: N events lost; the capture does not say on which threads: ...`; explained drops below 100% where switches were lost (from reading the code, `text.go:138-143`; the milestone 5 ring-overflow test will check it) | `-hooks sched` for syscall-heavy commands. From milestone 4, the dependent time will be `unknown` (#21). |
| A BPF map fills | `map full: tracked N` and a warning, such as `those tasks and all they forked were not traced, even if explained is 100%` (TestTrackedMapFull checks the tracked warning: [results/integration.txt](../../results/integration.txt)) | None in v1; the counts say how much is missing. |
| Records do not decode | `skipped N`, and `warning: N records could not be decoded and were skipped; the BPF program and the decoder are out of sync` (from reading the code, `text.go:153-155`) | Rebuild from one commit. From milestone 5, CI will check the objects (#82). |
| A capture of another version | `capture version N, want 1`, exit 1 (`capture.go:197-199`) | Use the sandbox-trace that wrote it. |
| A hostile or huge capture | today `analyze` decodes all of it, with no limit | From milestone 2: exit 1 within 30 s and under 1 GiB peak RSS. |
| A busy or long command | today the tracer's memory grows without bound (§3) | From milestone 2: `stopped: event budget (<n> events) at +<t>`. |
| The tracer is killed with SIGKILL | from reading the code (not checked): the command keeps running; the launch cgroup stays, and nothing reports it; a later run with the same PID takes `-2` | From milestone 5, `check` will list each leftover cgroup with its PIDs and the commands that remove it, and the milestone 5 SIGKILL test will check this row. |
| The disk fills while a file is written | untested today | From milestone 5: exit 125, and no partial file under the final name. |
| Nested virtualization is on | every kernel clock read traps: `bpf_ktime_get_ns` costs 1,087 to 1,506 ns ([results/vm/helpercost-nested.txt](../../results/vm/helpercost-nested.txt)), and tracing runc costs x1.30 ([results/runtimes-nested/SUMMARY.txt](../../results/runtimes-nested/SUMMARY.txt)) | `limactl edit sandbox-trace --set '.nestedVirtualization = false'` (DECISIONS 14); the default from milestone 2 (#74). |
| kallsyms hides addresses on x86-64 | `warning: irq-context check off (...); a wakeup from an interrupt names the interrupted task as the waker` (from reading the code, `text.go:135-137`; the milestone 4 kptr_restrict=2 leg will check it) | Run as root with `kernel.kptr_restrict` 0 or 1. |

## 15. Build order and gates (about 16 engineer-weeks with 1 engineer plus agents; about 18 calendar weeks)

**Milestone 1 results (2026-11-30).** v0 passed its gate on the arm64 VM:
explained min 100.0% over 15 interleaved runs each of runc, crun and
runsc systrap (`git show f093d3e:results/runtimes/SUMMARY.txt`). Wave 1
(PR #112, `b27f815`) landed after the milestone closed.

**Wave 1 results (2026-12-01), at the Wave 1 code.** The runtimes re-run
repeats the gate: explained min 100.0%
([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)). All 45
of its reports show exit 0, lost 0 and map full 0 (the `runc-*`, `crun-*`
and `runsc-systrap-*` reports in
[results/runtimes/](../../results/runtimes/)). Also: 7 of 8 ground-truth
workloads pass (§11.1), overhead in the VM (§11.6), arm64 7.0, 6.8 and 6.1
(§10.1), and `make all` and `make integration`
([results/checks.txt](../../results/checks.txt),
[results/integration.txt](../../results/integration.txt)). PLAN.md, Where
we are, lists each item. Not run: x86-64 ground truth or cold starts; bare
metal; any x86-64 6.x kernel; a podman, docker or ctr start; a timed
install on x86-64 or from a release; a release.

**Why this order.** Milestone 2 will make the built tool installable and
safe to run. Milestone 3 will add the daemon runtimes after a cheap spike
and end with the kill test. Milestone 4 will prove the numbers on both
arches, on a kernel matrix and on bare metal, and decide #54. Milestone 5
will freeze the formats, close the secret, escape and failure-mode gaps,
and send the outside-review request. Milestone 6 will do the rest of the
PC work. Milestone 7 will measure again at the release commit and ship
the signed release. Each gate must pass before the next milestone starts.

**What sets the calendar.** Not the code. The x86 PC (#56) must be ready
on day 1 of milestone 4 (about 2 h of the owner's time in milestone 3).
The testers will get 4 weeks from the ask. The outside review will take
about 3 calendar weeks and overlap milestone 6. **Assumed, not checked:**
`/dev/kvm` on GitHub's ubuntu-26.04 x86-64 runners; podman, docker and
containerd on the 26.04 runner images; Firecracker on the PC. The jobs
that need them must fail and say so.

| Milestone | Build | Gate | Effort |
|---|---|---|---|
| 1. Cold-start attribution (v0) | **Launcher** with the shim handshake and the launch cgroup; CO-RE BPF probe (sched, syscalls, faults, block, dns); **critical-path analyzer**; per-cgroup stats; text and JSON reports and captures; `analyze`; validation, runtime, overhead and wakeup scripts. Wave 1 (`b27f815`, PR #112) landed after the milestone closed. Wave 1 added the Perfetto export, `check`, `redact`, `-duration`, `-kill-leftovers` and per-PID-namespace stats. | Gate: `sandbox-trace run` explains at least 90% of the wall time of a container's cold start; results/ shows it on 3 runtimes; tests cover the aggregation logic; README.md lists the kernel requirements. Passed on 2026-11-30: explained min 100.0% over 15 interleaved runs each of runc, crun and runsc systrap (`git show f093d3e:results/runtimes/SUMMARY.txt`). Wave 1 re-ran the evidence on 2026-12-01: `results/runtimes/SUMMARY.txt` (explained min 100.0% again), `results/checks.txt` and `results/integration.txt`. | Done; closed 2026-11-30. 0 engineer-weeks left. |
| 2. Install and first trace | **README Quickstart from source** (#67 without its release-binary way, which moves to milestone 7); **a timed CI quickstart in a clean KVM guest and on fresh runners**; `check` that tells required from optional and prints a fix for each problem; **an event budget for `run` and matching limits for `analyze`**, with fuzzed decoders; the first traced podman starts (#61); pinned Alpine hash and gVisor key (#96); amd64 CI evidence under results/ci/ and integration-amd64 required; x86-64 provisioning and bundles (#55); the 6.1 root tests, through one per-kernel hook table (#68); non-nested VM default (#74); Lima steps from any path (#73); VM listeners (#109); results headers and recorded invocations (#24, #110, #99); a claims check in lint; docs truth (#89, extended to DECISIONS 8, 9, 10, 12 and 15; #98, #102, #104); design docs and README order (#113); social preview (#103, needs you). | Gate: scripts/quickstart.sh runs the README Quickstart as written, except that step 1 installs the commit under test, with GOPRIVATE set, instead of `@latest`, and reaches a traced `podman run` report (`(exit 0,`, explained >= 90%, lost 0, map full 0) within 300 s of its first command, in a KVM guest booted from a pinned Ubuntu 26.04 cloud image and on fresh ubuntu-26.04 and ubuntu-26.04-arm runners, and the same steps pass in a fresh arm64 Lima VM; 15 interleaved rootful `podman run` starts on the arm64 VM (nested off) each explain >= 90% with lost 0 and map full 0; `check` exits 0 on arm64 6.1 with 3 WARN lines, prints a `fix:` line under every FAIL or WARN, and exits 1 for a normal user, while `run` exits 125; a 60 s fork-and-syscall flood that starts in its own scope with TasksMax=64, traced under `systemd-run --scope -p MemoryMax=1G`, stops at the event budget, says so in the report and keeps the tracer scope's memory.peak under 1 GiB, while the same run at b27f815 is OOM-killed; a capture written at the default budget loads with the `analyze` defaults; a 10 GiB valid-prefix gzip bomb, 2 GiB of JSON, a wrong version and deep nesting each make `analyze` exit 1 within 30 s under 1 GiB peak RSS; FuzzCaptureRead, FuzzEventDecode and FuzzAnalyze run 1 h each (3 h in total) in the weekly CI run with 0 crashes; a changed Alpine tarball or gVisor key stops provisioning before use; in the x86-64 guest, provisioning installs runsc and the mk-bundle.sh bundle runs under runc and runsc; `test` needs integration-amd64 and quickstart; the root tests pass on arm64 6.1; a VM from vm/sandbox-trace.yaml boots at EL1; the Lima steps work from a clone at a second path; scripts/check-claims.sh passes in the lint job, and fails it on a planted number that its results/ file lacks; every results/ file written in milestone 2 opens with the #24 header and records its exact command (#24, #99, #110); scripts/ci-evidence.sh has copied every CI run that the docs cite to results/ci/, and refuses to write a planted token, email address or home path; #89, #98, #102, #103, #104, #109 and #113 are closed. Evidence: `results/quickstart/`, `results/install/`, `results/runtimes-podman/`, `results/check/`, `results/safety/`, `results/ci/`, `results/kernels/6.1-arm64.txt`, `results/vm/`, `results/claims.txt`. | About 2 engineer-weeks: about 3 days of agent code (check, the event budget, capture limits, quickstart.sh, kvm-guest.sh, ci-evidence.sh, check-claims.sh), about 4 days of podman, VM and CI runs, the rest review. Most of its 23 planned issues are small. |
| 3. Docker, containerd and Podman | **A `ctr run` spike first**, with go/no-go numbers; **`run -cgroup`**, seeding the daemon threads (#43), with `-cgroup docker` and `-cgroup containerd` shorthands; daemon validation runs (#44); futex and lock relay ground truth, because Go daemons relay wakeups (#9); `-user` and rootless Podman (#66); a CI runtimes job (docker, ctr, podman) on both arches; the quickstart on Fedora 45 with SELinux enforcing and on Debian 12; **field reports from 3 outside testers (the kill test)**. | Gate: before `-cgroup` work starts, results/spikes/ctr-run.txt holds 5 seeded `ctr run` starts and DECISIONS records go or no-go; on the arm64 VM (nested off), 15 interleaved `docker run` starts traced with `-cgroup docker` and 15 `ctr run` starts traced with `-cgroup containerd`, of the local Alpine image, each explain >= 90% with lost 0 and map full 0, list the daemons in `critical path by process`, and spend 0.0% of the critical path in waits ended by dockerd, containerd or containerd-shim; with no such daemon, `-cgroup docker` exits 125 before the command starts; `run -user` starts the command with that uid and gid, also with -notrace, and 15 rootless podman starts each explain >= 90% with lost 0 and map full 0; the chain, poll, spin and mutex relay cases land within 10% of their printed CPU times, or README Limitations names each failing pattern with its issue; the CI runtimes job passes on ubuntu-26.04 and ubuntu-26.04-arm, and its checker fails on a planted daemon-woken row; `test` needs runtimes; the quickstart and a traced `podman run` pass on Fedora 45 with SELinux enforcing and on Debian 12; the daemons listen only on Unix sockets; traced and -notrace medians are reported, not gated; PLAN.md records the kill-test result; on a no-go, DECISIONS drops Docker and containerd from v1, README says why, and four clauses leave the gate: the 15 `docker run` and 15 `ctr run` starts, the `-cgroup docker` exit 125, the docker and ctr legs of the CI runtimes job, and the daemons' Unix sockets. Evidence: `results/spikes/ctr-run.txt`, `results/runtimes-daemon/`, `results/runtimes-rootless/`, `results/validation/`, `results/distros/`, `results/ci/`, `results/field/SUMMARY.txt`. | About 3 engineer-weeks: about 5 days of code (`-cgroup` seeding, the shorthands, `-user`), about 6 days of runs (the spike, daemon and rootless runs, relay cases, Fedora and Debian VMs), the rest review. At least 4 calendar weeks, because the testers get 4 weeks from the ask. |
| 4. Accuracy and overhead on arm64 and x86-64 | **Ground truth in CI on both arches and on the x86 PC** (#3, #8, #12, #111, #19, #29, #28), with a self-test of the rules and 10 repeats; **a kernel matrix in KVM guests** (x86-64 6.1, 6.8, 6.12, 7.0; arm64 6.1, 6.8, 7.0 in Lima), with an expected-gaps file and a portable validate.sh (#72); the x86 irq check on 7.0 and 6.8 (#10); kworker-issued block I/O (#5); the run-queue split, including waits behind sandbox-trace's own threads (#6, #27); lost records become `unknown` (#21); CLONE_INTO_CGROUP children charged from their fork (#14); memory.peak and sampler tests (#22, #23); `make results` (#25) and SUMMARY.txt values that validate.sh rounds instead of cutting; the x86-64 non-root run (#84); **the x86 PC** (#56) and **bare-metal overhead with 95% intervals and a decision on #54** (#69, #79). Wrong-attribution reports from the milestone 3 testers feed this milestone. | Gate: every validate.sh case passes its rule plus exit 0, explained >= 99%, lost 0 and map full 0 in the required validate job on ubuntu-26.04 and ubuntu-26.04-arm, on the x86 PC (`systemd-detect-virt` prints `none`) and on the arm64 VM with nested off, except irq-busy on x86-64 (once DECISIONS turns x86-64 irq attribution off, below) and any relay case that README Limitations names (gate 3); each of those must FAIL with its known wrong cause (the busy loop or the relay as the waker); with REPEAT=10, each case gives its required result 10 of 10 times on the runners and the PC and at least 9 of 10 on the shared Mac, with the host load recorded; every broken copy of a committed report (wrong kind, explained 98%, lost 1, map full 1, exit 1) fails its case; irq-busy gives >= 190 ms `woken by irq` on x86-64 7.0 and in an Ubuntu 24.04 (6.8) guest, or DECISIONS turns x86-64 irq attribution off and every x86-64 report says so; the kernels job runs check, the root tests and validate.sh in KVM guests on x86-64 6.1, 6.8, 6.12 and 7.0, fails on any gap not in the expected-gaps file, runs every case on at least one kernel, and its kptr_restrict=2 leg reports the irq check off; arm64 6.1, 6.8 and 7.0 pass the same tests in Lima VMs; the writeback and fsync cases put >= 80% of block plus blocked time in `block I/O wait`; in the runq case >= 90% of run-queue wait is `behind sh`, and with the reader pinned to the command's CPU `behind sandbox-trace` is above 0; the defaults lose 0 events on 2M syscalls in 7 runs; a dropped record turns only its dependent time into `unknown`; 15 crun and 15 runsc starts show no `cgroup change` mark for children forked into a cgroup; root TestMemPeak sees >= 64 MiB; a normal x86-64 user with CAP_DAC_OVERRIDE, CAP_BPF and CAP_PERFMON passes `check` and `run -- /bin/true`; `make results` rebuilds every committed report with no diff; `test` needs validate, kernels and results; on the PC, runc and crun with all hooks are measured against -notrace in 15 interleaved runs, each ratio of medians is reported with its 95% paired-bootstrap interval, and DECISIONS records go (both ratios of medians at most x1.25) or no-go (#54 moves into milestone 5). Evidence: `results/validation/`, `results/validation-x86-pc/`, `results/validation-repeat/`, `results/ci/`, `results/kernels/`, `results/clone-into-cgroup/`, `results/hosts/x86-pc.txt`, `results/overhead-x86/`, `results/check/caps-7.0-x86-64.txt`, CI jobs validate, kernels and results. | About 5 engineer-weeks: about 8 days of code and research (#5, #6, #21, #14, the kernels job), about 10 days of runs (validate legs, 10 repeats, kernel guests, the PC), the rest review and second passes on #5 and #6. The PC must be ready on day 1 (owner: about 2 h during milestone 3). |
| 5. Hardening and stable formats | **Stable formats**: JSON format_version 1 with documented keys, the Perfetto export versioned and checked with trace_processor_shell (#46), and a written 1.x promise; **secrets and escapes**: markers in argv (with -redact), the environment, stdin and read files kept out of every output, SECURITY.md listing what a redacted capture keeps, and names escaped on the terminal; **a failure-mode suite**: SIGKILL, full disk, ring overflow, busy leftover cgroup; BPF objects checked against their source (#82); repo settings check (#71, needs you); on a milestone 4 overhead no-go, in-kernel sums of syscalls that do not block (#54). | Gate: the JSON report and the Perfetto export carry format_version 1, docs/json-report.md lists every key, and a golden test fails when a key is renamed or removed without a version change; trace_processor_shell (pinned version and SHA-256) loads a fresh Perfetto export of results/runtimes/runc-10.json.gz, and its stats table has 0 rows of severity error or data_loss with a value above 0; a marker in argv (with -redact), in the environment, on stdin and in a file the command reads appears 0 times in the capture, JSON, text and Perfetto outputs; SECURITY.md lists each field that a redacted capture keeps, untracked wakers and switched-out tasks included; a traced command that renames itself to ESC, OSC 52, U+202E or invalid UTF-8 sequences puts no byte below 0x20 other than newline, no 0x7F, no C1 control, no bidi control (U+202A to U+202E, U+2066 to U+2069) and no invalid UTF-8 on the terminal, and each appears in its escaped form; after a SIGKILL mid-run, no sandbox-trace BPF program stays loaded and `check` lists the leftover cgroup with its PIDs; a full disk at write time gives exit 125 and no partial file under the final name; a ring overflow shows lost > 0 with its thread count and explained < 100%, no named cause overlaps a lost record, and the exit code stays the command's; -kill-leftovers removes a busy launch cgroup within 5 s; CI fails when the committed BPF objects differ from a rebuild of trace.bpf.c, and `test` needs bpf-objects; scripts/check-repo-settings.sh exits 0, and exits 1 on a fixture with one setting off; on a milestone 4 overhead no-go, #54 lands, every validate.sh case still gives its milestone 4 result on the x86 PC, and the PC's runc and crun ratios of medians with all hooks are reported with their 95% intervals (milestone 7 gates them). Evidence: `results/perfetto/`, `results/redact.txt`, `results/safety/`, `results/github-settings.txt`, SECURITY.md, CI job bpf-objects. | About 1.5 engineer-weeks: about 3 days of code (formats, escapes, the failure tests), about 2 days of runs, the rest review. The outside-review request goes out at its end. On a milestone 4 overhead no-go, #54 adds about 1 engineer-week. |
| 6. Sandboxes on x86-64 bare metal | **Runtimes on x86-64 bare metal**: runc, crun, runsc systrap and runsc KVM without nested virtualization (#62); **Firecracker host side** (#58); `cpu: KVM_RUN` and `ioctl(KVM_RUN)` labels (#60); podman and rootless podman repeated on the PC, and docker and ctr if the milestone 3 spike was a go. | Gate: on the x86 PC, 15 interleaved starts each of runc, crun, runsc systrap and runsc KVM (no nested virtualization) explain >= 90.0% at the minimum with lost 0 and map full 0, with traced and -notrace medians and 95% intervals reported; 15 Firecracker host-side starts (pinned versions, `--no-api`, ending at a serial-console marker) each explain >= 90.0% with lost 0 and map full 0; runsc KVM and Firecracker reports show vCPU time as `cpu: KVM_RUN` and `ioctl(KVM_RUN)` waits, not plain `ioctl` (TestKVMRun); podman and rootless podman, and `docker run` and `ctr run` if the milestone 3 spike was a go, each repeat 15 interleaved starts on the PC at >= 90% explained, with lost 0, map full 0 and 0.0% daemon-woken time. Evidence: `results/runtimes-x86/`, `results/firecracker/`, `results/kvm-run/`, `results/runtimes-daemon-x86/`, `results/runtimes-podman-x86/`, `results/runtimes-rootless-x86/`. | About 2 engineer-weeks, all on the PC: Firecracker provisioning and its 15 starts are most of it, and #60 is a small probe change. |
| 7. Benchmark and first release | **Signed release workflow** (#70) with LICENSE and the LICENSES/ texts as assets (#81); **quickstart from the release, timed by an outside person**; **the benchmark at the release commit** on the PC and the VM, with the bystander cost (#83), the hook sets (#91) and the README overhead figures (#75); **outside review** (needs you); the rc and v1.0.0 tags (needs you). | Gate: from the signed release candidate, a person outside the project reaches a traced `podman run` report on a clean Ubuntu 26.04 machine in under 5 min, the `gh` install (and `gh auth login`, if `gh attestation verify` needs a token) included, and the CI quickstart job does the same in the KVM guest and on both runners in under 300 s; `sha256sum -c SHA256SUMS` and `gh attestation verify` pass on a clean machine after that install, and both fail on a copy with one changed byte; release.yml builds static linux/amd64 and linux/arm64 binaries from the owner's `v*` tag, with SHA256SUMS, build-provenance attestations, LICENSE and the LICENSES/ texts as release assets; one benchmark pass at the tagged commit on the x86 PC and the arm64 VM (nested off): every validate.sh case passes, except irq-busy on x86-64 (if DECISIONS turned x86-64 irq attribution off in milestone 4) and any relay case that README Limitations names, which each FAIL with its known wrong cause (the busy loop or the relay as the waker); every v1 runtime on the x86 PC, and every v1 runtime except runsc KVM and Firecracker in the arm64 VM, explains >= 90% at the minimum of 15 interleaved runs with lost 0 and map full 0; and with the default hooks the ratio of medians against -notrace is at most x1.25 for runc and crun and at most x1.30 for runsc systrap on the PC, each reported with its 95% paired-bootstrap interval; reported, not gated: the arm64 VM ratios, the 400k-syscall worst case, the cost to processes outside the trace and four hook sets; scripts/check-claims.sh passes at the tag; the outside review is done, with no high finding open; v1.0.0 is tagged at the last release candidate's commit, and `gh attestation verify` passes on the v1.0.0 assets. Evidence: `results/quickstart/`, `results/benchmark/v1.0.0/`, `results/review/`, `results/release/v1.0.0.txt`. | About 2 engineer-weeks, plus about 3 calendar weeks for the outside review, which starts at the end of milestone 5 and overlaps milestone 6. |

**Why runsc systrap gets x1.30, not x1.25.** Its VM ratio is already x1.25
([results/runtimes/SUMMARY.txt](../../results/runtimes/SUMMARY.txt)). The
x1.25 bound for runc and crun is also the course-change bound in PLAN.md,
Kill test, item 3: a miss moves #54 into milestone 5. Each bound applies
to the ratio of medians. Its 95% paired-bootstrap interval is reported,
not gated.

## 16. Out of scope for v1 (decided)

When the owner applies the plan (PLAN.md, Needs you, item 10), the listed
issues stay open for v2 with no milestone. On 2026-12-01 each one still had
a milestone ([results/github-settings.txt](../../results/github-settings.txt)).

| Item | Issue | Why not in v1 |
|---|---|---|
| kernel stack names for `blocked` waits (the `stacks` group) | #11 | v1 names the syscall and the waker; stacks cost overhead of their own |
| DNS over TCP | #18 | v1 traces DNS over UDP to one port, the resolvers' default path, and states the limit |
| FUSE and virtiofs wait labels | #20 | v1 shows these waits as `blocked: <syscall>`, which is right but not specific |
| cpu.max throttling as its own kind | #32 | it needs per-cgroup throttle counters; README Limitations states that throttled time counts as run-queue wait (not checked) |
| irq and softirq time apart from task CPU | #34 | research; v2 measures the share first |
| steal time in VM guests | #40 | it needs a KVM host that reports steal; README Limitations states that steal time counts as CPU time (not checked) |
| streaming analysis and a capture v2 for long runs | #42 | v1 will be a cold-start tool, bounded by the planned event budget and `analyze` limits (milestone 2) |
| tracing a sandbox that is already running | #51 | with no root process there is no critical path |
| in-kernel syscall aggregation | #54 | v2, unless milestone 4's PC run puts runc or crun above x1.25 with every hook; then milestone 5 |
| per-program BPF run-time stats | #95 | the gates use wall time against `-notrace`; per-program stats are a tuning aid |
| Firecracker guest-side tracing | #57 | it needs a collector in the guest and a measured clock mapping; v1 will trace the host side (#58, milestone 6) |
| Kata Containers | #59 | on the host side it would show little beyond VMM and `KVM_RUN` time until #20 and #57 exist |
| gVisor Sentry time by guest activity, and netstack DNS | #64 | research; v1 reports the Sentry as one host process |
| re-checks of the runc, crun and nested-virtualization findings | #15, #38, #65, #97 | findings about runtimes and the dev VM, not tool features; each stays with where it was measured (§11.4) |
| a record of the nested-virtualization Lima crash | #63 | a hypervisor bug on the dev machine; v1 measures with nesting off |
| Kubernetes pod starts through kubelet and CRI | | v1 will cover containerd under them through the planned `-cgroup` (milestone 3), if the `ctr run` spike is a go |
| distro packages, a container image, Homebrew | | one static binary per arch (milestone 7), `go install` and a source build will cover v1 |
| a tracer daemon, a web UI, remote collection | | v1 is one CLI run per trace; ui.perfetto.dev is the viewer |
| cgroup v1 and hybrid hierarchies; kernels older than 6.1 | | the launcher needs cgroup v2 and `CLONE_INTO_CGROUP`; 6.1 is the oldest tested kernel |
