# Status

Updated 2026-12-01. v0 is done. Waiting on the owner to decide about
publishing.

## v0 "done when" checklist

- [x] `sandbox-trace run -- <container start command>` prints a breakdown
  that explains ≥90% of a cold start's wall time. Every run explained
  100.0%; the minimum is over 15 runs per runtime
  ([results/runtimes/SUMMARY.txt](results/runtimes/SUMMARY.txt)).
- [x] `results/` shows it on 3 runtimes:
  - runc 1.4.0, crun 1.21, gVisor runsc systrap
  - plus runsc on the KVM platform under nested virt
    ([results/runtimes-nested/](results/runtimes-nested/))
- [x] Tests cover the aggregation logic:
  - `internal/analyze`: synthetic schedules, a randomized partition
    property test, a real recorded capture
  - unit tests for event decoding, capture format, cgroups, syscalls,
    flags and the DNS stub
  - root-only end-to-end tests (`make integration`,
    [results/integration.txt](results/integration.txt))
- [x] README.md lists the kernel requirements.

Quality gate: `make all` = gofmt, `go mod tidy -diff`, `go vet`,
staticcheck, shellcheck, govulncheck, `go test -race`, build. Output:
[results/checks.txt](results/checks.txt) (re-run after the last code
change).

## What works

- Tracing a command and every process it forks:
  - scheduler, syscalls, page faults, block I/O, DNS (UDP port)
  - `memory.current` per cgroup
- Critical-path partition of wall time, plus per-cgroup and per-PID-namespace
  sums, per-cgroup timelines and a process-event timeline.
- `-record` / `analyze`: offline re-analysis on Linux or macOS (CI checks
  both); `-json` writes the full report.
- `-perfetto`: thread states and the critical path as Chrome trace JSON
  for ui.perfetto.dev ([results/perfetto/](results/perfetto/)).
- Ground-truth validation of each category
  ([results/validation/SUMMARY.txt](results/validation/SUMMARY.txt)).
  The buffered-read case fails its pass rule.
- Overhead measured with a no-probe baseline (runc x1.11, worst case
  x3.4 at 400k syscalls), plus a per-hook ablation
  ([results/overhead/](results/overhead/)).

## Next (not started)

1. `-cgroup` mode for daemon-based runtimes (dockerd/containerd), where
   the work is not in the command's process tree.
2. x86-64: test the amd64 object, including its irq-context check through
   the per-CPU preempt count (`in_irq_ctx` in the BPF code).
3. Guest-side tracing for Firecracker (host side would follow the VMM
   process; guest side needs an agent in the guest kernel).
4. Lower per-syscall cost (~0.5 µs now), e.g. aggregate syscalls
   in-kernel off the critical path.

## Runs for the owner's x86 PC (later)

Nested KVM did work here (gVisor KVM platform), but every guest-kernel
clock read traps under nested virt, so these are better on bare metal:

- runsc `--platform=kvm` cold starts, without nested virt
- Firecracker and Kata cold starts, host side, and the guest side once (3)
  exists
- the whole `scripts/runtimes.sh` set on x86-64, to test the amd64 object
  and its irq-waker check

## Blocked / needs the owner

- Publishing. Creating the GitHub repo and pushing is the owner's call.
  Local history is ready: every commit uses
  `Ammar Al-Dbabi <aldbabi.ammar@gmail.com>`, and no other identity appears in
  any file or capture.

## Environment notes

- The VM `sandbox-trace` is **stopped**. Its disk is 6.1 GB (du -sh ~/.lima/sandbox-trace/disk, 2026-12-01). Delete it with
  `limactl delete sandbox-trace` when this project is finished; it is kept
  for now so the experiments can be re-run.
- The VM crashed once (VZ `VirtualMachineStateError`, 18:53:06) during
  runtime runs with nested virt on. A later nested pass (24 starts, incl.
  runsc-kvm) ran clean, and so did the one of 2026-12-01, so the trigger
  is unknown.
- Benchmarks are noisy: the host ran other heavy jobs and VMs. Its
  1-minute load average on 18 cores was 33 to 80 in the first runs, 23 to
  43 around the second runtimes pass, 354 to 406 around the stdio test and
  57 to 60 around the nested pass
  ([results/vm/host-load.txt](results/vm/host-load.txt)). All comparisons
  are interleaved medians.
