#!/usr/bin/env bash
# Ground-truth checks: run workloads whose answer is known and save what
# sandbox-trace attributes. Run inside the VM as root from the repo root.
# Output: $OUT/<case>.txt (report) and .json (full report); OUT defaults to
# results/validation.
set -euo pipefail

bin=${BIN:-./bin/sandbox-trace}
out=${OUT:-results/validation}
tmp=/var/tmp/sandbox-trace-validate
mkdir -p "$out" "$tmp"

summary=$out/SUMMARY.txt
echo "kernel $(uname -r); VM load $(cut -d' ' -f1-3 /proc/loadavg); $(date -u +%FT%TZ)" >"$summary"
line() { # name, json
  jq -r --arg n "$1" '"\($n): wall \(.wall_ns/1e6*10|floor/10) ms, explained \(.explained_pct*10|floor/10)%; top: " + ([.by_detail[:3][] | "\(.name) \(.ns/1e6*10|floor/10) ms"] | join("; "))' "$2" | tee -a "$summary"
}

run() { # name, then command
  local name=$1
  shift
  {
    echo "\$ sandbox-trace run -- $*"
    "$bin" run -json "$out/$name.json" -top 8 -timeline 12 -- "$@"
  } >"$out/$name.txt" 2>&1
  line "$name" "$out/$name.json"
}

# 1. Sleep 200 ms: expect ~200 ms "blocked: clock_nanosleep (woken by irq)".
run sleep /bin/sleep 0.2

# 1b. The same sleep next to a busy loop on the same CPU: the timer irq that
#     ends the sleep interrupts the (traced) loop, which must not be named
#     as the waker. Expect ~200 ms "blocked: clock_nanosleep (woken by irq)".
# shellcheck disable=SC2016 # $! is for the inner shell
run irq-busy taskset -c 0 /bin/sh -c 'while :; do :; done & /bin/sleep 0.2; kill $!'

# shellcheck disable=SC2016 # the loops are for the inner shell
# 2. CPU-bound shell loop: expect mostly "cpu: user".
run cpu /bin/sh -c 'i=0; while [ $i -lt 300000 ]; do i=$((i+1)); done'

# 3. Four busy loops on one CPU: each runs ~1/4 of the time, so the
# shellcheck disable=SC2016
#    critical path (the last to finish) is mostly run-queue wait.
run runq taskset -c 0 /bin/sh -c 'for n in 1 2 3 4; do (i=0; while [ $i -lt 100000 ]; do i=$((i+1)); done) & done; wait'

# 4a. O_DIRECT 4 KiB reads (no page cache, no readahead): each read waits
#     on its own request, expect mostly "block I/O wait: read".
[ -f "$tmp/blob" ] || dd if=/dev/urandom of="$tmp/blob" bs=1M count=64 status=none
sync
# /bin/dd on Ubuntu 26.04 is uutils, whose iflag=direct fails with EINVAL.
run blockio-direct /usr/bin/gnudd if="$tmp/blob" of=/dev/null bs=4k count=2048 iflag=direct

# 4b. Buffered cold read of 64 MiB: readahead overlaps the I/O with the
#     copy, so expect mostly on-CPU "read" (untraced: sys ~70% of elapsed).
echo 3 >/proc/sys/vm/drop_caches
run blockio-buffered /bin/dd if="$tmp/blob" of=/dev/null bs=1M

# 5. Cold exec of a large binary: expect page faults blocked on I/O.
echo 3 >/proc/sys/vm/drop_caches
run majorfault /usr/bin/bpftrace --version

# 6. DNS answered after 50 ms by a loopback stub: expect ~50 ms "DNS wait".
./bin/dnsstub -serve -addr 127.0.0.1:18141 -delay 50ms &
stub=$!
trap 'kill $stub 2>/dev/null || true' EXIT
sleep 0.2
{
  echo "\$ sandbox-trace run -dns-port 18141 -- ./bin/dnsstub -addr 127.0.0.1:18141   # stub delay 50ms"
  "$bin" run -dns-port 18141 -json "$out/dns.json" -top 8 -timeline 12 -- ./bin/dnsstub -addr 127.0.0.1:18141
} >"$out/dns.txt" 2>&1
line dns "$out/dns.json"
