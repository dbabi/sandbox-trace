#!/usr/bin/env bash
# Ground-truth checks: run workloads whose answer is known, check what
# sandbox-trace attributes against a pass rule per case, and exit 1 if any
# case fails. Run inside the VM as root from the repo root.
# Output in OUT (default results/validation): <case>.txt (report), .json
# (full report), .json.gz (capture), the untraced runs behind the
# disk-dependent bounds, and SUMMARY.txt (PASS or FAIL, the rule and the
# measured value per case).
set -euo pipefail

repo=$PWD
bin=${BIN:-./bin/sandbox-trace}
out=${OUT:-$repo/results/validation}
# Scratch on a disk (/var/tmp, not tmpfs): the block I/O cases read a blob here.
tmp=$(mktemp -d /var/tmp/sandbox-trace-validate.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$out"
# The traced DNS client runs from the VM's disk, not from the host-shared mount.
cp ./bin/dnsstub "$tmp/dnsstub"
TIMEFORMAT='%3R %3U %3S' # bash time: elapsed, user, sys (s)

summary=$out/SUMMARY.txt
echo "arch $(uname -m); kernel $(uname -r); VM load $(cut -d' ' -f1-3 /proc/loadavg); $(date -u +%FT%TZ); every case also needs exit 0, explained >= 99%, lost 0" >"$summary"

run() { # name, then sandbox-trace run flags, --, command
  local name=$1
  shift
  rm -f "$out/$name.json" "$out/$name.json.gz"
  # The command's stdout and stderr go to the VM's disk, not to the
  # host-shared mount, and are copied to $out after the run.
  {
    echo "\$ sandbox-trace run $*"
    # sandbox-trace exits non-zero if it or the command fails. The check
    # then fails the case, and the other cases still run.
    "$bin" run -record "$out/$name.json.gz" -json "$out/$name.json" -top 8 -timeline 12 "$@" || true
  } >"$tmp/$name.txt" 2>&1
  cp "$tmp/$name.txt" "$out/$name.txt"
}

failed=0
# shellcheck disable=SC2016 # jq variables
lib='def ms: . / 1e6;
def share($ns): $ns * 100 / .wall_ns;
def kind($k): [.by_kind[] | select(.name == $k) | .ns] | add // 0;
def detail($re): [.by_detail[] | select(.name | test($re)) | .ns] | add // 0;'
# check name what unit lo hi value: the case passes if lo <= value <= hi (an
# empty bound is no bound, and a case with no bound at all fails), its exit
# code is 0, explained >= 99% and no event was lost. value is a jq expression
# over the case's report, with the defs in lib; unit is " ms" or "%" (share
# of the wall).
check() {
  local l
  l=$(jq -r --arg n "$1" --arg what "$2" --arg u "$3" --arg lo "$4" --arg hi "$5" "$lib"'
    ('"$6"') as $v
    | (if $lo != "" and $hi != "" then "\($lo)-\($hi)\($u)" elif $lo != "" then ">= \($lo)\($u)" elif $hi != "" then "<= \($hi)\($u)" else "no bound" end) as $rule
    | (($lo != "" or $hi != "") and ($lo == "" or $v >= ($lo | tonumber)) and ($hi == "" or $v <= ($hi | tonumber))
      and .exit_code == 0 and .explained_pct >= 99 and .lost_events == 0) as $ok
    | "\($n): \(if $ok then "PASS" else "FAIL" end)  \($what) \($v * 10 | floor / 10)\($u) (pass: \($rule))"
      + "; exit \(.exit_code), explained \(.explained_pct * 10 | floor / 10)%, lost \(.lost_events)"
      + "; wall \(.wall_ns / 1e6 * 10 | floor / 10) ms; top: " + ([.by_detail[:3][] | "\(.name) \(.ns / 1e6 * 10 | floor / 10) ms"] | join("; "))' \
    "$out/$1.json" 2>/dev/null) || l="$1: FAIL  no report (see $1.txt)"
  echo "$l" | tee -a "$summary"
  [[ $l == "$1: PASS"* ]] || failed=1
}

median() { tr ' ' '\n' | grep -v '^$' | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
# untraced file evict command...: time 5 untraced runs of the command, each
# right after the evict command, save them and their exit codes to file and
# set real, user and sys to the medians (s). The disk and the host cache set
# the answer of the disk-dependent cases, so their bounds come from these
# runs. If an evict or a run fails, real, user and sys are empty, so the case
# gets no bound and fails; the script goes on with the next case.
untraced() {
  local f=$1 evict=$2 i t r u s e x ok=1 rs='' us='' ss='' n=5
  shift 2
  echo "# untraced cold runs on this machine; bash time: elapsed user sys (s)" >"$f"
  for ((i = 0; i < n; i++)); do
    e=0 x=0
    eval "$evict" || e=$?
    # bash time prints the timing also when the command fails.
    t=$({ time "$@" >/dev/null 2>&1; } 2>&1) || x=$?
    ((e == 0 && x == 0)) || ok=0
    read -r r u s <<<"$t"
    rs+="$r " us+="$u " ss+="$s "
    printf '$ %s   # exit %s\n$ %s   # exit %s\n%s\n' "$evict" "$e" "$*" "$x" "$t" >>"$f"
  done
  real=$(echo "$rs" | median) user=$(echo "$us" | median) sys=$(echo "$ss" | median)
  echo "median of $n: elapsed $real user $user sys $sys" >>"$f"
  ((ok)) || {
    real='' user='' sys=''
    echo "no bound: an evict or a run failed" >>"$f"
  }
}
drop='sync; echo 3 >/proc/sys/vm/drop_caches'

# 1. Sleep 200 ms: expect ~200 ms "blocked: clock_nanosleep (woken by irq)".
run sleep -- /bin/sleep 0.2
check sleep 'blocked: [clock_]nanosleep (woken by irq)' ' ms' 190 '' 'detail("^blocked: (clock_)?nanosleep [(]woken by irq[)]$") | ms'

# 1b. The same sleep next to a busy loop on the same CPU: the timer irq that
#     ends the sleep interrupts the (traced) loop, which must not be named
#     as the waker. Expect ~200 ms "blocked: clock_nanosleep (woken by irq)".
# shellcheck disable=SC2016 # $! is for the inner shell
run irq-busy -- taskset -c 0 /bin/sh -c 'while :; do :; done & /bin/sleep 0.2; kill $!'
check irq-busy 'blocked: [clock_]nanosleep (woken by irq)' ' ms' 190 '' 'detail("^blocked: (clock_)?nanosleep [(]woken by irq[)]$") | ms'

# shellcheck disable=SC2016 # the loops are for the inner shell
# 2. CPU-bound shell loop: expect mostly "cpu: user".
run cpu -- /bin/sh -c 'i=0; while [ $i -lt 300000 ]; do i=$((i+1)); done'
check cpu 'cpu: user share' % 95 '' 'share(kind("cpu: user"))'

# 3. Four busy loops on one CPU: each runs ~1/4 of the time, so the
# shellcheck disable=SC2016
#    critical path (the last to finish) is mostly run-queue wait.
run runq -- taskset -c 0 /bin/sh -c 'for n in 1 2 3 4; do (i=0; while [ $i -lt 100000 ]; do i=$((i+1)); done) & done; wait'
check runq 'run-queue wait share' % 65 85 'share(kind("run-queue wait"))'

# 4a. O_DIRECT 4 KiB reads (no page cache, no readahead): each read waits
#     on its own request, expect mostly "block I/O wait: read".
dd if=/dev/urandom of="$tmp/blob" bs=1M count=64 status=none
sync
# /bin/dd on Ubuntu 26.04 is uutils, whose iflag=direct fails with EINVAL.
run blockio-direct -- /usr/bin/gnudd if="$tmp/blob" of=/dev/null bs=4k count=2048 iflag=direct
check blockio-direct 'block I/O wait share' % 50 '' 'share(kind("block I/O wait"))'

# 4b. Buffered cold read of 64 MiB: readahead overlaps the I/O with the
#     copy, so expect mostly on-CPU "read": its share of the wall within 15
#     points of the untraced sys share (sys / elapsed). Each run evicts only
#     the blob's pages, so /bin/dd and the dentry and inode caches stay warm.
#     The traced and the untraced runs use the same /bin/dd.
evict="/usr/bin/gnudd if=$tmp/blob iflag=nocache count=0 status=none"
/bin/dd if="$tmp/blob" of=/dev/null bs=1M count=1 status=none || true # warm /bin/dd; if it fails, its runs below fail the case
untraced "$out/buffered-read-time.txt" "$evict" /bin/dd if="$tmp/blob" of=/dev/null bs=1M
read -r lo hi <<<"$(awk -v r="$real" -v s="$sys" 'BEGIN { if (r > 0) { x = s / r * 100; printf "%.1f %.1f\n", (x > 15 ? x - 15 : 0), x + 15 } }')"
[ -z "$lo" ] || echo "expected traced cpu: syscall: read share of the wall: $lo-$hi% (untraced sys share +-15 points)" >>"$out/buffered-read-time.txt"
eval "$evict" || { lo='' hi=''; echo "no bound: the evict before the traced run failed" >>"$out/buffered-read-time.txt"; }
run blockio-buffered -- /bin/dd if="$tmp/blob" of=/dev/null bs=1M
check blockio-buffered 'cpu: syscall: read share (untraced: buffered-read-time.txt)' % "$lo" "$hi" 'share(detail("^cpu: syscall: read$"))'

# 5. Cold exec of a large binary: expect page faults blocked on I/O. They
#    and block I/O wait take at least half the untraced off-CPU time
#    (elapsed - user - sys), in ms, not as a share of the wall: tracing
#    adds CPU time, so it makes the wall longer but not the I/O.
untraced "$out/majorfault-time.txt" "$drop" /usr/bin/bpftrace --version
lo=$(awk -v r="$real" -v u="$user" -v s="$sys" 'BEGIN { x = (r - u - s) * 500; if (r > 0 && x > 0) printf "%.1f", x }')
[ -z "$lo" ] || echo "expected traced page fault: blocked on I/O + block I/O wait: >= $lo ms (half the untraced elapsed - user - sys)" >>"$out/majorfault-time.txt"
eval "$drop" || { lo=''; echo "no bound: the evict before the traced run failed" >>"$out/majorfault-time.txt"; }
run majorfault -- /usr/bin/bpftrace --version
check majorfault 'page fault: blocked on I/O + block I/O wait (untraced: majorfault-time.txt)' ' ms' "$lo" '' '(detail("^page fault: blocked on I/O") + kind("block I/O wait")) | ms'

# 6. DNS answered after 50 ms by a loopback stub: expect ~50 ms "DNS wait".
"$tmp/dnsstub" -serve -addr 127.0.0.1:18141 -delay 50ms &
stub=$!
trap 'kill $stub 2>/dev/null || true; rm -rf "$tmp"' EXIT
sleep 0.2
run dns -dns-port 18141 -- "$tmp/dnsstub" -addr 127.0.0.1:18141
check dns 'DNS wait (the stub answers after 50 ms)' ' ms' 45 55 'kind("DNS wait") | ms'

exit "$failed"
