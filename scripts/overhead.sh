#!/usr/bin/env bash
# Measure tracing overhead: wall time of a workload untraced vs traced with
# growing hook sets, interleaved round-robin so host noise hits all configs.
# Run inside the VM as root from the repo root.
# Usage: overhead.sh <name> <runs> -- <command...>
# Both are the report's wall (release of the command to wait() returning)
# through the same launcher; "untraced" uses -notrace, so no probe is loaded.
set -euo pipefail

name=${1:?name}
runs=${2:?runs}
shift 2
[ "${1:-}" = "--" ] && shift
bin=${BIN:-./bin/sandbox-trace}
out=$(cd "$(dirname "$0")/.." && pwd)/results/overhead
mkdir -p "$out"
tmp=$(mktemp -d -t sandbox-trace-overhead.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
cold=${COLD:-0} # 1: drop the page cache before every run

configs=(untraced sched "sched,syscalls" "sched,syscalls,faults" "sched,syscalls,faults,block,dns" "sched,syscalls,faults,block,dns+nomem")
declare -A samples

prep() { if [ "$cold" = 1 ]; then sync; echo 3 >/proc/sys/vm/drop_caches; fi; }

for ((i = 0; i < runs; i++)); do
  for c in "${configs[@]}"; do
    prep
    if [ "$c" = untraced ]; then
      "$bin" run -notrace -json "$tmp/oh.json" -- "$@" >/dev/null 2>&1
      ms=$(jq '.wall_ns/1000|floor' "$tmp/oh.json")
    else
      mem=5ms
      case $c in *+nomem) mem=-1ms ;; esac
      "$bin" run -hooks "${c%+nomem}" -mem-interval "$mem" -json "$tmp/oh.json" -- "$@" >/dev/null 2>&1
      ms=$(jq '.wall_ns/1000|floor' "$tmp/oh.json")
    fi
    samples[$c]+="$ms "
  done
done

median() { tr ' ' '\n' | grep -v '^$' | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
{
  echo "workload: $*"
  echo "runs: $runs per config, interleaved; cold page cache: $cold"
  echo "host load at end: $(cat /proc/loadavg)"
  printf '%-40s %12s  %s\n' config median_us samples_us
  base=$(echo "${samples[untraced]}" | median)
  for c in "${configs[@]}"; do
    m=$(echo "${samples[$c]}" | median)
    printf '%-40s %12s  x%-5s %s\n' "$c" "$m" "$(awk -v a="$m" -v b="$base" 'BEGIN{printf "%.2f", a/b}')" "${samples[$c]}"
  done
} | tee "$out/$name.txt"
