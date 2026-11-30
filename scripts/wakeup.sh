#!/usr/bin/env bash
# Cost of waking the ring-buffer reader on every event vs once per 256 KiB.
# Interleaved runs of: untraced (-notrace), -wakeup-bytes 0, default.
# Run inside the VM as root from the repo root.
# Usage: wakeup.sh <name> <runs> -- <command...>
set -euo pipefail

name=${1:?name}
runs=${2:?runs}
shift 2
[ "${1:-}" = "--" ] && shift
repo=$(cd "$(dirname "$0")/.." && pwd)
bin=$repo/bin/sandbox-trace
out=$repo/results/wakeup
mkdir -p "$out"
tmp=$(mktemp -d -t sandbox-trace-wakeup.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
cold=${COLD:-0}

labels=(untraced wake-every-event wake-256KiB)
flags=("-notrace" "-wakeup-bytes 0" "-wakeup-bytes 262144")
declare -A samples
for ((i = 0; i < runs; i++)); do
  for j in "${!labels[@]}"; do
    if [ "$cold" = 1 ]; then sync; echo 3 >/proc/sys/vm/drop_caches; fi
    read -ra f <<<"${flags[$j]}"
    "$bin" run "${f[@]}" -json "$tmp/wk.json" -- "$@" >/dev/null 2>&1
    samples[${labels[$j]}]+="$(jq '.wall_ns/1000|floor' "$tmp/wk.json") "
  done
done

median() { tr ' ' '\n' | grep -v '^$' | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
{
  echo "workload: $*"
  echo "runs: $runs per config, interleaved; cold page cache: $cold; $(date -u +%FT%TZ)"
  base=$(echo "${samples[untraced]}" | median)
  for l in "${labels[@]}"; do
    m=$(echo "${samples[$l]}" | median)
    printf '%-18s median %9sus  x%-5s %s\n' "$l" "$m" "$(awk -v a="$m" -v b="$base" 'BEGIN{printf "%.2f", a/b}')" "${samples[$l]}"
  done
} | tee "$out/$name.txt"
