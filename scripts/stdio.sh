#!/usr/bin/env bash
# Do crun's fchown waits that a kworker ends come from the scripts giving the
# traced command a file on the host-shared mount as stdout and stderr?
# Interleaves traced crun starts with two settings for the command's stdout
# and stderr:
#   shared: one file in results/stdio with the report, on the host-shared
#           mount (what runtimes.sh and favordynmods.sh used to do)
#   vm:     a file on the VM's disk (what they do now); the report goes to
#           results/stdio after the command exits
# Run inside the VM as root from the repo root, which the VM mounts from the
# host.
set -euo pipefail

runs=${RUNS:-15}
repo=$PWD
bin=$repo/bin/sandbox-trace
out=$repo/results/stdio
bundle=/var/lib/sandbox-trace/bundles/true
mkdir -p "$out"
js=$(mktemp -d /var/tmp/sandbox-trace-stdio.XXXXXX) # full JSON reports, the vm setting's command output
trap 'rm -rf "$js"' EXIT

cd "$bundle"
for ((i = 0; i < runs; i++)); do
  # Alternate which setting starts first, so neither always runs second.
  order=(shared vm)
  ((i % 2 == 0)) || order=(vm shared)
  for s in "${order[@]}"; do
    if [ "$s" = shared ]; then
      "$bin" run -record "$out/$s-$i.json.gz" -json "$js/$s-$i.json" -- crun run "sandbox-trace-$s$i" >"$out/$s-$i.txt" 2>&1
    else
      "$bin" run -record "$out/$s-$i.json.gz" -json "$js/$s-$i.json" -- crun run "sandbox-trace-$s$i" >"$out/$s-$i.txt" 2>"$js/err" || { cat "$js/err" >&2; exit 1; }
    fi
  done
done

median() { tr ' ' '\n' | grep -v '^$' | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
{
  echo "traced crun cold start (Alpine /bin/true), $runs runs per setting, interleaved, the first setting alternating"
  echo "kernel $(uname -r); VM load at end $(cut -d' ' -f1-3 /proc/loadavg); $(date -u +%FT%TZ)"
  echo "crun $(crun --version | head -1 | awk '{print $3}'); results/stdio is on $(findmnt -no FSTYPE -T "$out")"
  echo
  printf '%-8s %12s  %s\n' setting median_wall 'reports with a "blocked: fchown (woken by kworker" by_detail row'
  for s in shared vm; do
    w=$(for ((i = 0; i < runs; i++)); do jq '.wall_ns/1000|floor' "$js/$s-$i.json"; done | median)
    n=$(for ((i = 0; i < runs; i++)); do jq 'any(.by_detail[]; .name | startswith("blocked: fchown (woken by kworker"))' "$js/$s-$i.json"; done | grep -c true || true)
    printf '%-8s %10sus  %s of %s\n' "$s" "$w" "$n" "$runs"
  done
  echo
  for s in shared vm; do
    echo "$s wall_us: $(for ((i = 0; i < runs; i++)); do jq '.wall_ns/1000|floor' "$js/$s-$i.json"; done | tr '\n' ' ')"
  done
} | tee "$out/SUMMARY.txt"
