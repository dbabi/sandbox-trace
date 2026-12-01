#!/usr/bin/env bash
# Cold-start comparison across OCI runtimes. For each runtime, interleaved:
# one untraced start (same launcher, -notrace) and one traced start, RUNS
# times. Keeps every report
# and capture, and writes a summary with medians.
# Run inside the VM as root from the repo root.
set -euo pipefail

runs=${RUNS:-10}
repo=$PWD
bin=$repo/bin/sandbox-trace
bundle=${BUNDLE:-/var/lib/sandbox-trace/bundles/true}
out=${OUT:-$repo/results/runtimes}
mkdir -p "$out"
js=$(mktemp -d /var/tmp/sandbox-trace-runtimes.XXXXXX) # full JSON reports, the command's output
trap 'rm -rf "$js"' EXIT

declare -A cmd=(
  [runc]="runc run"
  [crun]="crun run"
  [runsc-systrap]="runsc --network=none --platform=systrap run"
  [runsc-kvm]="runsc --network=none --platform=kvm run"
)
read -ra order <<<"${RUNTIMES:-runc crun runsc-systrap runsc-kvm}"

[ "${SUMMARY_ONLY:-0}" = 1 ] || cd "$bundle"
declare -A untraced
[ "${SUMMARY_ONLY:-0}" = 1 ] && [ -f "$out/untraced.txt" ] && while read -r r v; do untraced[$r]=$v; done <"$out/untraced.txt"
for ((i = 0; i < runs && ${SUMMARY_ONLY:-0} != 1; i++)); do
  for r in "${order[@]}"; do
    read -ra c <<<"${cmd[$r]}"
    # Both starts give the command the same stdout and stderr (sandbox-trace's
    # stderr): $js/err, on the VM's disk, shown if sandbox-trace fails. Only
    # the report goes to $out, after the command exits.
    "$bin" run -notrace -json "$js/u.json" -- "${c[@]}" "sandbox-trace-u$i" >/dev/null 2>"$js/err" || { cat "$js/err" >&2; exit 1; }
    untraced[$r]+="$(jq '.wall_ns/1000|floor' "$js/u.json") "
    "$bin" run -record "$out/$r-$i.json.gz" -json "$js/$r-$i.json" -- "${c[@]}" "sandbox-trace-t$i" >"$out/$r-$i.txt" 2>"$js/err" || { cat "$js/err" >&2; exit 1; }
  done
done

if [ "${SUMMARY_ONLY:-0}" != 1 ]; then
  for r in "${order[@]}"; do echo "$r ${untraced[$r]}"; done >"$out/untraced.txt"
fi

# The summary reads the full JSON reports. Rebuild missing ones (all of them
# with SUMMARY_ONLY=1) from the captures in $out.
for r in "${order[@]}"; do
  for ((i = 0; i < runs; i++)); do
    [ -f "$js/$r-$i.json" ] || "$bin" analyze -json "$js/$r-$i.json" "$out/$r-$i.json.gz" >/dev/null
  done
done

median() { tr ' ' '\n' | grep -v '^$' | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
# shares prints the median pct of each row in the rows field $2 of the
# reports of runtime $1.
shares() {
  for i in $(seq 0 $((runs - 1))); do F=$2 jq -r '.[env.F][] | "\(.name)\t\(.pct)"' "$js/$1-$i.json"; done |
    awk -F'\t' '{v[$1]=v[$1] " " $2} END {for (k in v) print k "\t" v[k]}' |
    while IFS=$'\t' read -r k vs; do printf '  %6.1f%%  %s\n' "$(echo "$vs" | median)" "$k"; done | sort -rn
}
{
  echo "cold start of an Alpine /bin/true container; $runs runs per runtime, interleaved"
  echo "kernel $(uname -r); VM load at end $(cut -d' ' -f1-3 /proc/loadavg); $(date -u +%FT%TZ)"
  # In the Lima VM, /dev/kvm exists only with nestedVirtualization: true.
  # shortcut: with SUMMARY_ONLY=1 this and the line above describe the machine
  # that writes the summary, not the one that ran the starts; record them at
  # run time if summaries get rebuilt on another machine.
  echo "/dev/kvm $([ -e /dev/kvm ] && echo present || echo absent)"
  echo "runc $(runc --version | head -1 | awk '{print $3}'), crun $(crun --version | head -1 | awk '{print $3}'), runsc $(runsc --version | head -1 | awk '{print $3}')"
  echo
  printf '%-14s %10s %10s %9s %9s %9s %9s %9s %10s\n' runtime untraced traced overhead expl_min expl_med spec_min spec_med ready
  for r in "${order[@]}"; do
    u=$(echo "${untraced[$r]}" | median)
    t=$(for i in $(seq 0 $((runs - 1))); do jq '.wall_ns/1000|floor' "$js/$r-$i.json"; done | median)
    emin=$(for i in $(seq 0 $((runs - 1))); do jq '.explained_pct' "$js/$r-$i.json"; done | sort -n | head -1)
    emed=$(for i in $(seq 0 $((runs - 1))); do jq '.explained_pct' "$js/$r-$i.json"; done | median)
    smin=$(for i in $(seq 0 $((runs - 1))); do jq '.specific_pct' "$js/$r-$i.json"; done | sort -n | head -1)
    smed=$(for i in $(seq 0 $((runs - 1))); do jq '.specific_pct' "$js/$r-$i.json"; done | median)
    rd=$(for i in $(seq 0 $((runs - 1))); do jq '.ready_ns/1000|floor' "$js/$r-$i.json"; done | median)
    printf '%-14s %8sus %8sus %8sx %8.1f%% %8.1f%% %8.1f%% %8.1f%% %8sus\n' "$r" "$u" "$t" "$(awk -v a="$t" -v b="$u" 'BEGIN{printf "%.2f", a/b}')" "$emin" "$emed" "$smin" "$smed" "$rd"
  done
  echo
  echo "median share of traced wall time by category"
  for r in "${order[@]}"; do
    echo "$r:"
    shares "$r" by_kind
  done
  echo
  echo "median share of the time to the first exec in new pidns by category"
  echo "(not runsc: its first exec in new pidns is runsc itself, not the container's program)"
  for r in "${order[@]}"; do
    case $r in runsc*) continue ;; esac
    echo "$r:"
    shares "$r" ready_by_kind
  done
} | tee "$out/SUMMARY.txt"
