#!/usr/bin/env bash
# Does the cgroup2 "favordynmods" mount option remove the RCU grace-period
# wait that sandbox-trace shows in runc's cgroup.procs write?
# Interleaves runs with the option off and on (remount between runs).
# Run inside the VM as root from the repo root. Restores the option to off.
set -euo pipefail

runs=${RUNS:-15}
repo=$PWD
bin=$repo/bin/sandbox-trace
out=$repo/results/favordynmods
bundle=/var/lib/sandbox-trace/bundles/true
mkdir -p "$out"
base=$(findmnt -no OPTIONS /sys/fs/cgroup | tr ',' '\n' | grep -v -e '^rw$' -e '^favordynmods$' -e '^seclabel$' | paste -sd, -)
src=$(findmnt -no SOURCE /sys/fs/cgroup)

set_mode() { # off|on
  # Name the source: then mount replaces the options. With only the mount
  # point, it adds the mount's current options, so favordynmods stays on.
  if [ "$1" = on ]; then
    mount -o "remount,$base,favordynmods" "$src" /sys/fs/cgroup
  else
    mount -o "remount,$base" "$src" /sys/fs/cgroup
  fi
  case ",$(findmnt -no OPTIONS /sys/fs/cgroup)," in *,favordynmods,*) now=on ;; *) now=off ;; esac
  [ "$now" = "$1" ] || { echo "favordynmods.sh: favordynmods is $now after the remount to $1" >&2; exit 1; }
}
tmp=$(mktemp -d /var/tmp/sandbox-trace-fdm.XXXXXX)
trap 'rm -rf "$tmp"; set_mode off' EXIT

cd "$bundle"
declare -A untraced traced rcu
for ((i = 0; i < runs; i++)); do
  for m in off on; do
    set_mode "$m"
    # Both starts give the command the same stdout and stderr (sandbox-trace's
    # stderr): $tmp/err, on the VM's disk, shown if sandbox-trace fails. Only
    # the report goes to $out, after the command exits.
    "$bin" run -notrace -json "$tmp/u.json" -- runc run "sandbox-trace-f$i" >/dev/null 2>"$tmp/err" || { cat "$tmp/err" >&2; exit 1; }
    untraced[$m]+="$(jq '.wall_ns/1000|floor' "$tmp/u.json") "
    "$bin" run -record "$out/$m-$i.json.gz" -json "$tmp/fdm.json" -- runc run "sandbox-trace-g$i" >"$out/$m-$i.txt" 2>"$tmp/err" || { cat "$tmp/err" >&2; exit 1; }
    traced[$m]+="$(jq '.wall_ns/1000|floor' "$tmp/fdm.json") "
    rcu[$m]+="$(jq '[.by_detail[] | select(.name | test("woken by rcu")) | .ns] | add // 0 | ./1000|floor' "$tmp/fdm.json") "
  done
done

median() { tr ' ' '\n' | grep -v '^$' | sort -n | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}'; }
{
  echo "runc cold start (Alpine /bin/true), $runs runs per mode, interleaved; kernel $(uname -r)"
  echo "cgroup2 base options: $base; findmnt checked favordynmods after each remount"
  printf '%-14s %14s %14s %22s\n' favordynmods untraced_med traced_med rcu_wait_on_crit_path
  for m in off on; do
    printf '%-14s %12sus %12sus %20sus\n' "$m" "$(echo "${untraced[$m]}" | median)" "$(echo "${traced[$m]}" | median)" "$(echo "${rcu[$m]}" | median)"
  done
  echo
  for m in off on; do
    echo "$m untraced_us: ${untraced[$m]}"
    echo "$m traced_us:   ${traced[$m]}"
    echo "$m rcu_us:      ${rcu[$m]}"
  done
} | tee "$out/SUMMARY.txt"
