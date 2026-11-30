#!/usr/bin/env bash
# Build an OCI bundle from the Alpine minirootfs. Run inside the VM as root.
# Usage: mk-bundle.sh <bundle-dir> [cmd...]   (default cmd: /bin/true)
set -euo pipefail

dir=${1:?bundle dir}
shift
args=("$@")
[ ${#args[@]} -eq 0 ] && args=(/bin/true)

ver=3.22.8
arch=$(uname -m) # aarch64 or x86_64, the names Alpine uses
tarball=/var/cache/sandbox-trace/alpine-minirootfs-${ver}-${arch}.tar.gz
sha=/var/cache/sandbox-trace/alpine-minirootfs-${ver}-${arch}.tar.gz.sha256
url=https://dl-cdn.alpinelinux.org/alpine/v${ver%.*}/releases/${arch}/alpine-minirootfs-${ver}-${arch}.tar.gz

mkdir -p /var/cache/sandbox-trace
if [ ! -f "$tarball" ]; then
  curl -fsSL -o "$tarball" "$url"
  curl -fsSL -o "$sha" "$url.sha256"
fi
(cd /var/cache/sandbox-trace && sha256sum -c "$(basename "$sha")" >/dev/null)

rm -rf "$dir"
mkdir -p "$dir/rootfs"
tar -xzf "$tarball" -C "$dir/rootfs"
cd "$dir"
runc spec
# Non-interactive, given args, read-only rootfs. The default spec already
# creates fresh pid/net/ipc/uts/mount namespaces (net has only lo).
jq --argjson a "$(printf '%s\n' "${args[@]}" | jq -R . | jq -s .)" \
  '.process.terminal=false | .process.args=$a | .root.readonly=true' \
  config.json >config.json.new
mv config.json.new config.json
echo "bundle ready: $dir -> ${args[*]}"
