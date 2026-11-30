#!/usr/bin/env bash
# Provision the sandbox-trace Lima VM (Ubuntu 26.04, arm64 or amd64). Run inside the VM.
# Idempotent: safe to re-run.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq runc crun bpftrace clang llvm libbpf-dev bpftool \
  golang-go make jq strace shellcheck

# gVisor from its signed apt repo (the "latest" direct-download URL 404s).
if ! command -v runsc >/dev/null; then
  curl -fsSL https://gvisor.dev/archive.key |
    sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" |
    sudo tee /etc/apt/sources.list.d/gvisor.list >/dev/null
  sudo apt-get update -qq
  sudo apt-get install -y -qq runsc
fi

runc --version | head -1
crun --version | head -1
runsc --version | head -1
bpftrace --version
go version
