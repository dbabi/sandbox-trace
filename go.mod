module github.com/dbabi/sandbox-trace

go 1.26.0

// setup-go installs this release in CI; go 1.26.0 alone pins 1.26.0, which govulncheck flags (as in dbabi/agentbox)
toolchain go1.26.11

require github.com/cilium/ebpf v0.22.0

require golang.org/x/sys v0.50.0
