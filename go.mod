module github.com/dbabi/sandbox-trace

go 1.26.0

// setup-go installs this release in CI; go 1.26.0 alone pins 1.26.0, which govulncheck flags (as in dbabi/agentbox)
toolchain go1.26.11

require github.com/cilium/ebpf v0.22.0

require golang.org/x/sys v0.50.0

// lint tools that make lint runs, kept direct by tools/tools.go so Dependabot updates them
require (
	golang.org/x/vuln v1.10.0
	honnef.co/go/tools v0.8.2
)

require (
	github.com/BurntSushi/toml v1.6.0 // indirect
	golang.org/x/exp/typeparams v0.0.0-20260209203927-2842357ff358 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/telemetry v0.0.0-20261116191925-e77a43154acb // indirect
	golang.org/x/tools v0.53.0 // indirect
)
