# Run inside the Lima VM (Linux). See README.md.
export GOPROXY := direct
GO ?= go

.PHONY: all build generate vmlinux test lint clean integration

all: lint test build

build:
	$(GO) build -o bin/sandbox-trace ./cmd/sandbox-trace
	$(GO) build -o bin/dnsstub ./tools/dnsstub

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/probe/bpf/vmlinux.h

generate: vmlinux
	$(GO) generate ./internal/probe/

test:
	$(GO) test -race ./...

# staticcheck and govulncheck run at the versions in go.mod (tools/tools.go).
lint:
	test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	$(GO) mod tidy -diff
	$(GO) vet ./...
	$(GO) run honnef.co/go/tools/cmd/staticcheck ./...
	shellcheck scripts/*.sh
	$(GO) run golang.org/x/vuln/cmd/govulncheck ./...

clean:
	rm -rf bin

# Root-only integration tests (load BPF, create cgroups). -race: only these
# tests run the reader and sampler goroutines that Run starts, on the real
# probe. A test binary run directly has no default timeout, so -test.timeout
# ends a hung test with a goroutine dump.
integration:
	$(GO) test -race -c -o bin/probe.test ./internal/probe/
	$(GO) test -race -c -o bin/collect.test ./internal/collect/
	$(GO) test -race -c -o bin/cli.test ./cmd/sandbox-trace/
	sudo bin/probe.test -test.v -test.count=1 -test.timeout=5m
	sudo bin/collect.test -test.v -test.count=1 -test.timeout=5m
	sudo bin/cli.test -test.v -test.count=1 -test.timeout=5m -test.run '^TestRunExitStatus$$'
