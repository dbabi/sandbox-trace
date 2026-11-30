# Run inside the Lima VM (Linux). See README.md.
export GOPROXY := direct
GO ?= go

.PHONY: all build generate vmlinux test lint clean integration

all: lint test build

build:
	$(GO) build -o bin/sandbox-trace ./cmd/sandbox-trace

vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > internal/probe/bpf/vmlinux.h

generate: vmlinux
	$(GO) generate ./internal/probe/

test:
	$(GO) test -race ./...

lint:
	test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	$(GO) vet ./...
	shellcheck scripts/*.sh

clean:
	rm -rf bin

# Root-only integration tests (load BPF, create cgroups).
integration:
	$(GO) test -c -o bin/probe.test ./internal/probe/
	$(GO) test -c -o bin/collect.test ./internal/collect/
	$(GO) test -c -o bin/cli.test ./cmd/sandbox-trace/
	sudo bin/probe.test -test.v -test.count=1
	sudo bin/collect.test -test.v -test.count=1
	sudo bin/cli.test -test.v -test.count=1 -test.run '^TestRunExitStatus$$'
