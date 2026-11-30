package probe

// vmlinux.h comes from the running kernel's BTF (make vmlinux). The compiled
// objects are committed so building does not need clang.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -target arm64,amd64 -cc clang -cflags "-O2 -g -Wall -Werror -Wno-missing-declarations" trace bpf/trace.bpf.c -- -Ibpf
