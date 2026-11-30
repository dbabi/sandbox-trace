package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dbabi/sandbox-trace/internal/cgroups"
	"github.com/dbabi/sandbox-trace/internal/collect"
	"github.com/dbabi/sandbox-trace/internal/probe"
)

const shimArg = collect.ShimArg

func shim(args []string) error { return collect.Shim(args) }

// runCmd traces a command and writes the outputs. It returns the status
// for sandbox-trace to exit with: the command's own.
func runCmd(args []string) (int, error) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	setUsage(fs, "run [flags] -- <command> [args...]",
		"Traces the command and every process it forks (needs root). The report\ngoes to stdout. The traced command's stdout and stderr go to stderr.")
	var o outFlags
	o.register(fs)
	record := fs.String("record", "", "save the raw capture to `file` (gzip JSON) for 'analyze'")
	dnsPort := fs.Uint("dns-port", 53, "UDP port treated as DNS")
	memEvery := fs.Duration("mem-interval", 5*time.Millisecond, "memory.current sampling interval (negative: off)")
	wakeup := fs.Uint64("wakeup-bytes", probe.DefaultWakeupBytes, "pending ring-buffer bytes that wake the reader (0: every event; for overhead experiments)")
	noTrace := fs.Bool("notrace", false, "run through the same launcher without probes (overhead baseline)")
	hooks := fs.String("hooks", strings.Join(probe.Groups, ","), "hook groups to attach (sched is always on)")
	duration := fs.Duration("duration", 0, "stop tracing this long after the start even if the command still runs; it is not killed (0: when it exits)")
	killLeft := fs.Bool("kill-leftovers", false, "at the end, kill every process still in the launch cgroup (cgroup.kill) and remove the cgroup")
	redact := fs.Bool("redact", false, "keep only argv[0] of the command in the capture and the reports; each later argument becomes <redacted>")
	fs.Parse(args)
	cmd := fs.Args()
	if len(cmd) == 0 {
		return 0, fmt.Errorf("run: no command (use: run [flags] -- cmd args...)")
	}
	if *dnsPort == 0 || *dnsPort > 65535 {
		return 0, fmt.Errorf("run: bad -dns-port %d", *dnsPort)
	}
	if *duration < 0 {
		return 0, fmt.Errorf("run: bad -duration %v", *duration)
	}
	if err := o.check(); err != nil {
		return 0, fmt.Errorf("run: %w", err)
	}
	if *memEvery == 0 {
		return 0, fmt.Errorf("run: bad -mem-interval 0 (negative turns sampling off)")
	}
	// The ring buffer never holds this much pending data, so the reader
	// would sleep until the end and records would be lost.
	if *wakeup >= probe.RingBytes {
		return 0, fmt.Errorf("run: bad -wakeup-bytes %d (want less than the ring buffer, %d MiB)", *wakeup, probe.RingBytes>>20)
	}
	want, err := parseHooks(*hooks)
	if err != nil {
		return 0, err
	}
	// Check the output paths now, so that a bad one does not cost a run.
	for _, p := range []string{*record, o.json, o.perfetto} {
		if p == "" {
			continue
		}
		if err := checkWritable(p); err != nil {
			return 0, err
		}
	}
	// What the kernel lacks, and missing privileges, get one plain line;
	// check shows the raw errors.
	if !*noTrace && checkBTF() != nil {
		return 0, fmt.Errorf("run: needs kernel BTF at %s (see sandbox-trace check)", btfPath)
	}
	if checkCgroup2() != nil {
		return 0, fmt.Errorf("run: needs cgroup v2 at %s (see sandbox-trace check)", cgroups.Root)
	}
	if !*noTrace && *memEvery > 0 && checkMemory() != nil {
		fmt.Fprintf(os.Stderr, "sandbox-trace: warning: the memory controller is not on in %s/cgroup.subtree_control, so memory.current is not sampled\n", cgroups.Root)
	}
	c, err := collect.Run(cmd, collect.Options{
		DNSPort:       uint16(*dnsPort),
		Hooks:         want,
		NoTrace:       *noTrace,
		WakeupBytes:   *wakeup,
		MemInterval:   *memEvery,
		Duration:      *duration,
		KillLeftovers: *killLeft,
		Build:         version(),
		Stdout:        os.Stderr, // keep stdout for the report
		Stderr:        os.Stderr,
	})
	if err != nil && c == nil {
		if errors.Is(err, os.ErrPermission) { // from probe.Load or the launch cgroup
			return 0, errors.New("run: needs root (see sandbox-trace check)")
		}
		return 0, err
	}
	if *redact {
		c.Redact()
	}
	if err := errors.Join(o.write(os.Stdout, c, *record), err); err != nil {
		return 0, err
	}
	return c.Meta.ExitCode, nil // 0 if -duration stopped tracing first
}

// checkWritable reports whether path can be created or replaced. It
// leaves an existing file as it is, and removes a file it had to create.
func checkWritable(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err == nil {
		f.Close()
		return os.Remove(path)
	}
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	if f, err = os.OpenFile(path, os.O_WRONLY, 0); err != nil {
		return err
	}
	return f.Close()
}
