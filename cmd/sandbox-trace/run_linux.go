package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dbabi/sandbox-trace/internal/collect"
	"github.com/dbabi/sandbox-trace/internal/probe"
)

const shimArg = collect.ShimArg

func shim(args []string) error { return collect.Shim(args) }

func runCmd(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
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
	fs.Parse(args)
	cmd := fs.Args()
	if len(cmd) == 0 {
		return fmt.Errorf("run: no command (use: run [flags] -- cmd args...)")
	}
	if *dnsPort == 0 || *dnsPort > 65535 {
		return fmt.Errorf("run: bad -dns-port %d", *dnsPort)
	}
	if *duration < 0 {
		return fmt.Errorf("run: bad -duration %v", *duration)
	}
	want, err := parseHooks(*hooks)
	if err != nil {
		return err
	}
	c, err := collect.Run(cmd, collect.Options{
		DNSPort:       uint16(*dnsPort),
		Hooks:         want,
		NoTrace:       *noTrace,
		WakeupBytes:   *wakeup,
		MemInterval:   *memEvery,
		Duration:      *duration,
		KillLeftovers: *killLeft,
		Stdout:        os.Stderr, // keep stdout for the report
		Stderr:        os.Stderr,
	})
	if err != nil && c == nil {
		return err
	}
	if *record != "" {
		if serr := c.Save(*record); serr != nil {
			return serr
		}
	}
	if eerr := o.emit(c); eerr != nil {
		return eerr
	}
	return err
}
