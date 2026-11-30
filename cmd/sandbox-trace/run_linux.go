package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/dbabi/sandbox-trace/internal/collect"
)

const shimArg = collect.ShimArg

func shim(args []string) error { return collect.Shim(args) }

func runCmd(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	var o outFlags
	o.register(fs)
	record := fs.String("record", "", "save the raw capture to `file` (gzip JSON) for 'analyze'")
	dnsPort := fs.Uint("dns-port", 53, "UDP port treated as DNS")
	memEvery := fs.Duration("mem-interval", 5*time.Millisecond, "memory.current sampling interval")
	fs.Parse(args)
	cmd := fs.Args()
	if len(cmd) == 0 {
		return fmt.Errorf("run: no command (use: run [flags] -- cmd args...)")
	}
	if *dnsPort == 0 || *dnsPort > 65535 {
		return fmt.Errorf("run: bad -dns-port %d", *dnsPort)
	}
	c, err := collect.Run(cmd, collect.Options{
		DNSPort:     uint16(*dnsPort),
		MemInterval: *memEvery,
		Stdout:      os.Stderr, // keep stdout for the report
		Stderr:      os.Stderr,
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
