package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/dbabi/sandbox-trace/internal/analyze"
	"github.com/dbabi/sandbox-trace/internal/capture"
)

type outFlags struct {
	json     string
	perfetto string
	top      int
	timeline int
}

func (o *outFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&o.json, "json", "", "also write the full report as JSON to `file`")
	fs.StringVar(&o.perfetto, "perfetto", "", "also write thread states and the critical path as Chrome trace JSON (for ui.perfetto.dev) to `file`")
	fs.IntVar(&o.top, "top", 10, "rows per breakdown table")
	fs.IntVar(&o.timeline, "timeline", 40, "timeline marks to print")
}

func (o *outFlags) emit(c *capture.Capture) error {
	r := analyze.Analyze(c)
	r.WriteText(os.Stdout, analyze.TextOptions{Top: o.top, Timeline: o.timeline})
	if o.json != "" {
		b, err := json.MarshalIndent(r, "", " ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(o.json, append(b, '\n'), 0o644); err != nil {
			return err
		}
	}
	if o.perfetto == "" {
		return nil
	}
	f, err := os.Create(o.perfetto)
	if err != nil {
		return err
	}
	if err := r.WritePerfetto(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func analyzeCmd(args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	var o outFlags
	o.register(fs)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("analyze: want one capture file")
	}
	c, err := capture.Load(fs.Arg(0))
	if err != nil {
		return err
	}
	return o.emit(c)
}
