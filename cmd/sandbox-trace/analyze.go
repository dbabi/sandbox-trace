package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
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

// write saves c to record if that is set, writes the -json report and the
// -perfetto export, then prints the text report to w. The files come
// first, so that a closed stdout pipe cannot stop them, and one that fails
// does not stop the rest. The error names each path that failed.
func (o *outFlags) write(w io.Writer, c *capture.Capture, record string) error {
	var errs []error
	if record != "" {
		errs = append(errs, c.Save(record))
	}
	r := analyze.Analyze(c)
	if o.json != "" {
		b, err := json.MarshalIndent(r, "", " ")
		if err == nil {
			err = os.WriteFile(o.json, append(b, '\n'), 0o644)
		}
		errs = append(errs, err)
	}
	if o.perfetto != "" {
		f, err := os.Create(o.perfetto)
		if err == nil {
			err = r.WritePerfetto(f)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		errs = append(errs, err)
	}
	r.WriteText(w, analyze.TextOptions{Top: o.top, Timeline: o.timeline})
	return errors.Join(errs...)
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
	return o.write(os.Stdout, c, "")
}
