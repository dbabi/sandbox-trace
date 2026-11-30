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

// check rejects -top and -timeline below 1, which the text report would
// replace with its defaults.
func (o *outFlags) check() error {
	if o.top < 1 {
		return fmt.Errorf("bad -top %d (want 1 or more)", o.top)
	}
	if o.timeline < 1 {
		return fmt.Errorf("bad -timeline %d (want 1 or more)", o.timeline)
	}
	return nil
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
		errs = append(errs, writeJSON(o.json, r))
	}
	if o.perfetto != "" {
		f, err := capture.Create(o.perfetto)
		if err == nil {
			err = r.WritePerfetto(f)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		errs = append(errs, err)
	}
	r.WriteText(w, analyze.TextOptions{Top: o.top, Timeline: o.timeline, Build: version()})
	return errors.Join(errs...)
}

// writeJSON writes r to path, indented, with mode 0600 as for a capture.
func writeJSON(path string, r *analyze.Report) error {
	b, err := json.MarshalIndent(r, "", " ")
	if err != nil {
		return err
	}
	f, err := capture.Create(path)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return errors.Join(err, f.Close())
}

func analyzeCmd(args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	setUsage(fs, "analyze [flags] <capture.json.gz>",
		"Re-analyzes a capture saved by run -record. The report goes to stdout.\nFlags go before the capture file.")
	var o outFlags
	o.register(fs)
	fs.Parse(args)
	if err := o.check(); err != nil {
		return fmt.Errorf("analyze: %w", err)
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("analyze: want one capture file, and flags go before it (got %q)", fs.Args())
	}
	c, err := capture.Load(fs.Arg(0))
	if err != nil {
		return err
	}
	return o.write(os.Stdout, c, "")
}

// redactCmd writes a copy of a capture with the command's arguments
// redacted, as run -redact would have recorded it.
func redactCmd(args []string) error {
	fs := flag.NewFlagSet("redact", flag.ExitOnError)
	setUsage(fs, "redact <in.json.gz> <out.json.gz>",
		"Writes a copy of a capture in which every argument of the traced command\nafter argv[0] is <redacted>, as run -redact records it. Process names, exec\nfile names and cgroup paths stay, and a cgroup path can hold a container id.")
	fs.Parse(args)
	if fs.NArg() != 2 {
		return fmt.Errorf("redact: want an input and an output capture file (got %q)", fs.Args())
	}
	c, err := capture.Load(fs.Arg(0))
	if err != nil {
		return err
	}
	c.Redact()
	return c.Save(fs.Arg(1))
}
