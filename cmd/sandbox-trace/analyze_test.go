package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dbabi/sandbox-trace/internal/analyze"
	"github.com/dbabi/sandbox-trace/internal/capture"
)

const testCapture = "../../internal/analyze/testdata/runc-true.json.gz"

func TestAnalyzeWritesPerfetto(t *testing.T) {
	out := filepath.Join(t.TempDir(), "trace.json")
	if err := analyzeCmd([]string{"-perfetto", out, testCapture}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var tr struct {
		TraceEvents []json.RawMessage `json:"traceEvents"`
	}
	if err := json.Unmarshal(b, &tr); err != nil || len(tr.TraceEvents) == 0 {
		t.Fatalf("not a Chrome trace (%v): %.200s", err, b)
	}
}

// checkReport fails unless path holds a JSON report.
func checkReport(t *testing.T, path string) {
	t.Helper()
	var r analyze.Report
	if b, err := os.ReadFile(path); err != nil || json.Unmarshal(b, &r) != nil || r.WallNS == 0 {
		t.Errorf("%s holds no JSON report (%v)", path, err)
	}
}

// TestOutputsAfterWriteFailure: when one output file cannot be written,
// the others and the text report still are, and the error names the path
// that failed. A closed stdout does not stop the files either.
func TestOutputsAfterWriteFailure(t *testing.T) {
	c, err := capture.Load(testCapture)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "missing", "x")
	record, report, trace := filepath.Join(dir, "c.json.gz"), filepath.Join(dir, "r.json"), filepath.Join(dir, "t.json")

	var text strings.Builder
	o := outFlags{json: report, perfetto: trace}
	if err := o.write(&text, c, bad+".json.gz"); err == nil || !strings.Contains(err.Error(), bad+".json.gz") {
		t.Errorf("failed -record: error %v, want one naming %s", err, bad+".json.gz")
	}
	checkReport(t, report)
	if fi, err := os.Stat(trace); err != nil || fi.Size() == 0 {
		t.Errorf("failed -record: no -perfetto file (%v)", err)
	}
	if !strings.HasPrefix(text.String(), "sandbox-trace: runc run") {
		t.Errorf("failed -record: no text report, got %q", text.String())
	}

	text.Reset()
	o = outFlags{json: bad + ".json"}
	if err := o.write(&text, c, record); err == nil || !strings.Contains(err.Error(), bad+".json") {
		t.Errorf("failed -json: error %v, want one naming %s", err, bad+".json")
	}
	if _, err := capture.Load(record); err != nil {
		t.Errorf("failed -json: no capture saved: %v", err)
	}
	if !strings.HasPrefix(text.String(), "sandbox-trace: runc run") {
		t.Errorf("failed -json: no text report, got %q", text.String())
	}

	// analyze with stdout a pipe nobody reads: it dies of SIGPIPE at its
	// first stdout write, which must come after the -json file.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	child := filepath.Join(dir, "child.json")
	cmd := exec.Command(os.Args[0], "analyze", "-json", child, testCapture)
	cmd.Env = append(os.Environ(), mainEnv+"=1")
	cmd.Stdout, cmd.Stderr = w, os.Stderr
	err = cmd.Run()
	w.Close()
	t.Logf("analyze with a closed stdout: %v", err)
	checkReport(t, child)
}
