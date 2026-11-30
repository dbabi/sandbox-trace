package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyzeWritesPerfetto(t *testing.T) {
	out := filepath.Join(t.TempDir(), "trace.json")
	if err := analyzeCmd([]string{"-perfetto", out, "../../internal/analyze/testdata/runc-true.json.gz"}); err != nil {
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
