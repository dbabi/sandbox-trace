package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunRejectsNegativeDuration(t *testing.T) {
	err := runCmd([]string{"-duration", "-1s", "--", "/bin/true"})
	if err == nil || !strings.Contains(err.Error(), "-duration") {
		t.Errorf("got %v, want a -duration error", err)
	}
}

// TestRunRejectsBadOutputPath: run checks its output paths before it
// loads the probe or starts the command, and leaves existing files alone.
func TestRunRejectsBadOutputPath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root, a runCmd that passed the checks would trace for real")
	}
	dir := t.TempDir()
	old := []byte("old bytes\n")
	oldJSON, oldRecord, newRecord := filepath.Join(dir, "old.json"), filepath.Join(dir, "old.json.gz"), filepath.Join(dir, "new.json.gz")
	for _, p := range []string{oldJSON, oldRecord} {
		if err := os.WriteFile(p, old, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ record, json, bad string }{
		{"/nonexistent/x.json.gz", oldJSON, "/nonexistent/x.json.gz"},
		{oldRecord, "/nonexistent/r.json", "/nonexistent/r.json"},
		{newRecord, "/nonexistent/r.json", "/nonexistent/r.json"},
	} {
		err := runCmd([]string{"-record", tc.record, "-json", tc.json, "--", "/bin/true"})
		if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), tc.bad) {
			t.Errorf("-record %s -json %s: error %v, want one that wraps fs.ErrNotExist and names %s", tc.record, tc.json, err, tc.bad)
		}
	}
	for _, p := range []string{oldJSON, oldRecord} {
		if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, old) {
			t.Errorf("%s changed: %q, %v", p, b, err)
		}
	}
	if _, err := os.Stat(newRecord); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the check left %s behind (%v)", newRecord, err)
	}
}
