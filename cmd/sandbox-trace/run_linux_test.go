package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestRunExitStatus runs this test binary as sandbox-trace and checks that
// run exits with the command's status, traced and with -notrace.
func TestRunExitStatus(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (BPF and cgroup creation); run: make integration")
	}
	for _, tc := range []struct {
		script string
		want   int
	}{
		{"exit 3", 3},
		{"kill -9 $$", 128 + 9},
	} {
		for _, mode := range []string{"-notrace=false", "-notrace"} {
			args := []string{"run", mode, "--", "/bin/sh", "-c", tc.script}
			cmd := exec.Command(os.Args[0], args...)
			cmd.Env = append(os.Environ(), mainEnv+"=1")
			cmd.Stderr = os.Stderr
			err := cmd.Run()
			if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != tc.want {
				t.Errorf("sandbox-trace %q: %v, want exit status %d", args, err, tc.want)
			}
		}
	}
}

func TestRunRejectsNegativeDuration(t *testing.T) {
	_, err := runCmd([]string{"-duration", "-1s", "--", "/bin/true"})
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
		_, err := runCmd([]string{"-record", tc.record, "-json", tc.json, "--", "/bin/true"})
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
