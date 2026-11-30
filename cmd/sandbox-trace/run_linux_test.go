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

	"github.com/dbabi/sandbox-trace/internal/collect"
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

// TestRunNeedsRoot: without root, run stops with one plain line that
// points to check, traced and with -notrace, instead of the raw error of
// probe.Load or of the launch cgroup.
func TestRunNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root, run would trace for real")
	}
	if checkBTF() != nil || checkCgroup2() != nil {
		t.Skip("no kernel BTF or no cgroup v2 here, which run reports first")
	}
	for _, mode := range []string{"-notrace=false", "-notrace"} {
		if mode == "-notrace" {
			// In a container, /sys/fs/cgroup can be read-only instead.
			if err := collect.CheckCgroup(); !errors.Is(err, fs.ErrPermission) {
				t.Logf("-notrace not checked: creating a cgroup here gives %v, not a permission error", err)
				continue
			}
		}
		_, err := runCmd([]string{mode, "-mem-interval", "-1ms", "--", "/bin/true"})
		if err == nil || err.Error() != "run: needs root (see sandbox-trace check)" {
			t.Errorf("run %s as uid %d: %v, want the needs-root line", mode, os.Geteuid(), err)
		}
	}
}

// TestFlagErrors: run and analyze reject a -top or -timeline below 1, and
// run rejects a -mem-interval of 0 and a -wakeup-bytes the ring buffer
// never holds, each with an error that names the flag. The values the
// scripts use pass. Without root, run then fails later, in probe.Load, so
// the test looks for the flag's name in the error, not only for an error.
func TestFlagErrors(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root, a runCmd that passed the checks would trace for real")
	}
	// analyzeCmd prints a report for each value it keeps.
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	stdout := os.Stdout
	os.Stdout = null
	defer func() { os.Stdout = stdout }()

	flags := []string{"-top", "-timeline", "-mem-interval", "-wakeup-bytes"}
	for _, tc := range []struct {
		args    []string
		bad     string // the flag the error names; "" for a value that passes
		runOnly bool   // a flag analyze does not have
	}{
		{[]string{"-top", "0"}, "-top", false},
		{[]string{"-top", "-1"}, "-top", false},
		{[]string{"-timeline", "0"}, "-timeline", false},
		{[]string{"-top", "8", "-timeline", "12"}, "", false},
		{[]string{"-mem-interval", "0"}, "-mem-interval", true},
		{[]string{"-mem-interval", "5ms"}, "", true},
		{[]string{"-mem-interval", "-1ms"}, "", true},
		{[]string{"-wakeup-bytes", "67108864"}, "-wakeup-bytes", true},
		{[]string{"-wakeup-bytes", "67108863"}, "", true},
		{[]string{"-wakeup-bytes", "0"}, "", true},
		{[]string{"-wakeup-bytes", "262144"}, "", true},
	} {
		check := func(cmd string, err error) {
			for _, f := range flags {
				if named := err != nil && strings.Contains(err.Error(), f+" "); named != (f == tc.bad) {
					t.Errorf("%s %v: error %v", cmd, tc.args, err)
				}
			}
			if tc.bad == "-wakeup-bytes" && (err == nil || !strings.Contains(err.Error(), "64 MiB")) {
				t.Errorf("%s %v: error %v, want one that gives the ring buffer size", cmd, tc.args, err)
			}
		}
		_, err := runCmd(append(tc.args, "--", "true"))
		check("run", err)
		if !tc.runOnly {
			check("analyze", analyzeCmd(append(tc.args, testCapture)))
		}
	}
}

// TestRunRejectsBadOutputPath: run checks its output paths before it
// loads the probe or starts the command, and leaves what existing files
// hold alone.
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
