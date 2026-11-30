package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// mainEnv makes the test binary run main instead of the tests, so a test
// can run it in a child process as sandbox-trace itself.
const mainEnv = "SANDBOX_TRACE_TEST_MAIN"

// TestMain also lets the test binary act as the launch shim, as the real
// binary does.
func TestMain(m *testing.M) {
	if os.Getenv(mainEnv) != "" || len(os.Args) > 1 && os.Args[1] == shimArg {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// TestRunToolFailed: when run fails in sandbox-trace itself, it exits 125,
// so that the failure does not look like the command's own exit 1. Off
// Linux, run fails as a whole and exits 125 too.
func TestRunToolFailed(t *testing.T) {
	cmd := exec.Command(os.Args[0], "run", "-dns-port", "0", "--", "/bin/true")
	cmd.Env = append(os.Environ(), mainEnv+"=1")
	out, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 125 {
		t.Errorf("run -dns-port 0: %v, want exit status 125; output %q", err, out)
	}
}

// TestUsage: help says where the report and the traced command's output
// go, and how to list the flags. run -h (Linux only) and analyze -h show
// the command's form before the flags. analyze with a flag after the
// capture file either writes the file or says that flags go first.
func TestUsage(t *testing.T) {
	sandboxTrace := func(args ...string) (string, error) {
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), mainEnv+"=1")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// words joins the words of s with single spaces, so that the checks
	// below do not depend on where the text wraps.
	words := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	out, err := sandboxTrace("help")
	for _, s := range []string{"run [flags] -- <command> [args...]", "analyze [flags] <capture.json.gz>",
		"run prints the report to stdout", "command's stdout and stderr go to stderr", "run -h", "analyze -h"} {
		if err != nil || !strings.Contains(words(out), s) {
			t.Errorf("help: %v, no %q in:\n%s", err, s, out)
		}
	}

	for _, tc := range []struct{ cmd, form, flag string }{
		{"analyze", "usage: sandbox-trace analyze [flags] <capture.json.gz>\n", "\n  -json file\n"},
		{"run", "usage: sandbox-trace run [flags] -- <command> [args...]\n", "\n  -dns-port uint\n"},
	} {
		if tc.cmd == "run" && runtime.GOOS != "linux" {
			continue // run_other.go has no flags
		}
		out, err := sandboxTrace(tc.cmd, "-h")
		if i, j := strings.Index(out, tc.form), strings.Index(out, tc.flag); err != nil || i != 0 || j < 0 {
			t.Errorf("%s -h: %v, want %q first, then the flags; got:\n%s", tc.cmd, err, tc.form, out)
		}
		if tc.cmd == "run" && !strings.Contains(words(out), "report goes to stdout. The traced command's stdout and stderr go to stderr.") {
			t.Errorf("run -h does not say where the report and the command's output go:\n%s", out)
		}
	}

	report := filepath.Join(t.TempDir(), "out.json")
	out, err = sandboxTrace("analyze", testCapture, "-json", report)
	if _, serr := os.Stat(report); serr != nil && (err == nil || !strings.Contains(out, "flags go before it")) {
		t.Errorf("analyze <capture> -json <file>: %v, no file (%v) and no error that says flags go first:\n%s", err, serr, out)
	}
}
