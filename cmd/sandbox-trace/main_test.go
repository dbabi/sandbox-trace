package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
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

// TestVersion: version prints the module version Go stamped into the
// binary as it is: a tag, a pseudo-version (with +dirty for a modified
// tree), or (devel). Without build information it says unknown.
func TestVersion(t *testing.T) {
	for _, v := range []string{"v1.2.0", "v0.0.0-20261130190606-2f7e54d1a2b3+dirty", "(devel)"} {
		bi := &debug.BuildInfo{Main: debug.Module{Path: "github.com/dbabi/sandbox-trace", Version: v}}
		if got := buildVersion(bi, true); got != v {
			t.Errorf("module version %q: got %q", v, got)
		}
	}
	if got := buildVersion(nil, false); got != "unknown" {
		t.Errorf("no build information: got %q, want unknown", got)
	}
	cmd := exec.Command(os.Args[0], "version")
	cmd.Env = append(os.Environ(), mainEnv+"=1")
	if out, err := cmd.Output(); err != nil || string(out) != "sandbox-trace "+version()+"\n" {
		t.Errorf("sandbox-trace version: %q, %v; want sandbox-trace %s", out, err, version())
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
	for _, s := range []string{"run [flags] -- <command> [args...]", "analyze [flags] <capture.json.gz>", "sandbox-trace check",
		"sandbox-trace redact <in.json.gz> <out.json.gz>",
		"run prints the report to stdout", "command's stdout and stderr go to stderr", "run -h", "analyze -h"} {
		if err != nil || !strings.Contains(words(out), s) {
			t.Errorf("help: %v, no %q in:\n%s", err, s, out)
		}
	}

	for _, tc := range []struct{ cmd, form, flag string }{
		{"analyze", "usage: sandbox-trace analyze [flags] <capture.json.gz>\n", "\n  -json file\n"},
		{"run", "usage: sandbox-trace run [flags] -- <command> [args...]\n", "\n  -dns-port uint\n"},
		{"redact", "usage: sandbox-trace redact <in.json.gz> <out.json.gz>\n", ""}, // no flags
	} {
		if tc.cmd == "run" && runtime.GOOS != "linux" {
			continue // run_other.go has no flags
		}
		out, err := sandboxTrace(tc.cmd, "-h")
		if err != nil || !strings.HasPrefix(out, tc.form) || !strings.Contains(out, tc.flag) || strings.Contains(out, "\nflags:\n") != (tc.flag != "") {
			t.Errorf("%s -h: %v, want %q first, then the flags if it has any; got:\n%s", tc.cmd, err, tc.form, out)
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
