package main

import (
	"os"
	"os/exec"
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
