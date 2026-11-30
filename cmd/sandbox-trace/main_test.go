package main

import (
	"os"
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
