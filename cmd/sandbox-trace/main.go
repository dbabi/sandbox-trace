// Command sandbox-trace attributes the wall time and resource use of a
// sandbox start (or any command) to what the kernel was doing, per cgroup
// and PID namespace. See README.md.
package main

import (
	"fmt"
	"os"
)

const usage = `usage:
  sandbox-trace run [flags] -- <command> [args...]   trace a command (root)
  sandbox-trace analyze [flags] <capture.json.gz>   re-analyze a recorded run
  sandbox-trace version
`

var version = "v0-dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case shimArg:
		err = shim(os.Args[2:])
	case "run":
		err = runCmd(os.Args[2:])
	case "analyze":
		err = analyzeCmd(os.Args[2:])
	case "version":
		fmt.Println("sandbox-trace", version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox-trace:", err)
		os.Exit(1)
	}
}
