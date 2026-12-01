// Command sandbox-trace attributes the wall time and resource use of a
// sandbox start (or any command) to what the kernel was doing, per cgroup
// and PID namespace. See README.md.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime/debug"
)

const usage = `usage:
  sandbox-trace run [flags] -- <command> [args...]   trace a command (root)
  sandbox-trace analyze [flags] <capture.json.gz>   re-analyze a recorded run
  sandbox-trace check                               check what run needs here
  sandbox-trace redact <in.json.gz> <out.json.gz>   copy a capture without args
  sandbox-trace version

run prints the report to stdout. The traced command's stdout and stderr
go to stderr. 'sandbox-trace run -h' and 'sandbox-trace analyze -h' list
the flags.
`

// setUsage makes -h print the command's form and what it writes where,
// then the flags, if it has any.
func setUsage(fs *flag.FlagSet, form, about string) {
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: sandbox-trace %s\n\n%s\n", form, about)
		var flags bool
		fs.VisitAll(func(*flag.Flag) { flags = true })
		if flags {
			fmt.Fprint(fs.Output(), "\nflags:\n")
			fs.PrintDefaults()
		}
	}
}

// version is the module version Go stamps into the binary, as in the mod
// line of go version -m: the tag of a clean tagged checkout, otherwise a
// pseudo-version with the commit, plus +dirty for a modified tree, and
// (devel) for a build without VCS information.
func version() string { return buildVersion(debug.ReadBuildInfo()) }

func buildVersion(bi *debug.BuildInfo, ok bool) string {
	if !ok || bi.Main.Version == "" {
		return "unknown"
	}
	return bi.Main.Version
}

// toolFailed is what run exits with when sandbox-trace itself fails, as
// env and timeout do, so that it stands apart from the command's own exit
// codes.
const toolFailed = 125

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
		code, err := runCmd(os.Args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, "sandbox-trace:", err)
			code = toolFailed
		}
		os.Exit(code)
	case "analyze":
		err = analyzeCmd(os.Args[2:])
	case "check":
		err = checkCmd(os.Args[2:])
	case "redact":
		err = redactCmd(os.Args[2:])
	case "version":
		fmt.Println("sandbox-trace", version())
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
