# Security policy

sandbox-trace is early alpha. It loads eBPF programs and runs as root, so run
it only on machines and sandboxes you own.

## Reporting a vulnerability

Report security problems privately. Do not put any details in a public issue.

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**, or go straight to
   `https://github.com/dbabi/sandbox-trace/security/advisories/new`.

## What to know

- `sandbox-trace run` needs root, or `CAP_DAC_OVERRIDE` with either
  `CAP_BPF` and `CAP_PERFMON` or `CAP_SYS_ADMIN` (tested on Linux 7.0,
  arm64: `results/check/caps-7.0-arm64.txt`). It loads tracing programs
  into the kernel and creates a cgroup under `/sys/fs/cgroup`, which root
  owns.
- A capture (`-record`) and a JSON report (`-json`) hold the traced command
  line, process names, file names passed to `exec`, and cgroup paths. The
  first line of the text report holds the command line too. If a secret is
  in a command line, it is in all three. A Perfetto export (`-perfetto`)
  holds process and thread names. Check a capture or an export before you
  share it or attach it to an issue.
- `run -redact` keeps only argv[0] of the command, and writes `<redacted>`
  for every later argument in the capture and both reports.
  `sandbox-trace redact in.json.gz out.json.gz` makes the same copy of an
  existing capture. A redacted capture still holds argv[0], process names,
  exec file names and cgroup paths, and a cgroup path can hold a container
  id, as in `runc run <id>`.
- sandbox-trace writes captures, JSON reports and Perfetto exports with
  mode 0600, also over an existing file. A file written under `sudo` is
  then readable only by root: `analyze` it with `sudo`, or `chown` it
  first.
- `tools/dnsstub` listens only on a loopback address. It refuses any other.
