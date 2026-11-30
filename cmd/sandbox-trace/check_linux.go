package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/dbabi/sandbox-trace/internal/cgroups"
	"github.com/dbabi/sandbox-trace/internal/collect"
	"github.com/dbabi/sandbox-trace/internal/probe"
)

// checkCmd checks what run needs by doing what run does: it creates and
// removes a cgroup like the launch cgroup, then loads the BPF program
// with every hook group and closes it. It prints one line per
// requirement, and fails unless all are met.
func checkCmd(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	setUsage(fs, "check", "Checks what run needs on this machine, the way run does it: it creates\nand removes a cgroup, loads the BPF program and attaches every hook\ngroup. It prints one line per requirement, and exits 0 only when all\nare OK. Run it as the user, or with the capabilities, that run will have.")
	fs.Parse(args)
	r := checkResult{
		cgroup:   collect.CheckCgroup(),
		btf:      checkBTF(),
		cgroupV2: checkCgroup2(),
		memory:   checkMemory(),
		kernel:   collect.Uname(),
		arch:     runtime.GOARCH,
	}
	p, err := probe.Load(53, nil, probe.DefaultWakeupBytes, 0)
	var ae *probe.AttachError
	switch {
	case err == nil:
		r.hooks = map[string]string{}
		for _, g := range p.Attached {
			r.hooks[g] = ""
		}
		for g, why := range p.Missing {
			r.hooks[g] = why
		}
		r.loaded, r.irqOff = true, p.IRQCheckOff
		p.Close()
	case errors.As(err, &ae):
		r.hooks = map[string]string{ae.Group: ae.Err.Error()}
	default:
		r.load = err
	}
	if !r.write(os.Stdout) {
		return errors.New("check: not every requirement is met")
	}
	return nil
}

func checkBTF() error {
	_, err := os.Stat(btfPath)
	return err
}

// checkCgroup2 reports whether cgroups.Root is a cgroup v2 mount.
func checkCgroup2() error {
	var st unix.Statfs_t
	if err := unix.Statfs(cgroups.Root, &st); err != nil {
		return &os.PathError{Op: "statfs", Path: cgroups.Root, Err: err}
	}
	if st.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("%s is not cgroup v2 (filesystem type %#x)", cgroups.Root, st.Type)
	}
	return nil
}

// checkMemory reports whether the memory controller is on for the
// children of cgroups.Root, such as the launch cgroup.
func checkMemory() error {
	p := filepath.Join(cgroups.Root, "cgroup.subtree_control")
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(string(b)), "memory") {
		return fmt.Errorf("memory is not in %s", p)
	}
	return nil
}
