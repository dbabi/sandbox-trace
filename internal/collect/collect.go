//go:build linux

// Package collect runs a command under the probe and records a capture.
package collect

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dbabi/sandbox-trace/internal/capture"
	"github.com/dbabi/sandbox-trace/internal/cgroups"
	"github.com/dbabi/sandbox-trace/internal/probe"
)

// ShimArg is argv[1] that makes the binary act as the launch shim: wait for
// one byte on fd 3, then exec argv[2:].
const ShimArg = "__sandbox-trace-shim"

// Options control a run.
type Options struct {
	DNSPort     uint16
	MemInterval time.Duration
	Stdout      *os.File
	Stderr      *os.File
}

// Shim is the body of the launch shim. It never returns on success.
func Shim(args []string) error {
	if len(args) == 0 {
		return errors.New("shim: no command")
	}
	release := os.NewFile(3, "release")
	b := make([]byte, 1)
	if _, err := release.Read(b); err != nil {
		return fmt.Errorf("shim: wait for release: %w", err)
	}
	release.Close()
	path, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, args, os.Environ())
}

func monoNow() uint64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
	return uint64(ts.Nano())
}

func uname() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

// Run traces args until the command exits.
func Run(args []string, opt Options) (*capture.Capture, error) {
	if opt.MemInterval <= 0 {
		opt.MemInterval = 5 * time.Millisecond
	}
	p, err := probe.Load(opt.DNSPort)
	if err != nil {
		return nil, err
	}
	defer p.Close()

	// Own cgroup for the command, so the runtime's host-side processes are
	// separated from this tool and the caller's session.
	launchRel := fmt.Sprintf("/sandbox-trace-%d", os.Getpid())
	launchDir := filepath.Join(cgroups.Root, launchRel)
	if err := os.Mkdir(launchDir, 0o755); err != nil {
		return nil, fmt.Errorf("create launch cgroup: %w", err)
	}
	defer os.Remove(launchDir)
	cgfd, err := unix.Open(launchDir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(cgfd)
	var st unix.Stat_t
	if err := unix.Fstat(cgfd, &st); err != nil {
		return nil, err
	}

	rd, wr, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer rd.Close()
	defer wr.Close()
	cmd := exec.Command("/proc/self/exe", append([]string{ShimArg}, args...)...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = opt.Stdout
	cmd.Stderr = opt.Stderr
	cmd.ExtraFiles = []*os.File{rd}
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgfd}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	rd.Close()

	c := &capture.Capture{
		Meta: capture.Meta{
			Version:      capture.Version,
			Arch:         runtime.GOARCH,
			Kernel:       uname(),
			Command:      args,
			RootTid:      uint32(cmd.Process.Pid),
			Attached:     p.Attached,
			Missing:      p.Missing,
			DNSPort:      opt.DNSPort,
			LaunchCgroup: st.Ino,
		},
		Cgroups: map[uint64]string{st.Ino: launchRel},
	}
	if err := p.Track(cmd.Process.Pid); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return nil, err
	}

	var mu sync.Mutex // guards c.Cgroups and c.Mem
	newCg := make(chan uint64, 1024)
	readDone := make(chan error, 1)
	go func() {
		seen := map[uint64]bool{}
		for {
			e, err := p.Read()
			if err != nil {
				if probe.IsFlushed(err) || probe.IsClosed(err) {
					readDone <- nil
				} else {
					readDone <- err
				}
				return
			}
			c.Events = append(c.Events, e)
			if e.Cgid != 0 && !seen[e.Cgid] {
				seen[e.Cgid] = true
				select {
				case newCg <- e.Cgid:
				default:
				}
			}
		}
	}()

	stopSampler := make(chan struct{})
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		pending := map[uint64]bool{}
		t := time.NewTicker(opt.MemInterval)
		defer t.Stop()
		for {
			select {
			case <-stopSampler:
				return
			case id := <-newCg:
				mu.Lock()
				_, ok := c.Cgroups[id]
				mu.Unlock()
				if !ok {
					pending[id] = true
				}
			case <-t.C:
				if len(pending) > 0 {
					all := cgroups.Resolve(cgroups.Root)
					mu.Lock()
					for id := range pending {
						if path, ok := all[id]; ok {
							c.Cgroups[id] = path
							delete(pending, id)
						}
					}
					mu.Unlock()
				}
				mu.Lock()
				ids := make(map[uint64]string, len(c.Cgroups))
				for id, path := range c.Cgroups {
					ids[id] = path
				}
				mu.Unlock()
				now := monoNow()
				for id, path := range ids {
					if path == "/" || strings.HasSuffix(path, ".slice") {
						continue // shared parents say nothing about one sandbox
					}
					if b, err := cgroups.MemoryCurrent(cgroups.Root, path); err == nil {
						mu.Lock()
						c.Mem = append(c.Mem, capture.MemSample{TS: now, Cgid: id, Bytes: b})
						mu.Unlock()
					}
				}
			}
		}
	}()

	c.Meta.StartNS = monoNow()
	if _, err := wr.Write([]byte{1}); err != nil {
		cmd.Process.Kill()
	}
	wr.Close()
	werr := cmd.Wait()
	c.Meta.EndNS = monoNow()
	if cmd.ProcessState != nil {
		c.Meta.ExitCode = cmd.ProcessState.ExitCode()
	}

	// Every record of the now-dead tree is already in the ring buffer.
	rerr := p.Flush()
	if derr := <-readDone; rerr == nil {
		rerr = derr
	}
	close(stopSampler)
	<-samplerDone
	if n, err := p.Lost(); err == nil {
		c.Meta.Lost = n
	}
	// Resolve any cgroups still unnamed (they may already be gone).
	all := cgroups.Resolve(cgroups.Root)
	for _, e := range c.Events {
		if _, ok := c.Cgroups[e.Cgid]; !ok && e.Cgid != 0 {
			if path, ok := all[e.Cgid]; ok {
				c.Cgroups[e.Cgid] = path
			}
		}
	}
	if rerr != nil {
		return c, rerr
	}
	var ee *exec.ExitError
	if werr != nil && !errors.As(werr, &ee) {
		return c, werr
	}
	return c, nil
}
