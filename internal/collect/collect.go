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

// ShimArg is argv[1] that makes the binary act as the launch shim: write
// one byte to fd 4 (ready), wait for one byte on fd 3 (release), then exec
// argv[2:]. The handshake keeps the shim's own Go runtime start-up out of
// the traced window.
const ShimArg = "__sandbox-trace-shim"

// Options control a run.
type Options struct {
	DNSPort     uint16
	Hooks       map[string]bool // hook groups to attach; nil = all
	MemInterval time.Duration   // <0 disables memory sampling
	// NoTrace runs the command through the same launcher without loading
	// any probe, to measure the untraced wall time the same way.
	NoTrace bool
	// WakeupBytes is the pending ring-buffer data that wakes the reader.
	WakeupBytes uint64
	// MaxTracked sizes the BPF map of tracked tasks (0: 65536). Tests set
	// it small to fill the map.
	MaxTracked uint32
	Stdout     *os.File
	Stderr     *os.File
}

// Shim is the body of the launch shim. It never returns on success.
func Shim(args []string) error {
	if len(args) == 0 {
		return errors.New("shim: no command")
	}
	release, ready := os.NewFile(3, "release"), os.NewFile(4, "ready")
	path, err := exec.LookPath(args[0])
	if err != nil {
		return err
	}
	if _, err := ready.Write([]byte{1}); err != nil {
		return fmt.Errorf("shim: signal ready: %w", err)
	}
	ready.Close()
	b := make([]byte, 1)
	if _, err := release.Read(b); err != nil {
		return fmt.Errorf("shim: wait for release: %w", err)
	}
	release.Close()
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

// launcher starts the command in its own cgroup through the shim and holds
// it just before exec until release.
type launcher struct {
	cmd     *exec.Cmd
	cgIno   uint64
	cgRel   string
	release *os.File
	cleanup []func()
}

func (l *launcher) close() {
	for i := len(l.cleanup) - 1; i >= 0; i-- {
		l.cleanup[i]()
	}
}

// startLauncher creates the launch cgroup (so the runtime's host-side
// processes are separated from this tool and the caller's session), starts
// the shim in it and waits until the shim is blocked waiting for release.
func startLauncher(args []string, opt Options) (*launcher, error) {
	l := &launcher{cgRel: fmt.Sprintf("/sandbox-trace-%d", os.Getpid())}
	dir := filepath.Join(cgroups.Root, l.cgRel)
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create launch cgroup: %w", err)
	}
	l.cleanup = append(l.cleanup, func() { os.Remove(dir) })
	fail := func(err error) (*launcher, error) {
		l.close()
		return nil, err
	}
	cgfd, err := unix.Open(dir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fail(err)
	}
	l.cleanup = append(l.cleanup, func() { unix.Close(cgfd) })
	var st unix.Stat_t
	if err := unix.Fstat(cgfd, &st); err != nil {
		return fail(err)
	}
	l.cgIno = st.Ino
	relR, relW, err := os.Pipe()
	if err != nil {
		return fail(err)
	}
	l.release = relW
	l.cleanup = append(l.cleanup, func() { relR.Close(); relW.Close() })
	readyR, readyW, err := os.Pipe()
	if err != nil {
		return fail(err)
	}
	l.cleanup = append(l.cleanup, func() { readyR.Close(); readyW.Close() })
	l.cmd = exec.Command("/proc/self/exe", append([]string{ShimArg}, args...)...)
	l.cmd.Stdin, l.cmd.Stdout, l.cmd.Stderr = os.Stdin, opt.Stdout, opt.Stderr
	l.cmd.ExtraFiles = []*os.File{relR, readyW}
	l.cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgfd}
	if err := l.cmd.Start(); err != nil {
		return fail(err)
	}
	relR.Close()
	readyW.Close()
	if _, err := readyR.Read(make([]byte, 1)); err != nil {
		l.cmd.Wait()
		return fail(fmt.Errorf("launch shim did not start: %w", err))
	}
	return l, nil
}

// run releases the command and waits for it. It fills StartNS, EndNS and
// ExitCode.
func (l *launcher) run(m *capture.Meta) error {
	m.StartNS = monoNow()
	if _, err := l.release.Write([]byte{1}); err != nil {
		l.cmd.Process.Kill()
	}
	l.release.Close()
	werr := l.cmd.Wait()
	m.EndNS = monoNow()
	if l.cmd.ProcessState != nil {
		m.ExitCode = l.cmd.ProcessState.ExitCode()
	}
	var ee *exec.ExitError
	if werr != nil && !errors.As(werr, &ee) {
		return werr
	}
	return nil
}

func newCapture(args []string, l *launcher) *capture.Capture {
	return &capture.Capture{
		Meta: capture.Meta{
			Version:      capture.Version,
			Arch:         runtime.GOARCH,
			Kernel:       uname(),
			Command:      args,
			RootTid:      uint32(l.cmd.Process.Pid),
			LaunchCgroup: l.cgIno,
		},
		Cgroups: map[uint64]string{l.cgIno: l.cgRel},
	}
}

// Run traces args until the command exits.
func Run(args []string, opt Options) (*capture.Capture, error) {
	if opt.NoTrace {
		l, err := startLauncher(args, opt)
		if err != nil {
			return nil, err
		}
		defer l.close()
		c := newCapture(args, l)
		return c, l.run(&c.Meta)
	}
	sampleMem := opt.MemInterval >= 0
	if opt.MemInterval <= 0 {
		opt.MemInterval = 5 * time.Millisecond
	}
	p, err := probe.Load(opt.DNSPort, opt.Hooks, opt.WakeupBytes, opt.MaxTracked)
	if err != nil {
		return nil, err
	}
	defer p.Close()
	l, err := startLauncher(args, opt)
	if err != nil {
		return nil, err
	}
	defer l.close()
	c := newCapture(args, l)
	c.Meta.Attached, c.Meta.Missing, c.Meta.DNSPort = p.Attached, p.Missing, opt.DNSPort
	if err := p.Track(l.cmd.Process.Pid); err != nil {
		l.cmd.Process.Kill()
		l.cmd.Wait()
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
		pending := map[uint64]int{} // id -> failed lookups
		var lastWalk time.Time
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
					pending[id] = 0
				}
			case <-t.C:
				// Walking cgroupfs costs CPU the traced command could use:
				// at most every 20ms, and give up on ids that never appear.
				if len(pending) > 0 && time.Since(lastWalk) >= 20*time.Millisecond {
					lastWalk = time.Now()
					all := cgroups.Resolve(cgroups.Root)
					mu.Lock()
					for id, n := range pending {
						if path, ok := all[id]; ok {
							c.Cgroups[id] = path
							delete(pending, id)
						} else if n >= 25 {
							delete(pending, id)
						} else {
							pending[id] = n + 1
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
				if !sampleMem {
					continue
				}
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

	werr := l.run(&c.Meta)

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
	if t, b, err := p.Full(); err == nil {
		c.Meta.TrackedFull, c.Meta.BIOFull = t, b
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
	return c, werr
}
