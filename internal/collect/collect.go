//go:build linux

// Package collect runs a command under the probe and records a capture.
package collect

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dbabi/sandbox-trace/internal/capture"
	"github.com/dbabi/sandbox-trace/internal/cgroups"
	"github.com/dbabi/sandbox-trace/internal/event"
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
	// Duration, if not 0, stops tracing this long after the release even
	// if the command still runs. The command is not killed.
	Duration time.Duration
	// KillLeftovers kills every process still in the launch cgroup at the
	// end, so that the cgroup can be removed.
	KillLeftovers bool
	Stdout        *os.File
	Stderr        *os.File // also gets sandbox-trace's own messages
	// Build is sandbox-trace's version, for the capture to record.
	Build string
}

// note prints a message of sandbox-trace's own where the command's stderr
// goes.
func (o Options) note(format string, a ...any) {
	fmt.Fprintf(cmp.Or(o.Stderr, os.Stderr), "sandbox-trace: "+format+"\n", a...)
}

// The shim must exec on its leader thread: the probe tracks only the
// shim's pid, so an exec from another Go thread would not be traced. Go
// runs init functions on the startup thread, and a lock taken here keeps
// main, and so Shim, on it.
func init() { runtime.LockOSThread() }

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

// Uname is the kernel release, as uname -r prints it.
func Uname() string {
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
	sig     chan os.Signal // SIGINT and SIGTERM, for run to pass on
	cleanup []func()
}

func (l *launcher) close() {
	for i := len(l.cleanup) - 1; i >= 0; i-- {
		l.cleanup[i]()
	}
}

// mkCgroup creates the launch cgroup, /sandbox-trace-<pid>, and returns
// its path under cgroups.Root. An earlier run with the same PID can have
// left its cgroup behind: then it takes the next free name, -2, -3, ...
func mkCgroup() (string, error) {
	base := fmt.Sprintf("/sandbox-trace-%d", os.Getpid())
	rel := base
	for n := 2; ; n++ {
		err := os.Mkdir(filepath.Join(cgroups.Root, rel), 0o755)
		if err == nil {
			return rel, nil
		}
		if !errors.Is(err, fs.ErrExist) || n > 100 {
			return "", fmt.Errorf("create launch cgroup: %w", err)
		}
		rel = fmt.Sprintf("%s-%d", base, n)
	}
}

// CheckCgroup creates and removes a cgroup the way Run creates its launch
// cgroup, for sandbox-trace check.
func CheckCgroup() error {
	rel, err := mkCgroup()
	if err != nil {
		return err
	}
	return os.Remove(filepath.Join(cgroups.Root, rel))
}

// startLauncher creates the launch cgroup (so the runtime's host-side
// processes are separated from this tool and the caller's session), starts
// the shim in it and waits until the shim is blocked waiting for release.
func startLauncher(args []string, opt Options) (*launcher, error) {
	l := &launcher{sig: make(chan os.Signal, 2)}
	fail := func(err error) (*launcher, error) {
		l.close()
		return nil, err
	}
	// From here on SIGINT and SIGTERM no longer end this process, so the
	// cleanup always runs. Stop runs last, after the cgroup is removed. A
	// SIGINT ignored from the start, as for a command started with & from
	// a script, stays ignored, so that the command ignores it too.
	sigs := []os.Signal{syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGINT) {
		sigs = append(sigs, syscall.SIGINT)
	}
	signal.Notify(l.sig, sigs...)
	l.cleanup = append(l.cleanup, func() { signal.Stop(l.sig) })
	var err error
	if l.cgRel, err = mkCgroup(); err != nil {
		return fail(err)
	}
	dir := filepath.Join(cgroups.Root, l.cgRel)
	l.cleanup = append(l.cleanup, func() {
		if err := removeCgroup(dir, opt.KillLeftovers); err != nil {
			opt.note("warning: %v", err)
		}
	})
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

// removeCgroup removes the launch cgroup dir. With kill it first kills
// every process still in it (cgroup.kill). A process leaves the cgroup
// only once it has exited, so it waits up to 5 s for killed processes,
// and up to 100 ms otherwise for one that is just exiting. The error
// lists the PIDs still in the cgroup.
func removeCgroup(dir string, kill bool) error {
	wait := 100 * time.Millisecond
	if kill {
		wait = 5 * time.Second
		if err := os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(wait)
	for {
		err := os.Remove(dir)
		if err == nil || !errors.Is(err, unix.EBUSY) {
			return err
		}
		procs, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
		pids := strings.Fields(string(procs))
		if (len(pids) > 0 && !kill) || time.Now().After(deadline) {
			return fmt.Errorf("%w; pids in its cgroup.procs: %v", err, pids)
		}
		time.Sleep(time.Millisecond)
	}
}

// run releases the command and waits until it exits or opt.Duration has
// passed. It fills StartNS, EndNS, ExitCode and StillRunning. The first
// SIGINT or SIGTERM goes on to the command and any later one kills it, so
// an interrupted run still ends with a capture.
func (l *launcher) run(m *capture.Meta, opt Options) error {
	m.StartNS = monoNow()
	if _, err := l.release.Write([]byte{1}); err != nil {
		l.cmd.Process.Kill()
	}
	l.release.Close()
	var werr error
	waited := make(chan uint64, 1) // when wait() returned
	go func() {
		werr = l.cmd.Wait()
		waited <- monoNow()
	}()
	var stop <-chan time.Time
	if opt.Duration > 0 {
		stop = time.After(opt.Duration)
	}
	for n := 0; ; n++ {
		select {
		case <-stop:
			m.EndNS, m.StillRunning = m.StartNS+uint64(opt.Duration), true
			opt.note("stopped tracing after %v; the command (pid %d) is still running in %s",
				opt.Duration, l.cmd.Process.Pid, filepath.Join(cgroups.Root, l.cgRel))
			return nil
		case s := <-l.sig:
			if n == 0 {
				l.cmd.Process.Signal(s)
			} else {
				l.cmd.Process.Kill()
			}
		case end := <-waited:
			m.EndNS = end
			if l.cmd.ProcessState != nil {
				m.ExitCode = exitCode(l.cmd.ProcessState)
			}
			var ee *exec.ExitError
			if werr != nil && !errors.As(werr, &ee) {
				return werr
			}
			return nil
		}
	}
}

// exitCode is the command's exit status as a shell gives it: 128 + the
// signal number if a signal killed it.
func exitCode(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}

// records is where the reader gets its events: the probe, or a fake in
// tests.
type records interface {
	Read() (event.Event, error)
}

// read appends the events from src to c until src is flushed or closed.
// A record that does not decode is counted in c.Meta.Skipped and skipped;
// any other error ends it.
func read(src records, c *capture.Capture) error {
	for {
		e, err := src.Read()
		switch {
		case errors.Is(err, event.ErrBadRecord):
			c.Meta.Skipped++
			continue
		case probe.IsFlushed(err) || probe.IsClosed(err):
			return nil
		case err != nil:
			return err
		}
		c.Events = append(c.Events, e)
	}
}

func newCapture(args []string, l *launcher, build string) *capture.Capture {
	return &capture.Capture{
		Meta: capture.Meta{
			Version:      capture.Version,
			Build:        build,
			BPFSHA256:    probe.ObjectSHA256(),
			Arch:         runtime.GOARCH,
			Kernel:       Uname(),
			Command:      args,
			RootTid:      uint32(l.cmd.Process.Pid),
			ToolPid:      uint32(os.Getpid()),
			LaunchCgroup: l.cgIno,
		},
		Cgroups: map[uint64]string{l.cgIno: l.cgRel},
	}
}

// lookupCgroup names a cgroup from its id: from its file handle, or else
// by walking cgroupfs, but only when no handle can be opened. A walk
// cannot name a cgroup that is gone, and it costs CPU during the run.
func lookupCgroup(id uint64) (string, bool) {
	path, err := cgroups.Path(cgroups.Root, id)
	if err == nil {
		return path, true
	}
	if !noHandles(err) {
		return "", false
	}
	path, ok := cgroups.Resolve(cgroups.Root)[id]
	return path, ok
}

// noHandles reports whether err from cgroups.Path means that no cgroup
// opens from its file handle (no CAP_DAC_READ_SEARCH), not that this one
// is gone (ESTALE).
func noHandles(err error) bool {
	return errors.Is(err, unix.EPERM) || errors.Is(err, unix.EOPNOTSUPP)
}

// Run traces args until the command exits, or until opt.Duration has
// passed if that comes first.
func Run(args []string, opt Options) (*capture.Capture, error) {
	if opt.NoTrace {
		l, err := startLauncher(args, opt)
		if err != nil {
			return nil, err
		}
		defer l.close()
		c := newCapture(args, l, opt.Build)
		return c, l.run(&c.Meta, opt)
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
	c := newCapture(args, l, opt.Build)
	c.Meta.Attached, c.Meta.Missing, c.Meta.DNSPort = p.Attached, p.Missing, opt.DNSPort
	c.Meta.IRQCheckOff = p.IRQCheckOff
	if err := p.Track(l.cmd.Process.Pid); err != nil {
		l.cmd.Process.Kill()
		l.cmd.Wait()
		return nil, err
	}

	readDone := make(chan error, 1)
	go func() { readDone <- read(p, c) }()

	// New cgroups come straight from the probe, not from the records, which
	// the reader may only see at the end (wakeup bytes).
	s := &sampler{c: c, lookup: lookupCgroup, now: monoNow}
	if sampleMem {
		s.read = func(path string) (uint64, error) { return cgroups.MemoryCurrent(cgroups.Root, path) }
	}
	newCg := make(chan uint64, 64)
	go func() {
		defer close(newCg)
		for {
			id, err := p.ReadCgroup()
			if err != nil {
				return // flushed at the end, or closed
			}
			newCg <- id
		}
	}()
	samplerDone := make(chan struct{})
	go func() {
		defer close(samplerDone)
		s.run(opt.MemInterval, newCg)
	}()

	werr := l.run(&c.Meta, opt)
	if c.Meta.StillRunning {
		// The tree can add records faster than the reader takes them, and
		// then the drain below would never end: stop the records first.
		p.Detach()
	}

	// Every record of the now-dead tree, or from before the stop, is
	// already in the ring buffer.
	rerr := p.Flush()
	if derr := <-readDone; rerr == nil {
		rerr = derr
	}
	<-samplerDone
	if c.Meta.StillRunning {
		// Drop the records from between the stop and the detach, and the
		// memory samples from after the stop.
		c.Events = slices.DeleteFunc(c.Events, func(e event.Event) bool { return e.TS >= c.Meta.EndNS })
		c.Mem = slices.DeleteFunc(c.Mem, func(s capture.MemSample) bool { return s.TS >= c.Meta.EndNS })
	}
	if n, err := p.Lost(); err == nil {
		c.Meta.Lost = n
	}
	if t, b, cg, err := p.Full(); err == nil {
		c.Meta.TrackedFull, c.Meta.BIOFull, c.Meta.CgroupsFull = t, b, cg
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
