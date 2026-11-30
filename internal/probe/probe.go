//go:build linux

// Package probe loads the eBPF program, follows a process tree and streams
// its events.
package probe

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/dbabi/sandbox-trace/internal/event"
)

// Probe is a loaded and attached tracer.
type Probe struct {
	objs  traceObjects
	links []link.Link
	rd    *ringbuf.Reader
	// Attached lists the hook groups that attached; Missing the ones that
	// did not (with the reason), so reports can say what was not measured.
	Attached []string
	Missing  map[string]string
}

// Groups are the hook groups, in attach order. "sched" is always attached:
// without it there is no timeline.
var Groups = []string{"sched", "syscalls", "faults", "block", "dns"}

// DefaultWakeupBytes is how much pending data wakes the reader.
const DefaultWakeupBytes = 256 << 10

// Load loads the program, treating dnsPort as DNS, and attaches the hook
// groups in want (all when want is nil). The sched group is required; the
// others are reported in Missing when the kernel lacks them. wakeupBytes
// is the pending data that wakes the reader (0: every record).
func Load(dnsPort uint16, want map[string]bool, wakeupBytes uint64) (*Probe, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("memlock: %w", err)
	}
	spec, err := loadTrace()
	if err != nil {
		return nil, err
	}
	if err := spec.Variables["dns_port"].Set(dnsPort); err != nil {
		return nil, fmt.Errorf("set dns_port: %w", err)
	}
	if err := spec.Variables["wakeup_bytes"].Set(wakeupBytes); err != nil {
		return nil, fmt.Errorf("set wakeup_bytes: %w", err)
	}
	p := &Probe{Missing: map[string]string{}}
	if err := spec.LoadAndAssign(&p.objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return nil, fmt.Errorf("load: %+v", ve)
		}
		return nil, fmt.Errorf("load: %w", err)
	}
	o := &p.objs.tracePrograms
	groups := []struct {
		name     string
		required bool
		progs    []*ebpf.Program
	}{
		{"sched", true, []*ebpf.Program{o.OnFork, o.OnExec, o.OnExit, o.OnSwitch, o.OnWaking, o.OnWakeupNew}},
		{"syscalls", false, []*ebpf.Program{o.OnSysEnter, o.OnSysExit}},
		{"faults", false, []*ebpf.Program{o.OnFaultEnter, o.OnFaultExit}},
		{"block", false, []*ebpf.Program{o.OnBioStart, o.OnBioDone}},
		{"dns", false, []*ebpf.Program{o.OnUdpSend, o.OnUdp6Send, o.OnUdpRecv, o.OnUdp6Recv}},
	}
	for _, g := range groups {
		if want != nil && !want[g.name] && !g.required {
			p.Missing[g.name] = "disabled by -hooks"
			continue
		}
		var gl []link.Link
		var gerr error
		for _, prog := range g.progs {
			l, err := link.AttachTracing(link.TracingOptions{Program: prog})
			if err != nil {
				gerr = err
				break
			}
			gl = append(gl, l)
		}
		if gerr != nil {
			for _, l := range gl {
				l.Close()
			}
			if g.required {
				p.Close()
				return nil, fmt.Errorf("attach %s: %w", g.name, gerr)
			}
			p.Missing[g.name] = gerr.Error()
			continue
		}
		p.links = append(p.links, gl...)
		p.Attached = append(p.Attached, g.name)
	}
	p.rd, err = ringbuf.NewReader(p.objs.Events)
	if err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// Track starts following tid and everything it forks from now on.
func (p *Probe) Track(tid int) error {
	return p.objs.Tracked.Put(uint32(tid), uint8(1))
}

// Read blocks until the next record and decodes it. After Flush it returns
// the records still pending, then an error for which IsFlushed is true.
func (p *Probe) Read() (event.Event, error) {
	rec, err := p.rd.Read()
	if err != nil {
		return event.Event{}, err
	}
	return event.Decode(rec.RawSample)
}

// Flush makes a blocked Read return: pending records first, then an error
// for which IsFlushed is true.
func (p *Probe) Flush() error { return p.rd.Flush() }

// Lost returns how many records the kernel dropped because the ring buffer
// was full.
func (p *Probe) Lost() (uint64, error) {
	var per []uint64
	if err := p.objs.Lost.Lookup(uint32(0), &per); err != nil {
		return 0, err
	}
	var n uint64
	for _, v := range per {
		n += v
	}
	return n, nil
}

// Close detaches and unloads everything.
func (p *Probe) Close() error {
	if p.rd != nil {
		p.rd.Close()
	}
	for _, l := range p.links {
		l.Close()
	}
	return p.objs.Close()
}

// IsFlushed reports whether err means Read drained everything after Flush.
func IsFlushed(err error) bool { return errors.Is(err, ringbuf.ErrFlushed) }

// IsClosed reports whether err means the reader was closed.
func IsClosed(err error) bool { return errors.Is(err, ringbuf.ErrClosed) }
