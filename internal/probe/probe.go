//go:build linux

// Package probe loads the eBPF program, follows a process tree and streams
// its events.
package probe

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/dbabi/sandbox-trace/internal/event"
)

// Probe is a loaded and attached tracer.
type Probe struct {
	maps  traceMaps
	links []link.Link
	rd    *ringbuf.Reader
	cgrd  *ringbuf.Reader // new_cgroups
	// Attached lists the hook groups that attached; Missing the ones that
	// did not (with the reason), so reports can say what was not measured.
	Attached []string
	Missing  map[string]string
	// IRQCheckOff says why the program cannot tell a wakeup from irq
	// context from one by the interrupted task; "" when it can.
	IRQCheckOff string
}

// Groups are the hook groups, in attach order. "sched" is always attached:
// without it there is no timeline.
var Groups = []string{"sched", "syscalls", "faults", "block", "dns"}

// groupProgs are the programs of each hook group.
var groupProgs = map[string][]string{
	"sched":    {traceProgOnFork, traceProgOnExec, traceProgOnExit, traceProgOnSwitch, traceProgOnWaking, traceProgOnWakeupNew},
	"syscalls": {traceProgOnSysEnter, traceProgOnSysExit},
	"faults":   {traceProgOnFaultEnter, traceProgOnFaultExit},
	"block":    {traceProgOnBioStart, traceProgOnBioDone},
	"dns":      {traceProgOnUdpSend, traceProgOnUdp6Send, traceProgOnUdpRecv, traceProgOnUdp6Recv},
}

// selectGroups splits Groups into the ones Load loads for want (sched, and
// the others in want; all when want is nil) and the ones it leaves off.
func selectGroups(want map[string]bool) (on, off []string) {
	for _, g := range Groups {
		if g == "sched" || want == nil || want[g] {
			on = append(on, g)
		} else {
			off = append(off, g)
		}
	}
	return on, off
}

// DefaultWakeupBytes is how much pending data wakes the reader.
const DefaultWakeupBytes = 256 << 10

// RingBytes is the size of the events ring buffer (max_entries in
// bpf/trace.bpf.c). The pending data always stays below it.
const RingBytes = 64 << 20

// ObjectSHA256 is the hex SHA-256 of the embedded BPF object, as it is
// before Load sets its variables (dns_port, wakeup_bytes, ...) and map
// sizes. A capture records it, since what a record means depends on the
// object.
func ObjectSHA256() string {
	sum := sha256.Sum256(_TraceBytes)
	return hex.EncodeToString(sum[:])
}

// AttachError is Load's error when a required hook group does not load or
// attach, so that check can tell it from a failed load of the maps.
type AttachError struct {
	Group string
	Err   error
}

func (e *AttachError) Error() string { return e.Group + " hooks: " + e.Err.Error() }
func (e *AttachError) Unwrap() error { return e.Err }

// Load loads the program, treating dnsPort as DNS, and attaches the hook
// groups in want (all when want is nil). Only those groups' programs are
// loaded. The sched group is required; the others are reported in Missing
// when the kernel lacks them. wakeupBytes is the pending data that wakes
// the reader (0: every record). maxTracked, when not 0, replaces the
// program's 65536 entries of the tracked map (tests use it to fill it).
func Load(dnsPort uint16, want map[string]bool, wakeupBytes uint64, maxTracked uint32) (*Probe, error) {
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
	if maxTracked > 0 {
		spec.Maps[traceMapTracked].MaxEntries = maxTracked
	}
	irqOff, err := setIRQAddrs(spec)
	if err != nil {
		return nil, err
	}
	p, err := load(spec, want)
	if err != nil {
		return nil, err
	}
	p.IRQCheckOff = irqOff
	return p, nil
}

// setIRQAddrs gives the x86 program the kernel addresses its in_irq_ctx
// reads; the arm64 object has no such variables. It returns why the
// irq-context check is off, or "".
func setIRQAddrs(spec *ebpf.CollectionSpec) (string, error) {
	if spec.Variables["per_cpu_offset_addr"] == nil {
		return "", nil
	}
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return err.Error(), nil
	}
	defer f.Close()
	vars, off := irqAddrs(f)
	for v, a := range vars {
		if err := spec.Variables[v].Set(a); err != nil {
			return "", fmt.Errorf("set %s: %w", v, err)
		}
	}
	return off, nil
}

// irqSyms are the kernel variables the x86 in_irq_ctx reads, and the
// program's variables that get their addresses.
var irqSyms = map[string]string{
	"pcpu_hot":         "pcpu_hot_addr",
	"__preempt_count":  "preempt_count_addr",
	"__per_cpu_offset": "per_cpu_offset_addr",
}

// irqAddrs reads the addresses of irqSyms from r, a /proc/kallsyms
// listing, by program variable. A symbol that is not listed, or listed at
// 0 (kallsyms hides addresses), gets 0. off says why the irq-context check
// is then off, or is "".
func irqAddrs(r io.Reader) (vars map[string]uint64, off string) {
	vars = map[string]uint64{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		// address, type, name; a module's symbols have a 4th field
		if f := strings.Fields(sc.Text()); len(f) == 3 && irqSyms[f[2]] != "" {
			vars[irqSyms[f[2]]], _ = strconv.ParseUint(f[0], 16, 64)
		}
	}
	if vars["per_cpu_offset_addr"] == 0 || vars["pcpu_hot_addr"] == 0 && vars["preempt_count_addr"] == 0 {
		off = "/proc/kallsyms shows no address for __per_cpu_offset, or for pcpu_hot and __preempt_count " +
			"(needs CAP_SYSLOG, kernel.kptr_restrict 0 or 1, CONFIG_KALLSYMS_ALL)"
	}
	return vars, off
}

// load creates the maps, then loads and attaches each group's programs on
// their own. A tp_btf or fentry program binds its kernel target at load
// time, so a target the kernel lacks fails only its group.
func load(spec *ebpf.CollectionSpec, want map[string]bool) (*Probe, error) {
	ms := *spec
	ms.Programs = nil
	maps, err := ebpf.NewCollection(&ms)
	if err != nil {
		return nil, fmt.Errorf("load maps: %w", err)
	}
	defer maps.Close() // Assign takes the named maps; the programs hold .rodata
	opts := ebpf.CollectionOptions{MapReplacements: maps.Maps, Cache: btf.NewCache()}
	p := &Probe{Missing: map[string]string{}}
	on, off := selectGroups(want)
	for _, g := range off {
		p.Missing[g] = "disabled by -hooks"
	}
	for _, g := range on {
		links, err := attach(spec, groupProgs[g], opts)
		if err != nil {
			if g == "sched" {
				p.Close()
				var ve *ebpf.VerifierError
				if errors.As(err, &ve) {
					err = fmt.Errorf("%+v", ve)
				}
				return nil, &AttachError{g, err}
			}
			p.Missing[g] = err.Error()
			continue
		}
		p.links = append(p.links, links...)
		p.Attached = append(p.Attached, g)
	}
	if err := maps.Assign(&p.maps); err != nil {
		p.Close()
		return nil, err
	}
	p.rd, err = ringbuf.NewReader(p.maps.Events)
	if err == nil {
		p.cgrd, err = ringbuf.NewReader(p.maps.NewCgroups)
	}
	if err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// attach loads the named programs against the maps in opts and attaches
// them. The links keep the programs loaded.
func attach(spec *ebpf.CollectionSpec, names []string, opts ebpf.CollectionOptions) ([]link.Link, error) {
	gs := *spec
	gs.Programs = map[string]*ebpf.ProgramSpec{}
	for _, n := range names {
		gs.Programs[n] = spec.Programs[n]
	}
	coll, err := ebpf.NewCollectionWithOptions(&gs, opts)
	if err != nil {
		return nil, err
	}
	defer coll.Close()
	var links []link.Link
	for _, n := range names {
		l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[n]})
		if err != nil {
			for _, l := range links {
				l.Close()
			}
			return nil, fmt.Errorf("attach %s: %w", n, err)
		}
		links = append(links, l)
	}
	return links, nil
}

// Track starts following tid and everything it forks from now on.
func (p *Probe) Track(tid int) error {
	return p.maps.Tracked.Put(uint32(tid), uint8(1))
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

// ReadCgroup blocks until a tracked task runs in a cgroup for the first
// time, and returns the cgroup's id. It does not wait for wakeup bytes.
// After Flush it returns the ids still pending, then an error for which
// IsFlushed is true.
func (p *Probe) ReadCgroup() (uint64, error) {
	rec, err := p.cgrd.Read()
	if err != nil {
		return 0, err
	}
	if len(rec.RawSample) < 8 {
		return 0, fmt.Errorf("cgroup record of %d bytes", len(rec.RawSample))
	}
	return binary.LittleEndian.Uint64(rec.RawSample), nil
}

// Flush makes blocked Read and ReadCgroup calls return: pending records
// first, then an error for which IsFlushed is true.
func (p *Probe) Flush() error { return errors.Join(p.rd.Flush(), p.cgrd.Flush()) }

// Lost returns how many records the kernel dropped because the ring buffer
// was full.
func (p *Probe) Lost() (uint64, error) { return sum(p.maps.Lost, 0) }

// Full returns how many inserts failed because a map was full: into
// tracked (tasks that were not traced), into bio_inflight (block
// requests that got no record), and into cgroups_seen or new_cgroups
// (cgroups that were not sampled).
func (p *Probe) Full() (tracked, bio, cg uint64, err error) {
	if tracked, err = sum(p.maps.Full, 0); err != nil {
		return 0, 0, 0, err
	}
	if bio, err = sum(p.maps.Full, 1); err != nil {
		return 0, 0, 0, err
	}
	cg, err = sum(p.maps.Full, 2)
	return tracked, bio, cg, err
}

// sum adds up the per-CPU values of key k in m.
func sum(m *ebpf.Map, k uint32) (uint64, error) {
	var per []uint64
	if err := m.Lookup(k, &per); err != nil {
		return 0, err
	}
	var n uint64
	for _, v := range per {
		n += v
	}
	return n, nil
}

// Detach detaches every hook, so no new record comes. Read still returns
// the records already in the ring buffer.
func (p *Probe) Detach() {
	for _, l := range p.links {
		l.Close()
	}
	p.links = nil
}

// Close detaches and unloads everything.
func (p *Probe) Close() error {
	if p.rd != nil {
		p.rd.Close()
	}
	if p.cgrd != nil {
		p.cgrd.Close()
	}
	p.Detach()
	return p.maps.Close()
}

// IsFlushed reports whether err means Read drained everything after Flush.
func IsFlushed(err error) bool { return errors.Is(err, ringbuf.ErrFlushed) }

// IsClosed reports whether err means the reader was closed.
func IsClosed(err error) bool { return errors.Is(err, ringbuf.ErrClosed) }
