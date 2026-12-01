// Package event defines the records the kernel probe emits and decodes them
// from their ring-buffer wire form.
package event

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// Type identifies a record. Values match the EV_* enum in trace.bpf.c.
type Type uint32

// Record types.
const (
	Fork     Type = 1 // Tid forked Arg (child tid). A=child pidns inum, B=child tgid.
	Exec     Type = 2 // Tid exec'd Filename. Arg=old tid, A=pidns inum.
	Exit     Type = 3 // Tid started exiting. A=exit code.
	Switch   Type = 4 // CPU switched from Tid to Arg. A=prev_state, B=1 if preempted.
	Wakeup   Type = 5 // Tid woke Arg. A=1 for a new task, B=1 if from irq context.
	SysEnter Type = 6 // A=syscall nr.
	SysExit  Type = 7 // A=return value.
	Fault    Type = 8 // Page fault from A to TS. B=vm_fault_t result, Arg=fault flags.
	BIO      Type = 9 // Block request issued by Tid at A, done at TS. B=bytes, Arg=op.
	DNS      Type = 10
)

// DNS directions (A of a DNS record).
const (
	DNSQuery    = 0
	DNSResponse = 1
)

// VMFaultMajor is the VM_FAULT_MAJOR bit of a vm_fault_t.
const VMFaultMajor = 0x4

// TaskDead is the TASK_DEAD bit of prev_state: the task's final switch.
const TaskDead = 0x80

// Event is one decoded record. TS is CLOCK_MONOTONIC nanoseconds.
type Event struct {
	TS       uint64 `json:"ts"`
	Type     Type   `json:"t"`
	Tid      uint32 `json:"tid"`
	Pid      uint32 `json:"pid,omitempty"`
	Arg      uint32 `json:"arg,omitempty"`
	Cgid     uint64 `json:"cg,omitempty"`
	A        uint64 `json:"a,omitempty"`
	B        uint64 `json:"b,omitempty"`
	Comm     string `json:"c,omitempty"`
	Filename string `json:"f,omitempty"`
}

// HeaderSize is sizeof(struct event); ExecSize is sizeof(struct exec_event).
const (
	HeaderSize = 64
	ExecSize   = HeaderSize + 128
)

// ErrBadRecord is wrapped by every Decode error. The record does not have
// the layout this file knows, so trace.bpf.c and this file are out of sync.
var ErrBadRecord = errors.New("bad record")

// Decode parses one ring-buffer record (little endian, as for bpfel).
func Decode(b []byte) (Event, error) {
	if len(b) < HeaderSize {
		return Event{}, fmt.Errorf("%w: too short: %d bytes", ErrBadRecord, len(b))
	}
	le := binary.LittleEndian
	e := Event{
		TS:   le.Uint64(b[0:]),
		Cgid: le.Uint64(b[8:]),
		A:    le.Uint64(b[16:]),
		B:    le.Uint64(b[24:]),
		Type: Type(le.Uint32(b[32:])),
		Tid:  le.Uint32(b[36:]),
		Pid:  le.Uint32(b[40:]),
		Arg:  le.Uint32(b[44:]),
		Comm: cstr(b[48:64]),
	}
	if e.Type < Fork || e.Type > DNS {
		return Event{}, fmt.Errorf("%w: unknown type %d", ErrBadRecord, e.Type)
	}
	if e.Type == Exec {
		if len(b) < ExecSize {
			return Event{}, fmt.Errorf("%w: exec record too short: %d bytes", ErrBadRecord, len(b))
		}
		e.Filename = cstr(b[HeaderSize:ExecSize])
	}
	return e, nil
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
