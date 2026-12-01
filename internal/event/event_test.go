package event

import (
	"encoding/binary"
	"errors"
	"testing"
)

func encode(e Event) []byte {
	n := HeaderSize
	if e.Type == Exec {
		n = ExecSize
	}
	b := make([]byte, n)
	le := binary.LittleEndian
	le.PutUint64(b[0:], e.TS)
	le.PutUint64(b[8:], e.Cgid)
	le.PutUint64(b[16:], e.A)
	le.PutUint64(b[24:], e.B)
	le.PutUint32(b[32:], uint32(e.Type))
	le.PutUint32(b[36:], e.Tid)
	le.PutUint32(b[40:], e.Pid)
	le.PutUint32(b[44:], e.Arg)
	copy(b[48:64], e.Comm)
	if e.Type == Exec {
		copy(b[HeaderSize:], e.Filename)
	}
	return b
}

func TestDecodeRoundTrip(t *testing.T) {
	for _, want := range []Event{
		{TS: 1, Type: Switch, Tid: 10, Pid: 10, Arg: 11, Cgid: 7, A: 1, B: 1, Comm: "runc"},
		{TS: 2, Type: Exec, Tid: 10, Pid: 10, Arg: 10, A: 4026531836, Comm: "true", Filename: "/bin/true"},
		{TS: 3, Type: Fork, Tid: 10, Pid: 10, Arg: 12, B: 12, Comm: "exactly16chars!!"},
	} {
		got, err := Decode(encode(want))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("got %+v, want %+v", got, want)
		}
	}
}

func TestDecodeErrors(t *testing.T) {
	if _, err := Decode(make([]byte, 10)); !errors.Is(err, ErrBadRecord) {
		t.Errorf("short record: got %v, want ErrBadRecord", err)
	}
	if _, err := Decode(encode(Event{Type: 99})); !errors.Is(err, ErrBadRecord) {
		t.Errorf("unknown type: got %v, want ErrBadRecord", err)
	}
	b := encode(Event{Type: Exec})
	if _, err := Decode(b[:HeaderSize]); !errors.Is(err, ErrBadRecord) {
		t.Errorf("short exec record: got %v, want ErrBadRecord", err)
	}
}
