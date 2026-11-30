package probe

import "testing"

// TestRingBytes: run checks -wakeup-bytes against RingBytes, so it must be
// the size of the events ring buffer in the embedded BPF object.
// Parsing the object needs no root.
func TestRingBytes(t *testing.T) {
	spec, err := loadTrace()
	if err != nil {
		t.Fatal(err)
	}
	if got := spec.Maps["events"].MaxEntries; got != RingBytes {
		t.Errorf("events ring buffer is %d bytes, RingBytes %d", got, RingBytes)
	}
}
