package probe

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"runtime"
	"testing"
)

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

// arm64Object is the committed arm64 program; x86Object is in
// probe_test.go.
//
//go:embed trace_arm64_bpfel.o
var arm64Object []byte

// TestObjectSHA256: the hash a capture records is the sha256sum of the
// committed object for this arch. The objects are embedded, so the test
// also passes when probe.test runs from the repo root, as make
// integration and CI run it.
func TestObjectSHA256(t *testing.T) {
	obj := map[string][]byte{"arm64": arm64Object, "amd64": x86Object}[runtime.GOARCH]
	sum := sha256.Sum256(obj)
	if got, want := ObjectSHA256(), hex.EncodeToString(sum[:]); got != want {
		t.Errorf("ObjectSHA256() = %s, sha256 of the committed %s object %s", got, runtime.GOARCH, want)
	}
}
