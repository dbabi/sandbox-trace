package main

import (
	"bytes"
	"testing"
)

func TestQueryEncodesName(t *testing.T) {
	q := query(0xabcd, "a.bc")
	want := []byte{0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'a', 2, 'b', 'c', 0, 0, 1, 0, 1}
	if !bytes.Equal(q, want) {
		t.Errorf("got %v, want %v", q, want)
	}
}

func TestResponse(t *testing.T) {
	q := query(7, "x.test")
	r, err := response(q)
	if err != nil {
		t.Fatal(err)
	}
	if r[0] != 0 || r[1] != 7 || r[2]&0x80 == 0 || r[3]&0x0f != 0 {
		t.Errorf("bad header %v", r[:4])
	}
	if !bytes.Equal(r[12:], q[12:]) {
		t.Error("question not echoed")
	}
	if q[2]&0x80 != 0 {
		t.Error("query modified")
	}
	if _, err := response([]byte{1, 2}); err == nil {
		t.Error("short query: want error")
	}
}
