package main

import "testing"

func TestParseHooks(t *testing.T) {
	got, err := parseHooks("faults, dns,")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || !got["sched"] || !got["faults"] || !got["dns"] {
		t.Errorf("got %v", got)
	}
	if _, err := parseHooks("sched,bogus"); err == nil {
		t.Error("want error for unknown group")
	}
	if got, _ := parseHooks(""); len(got) != 1 || !got["sched"] {
		t.Errorf("empty: got %v", got)
	}
}
