package main

import (
	"fmt"
	"strings"
)

// hookGroups mirrors probe.Groups so flag parsing is testable off Linux.
var hookGroups = []string{"sched", "syscalls", "faults", "block", "dns"}

// parseHooks turns "sched,faults" into a set, rejecting unknown names.
func parseHooks(s string) (map[string]bool, error) {
	want := map[string]bool{"sched": true}
	for _, h := range strings.Split(s, ",") {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		ok := false
		for _, g := range hookGroups {
			ok = ok || g == h
		}
		if !ok {
			return nil, fmt.Errorf("unknown hook group %q (have %s)", h, strings.Join(hookGroups, ","))
		}
		want[h] = true
	}
	return want, nil
}
