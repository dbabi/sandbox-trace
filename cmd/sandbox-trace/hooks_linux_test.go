package main

import (
	"slices"
	"testing"

	"github.com/dbabi/sandbox-trace/internal/probe"
)

func TestHookGroupsMatchProbe(t *testing.T) {
	if !slices.Equal(hookGroups, probe.Groups) {
		t.Errorf("hookGroups %v != probe.Groups %v", hookGroups, probe.Groups)
	}
}
